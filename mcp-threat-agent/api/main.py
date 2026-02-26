"""
api/main.py
────────────────────────────────────────────────────────────────────────
FastAPI REST API for the MCP Threat Detection Agent.

Endpoints:
  GET  /api/v1/health          – liveness probe
  GET  /api/v1/metrics         – current system metrics snapshot
  GET  /api/v1/events          – paginated event log
  GET  /api/v1/threats         – threat posture & incidents
  GET  /api/v1/network         – network snapshot + blocked IPs
  GET  /api/v1/actions         – response action audit log
  POST /api/v1/actions/block   – manually block an IP
  POST /api/v1/actions/unblock – manually unblock an IP
  GET  /api/v1/context         – context memory stats

  WebSocket /ws/events         – real-time streaming event feed

Auth: JWT Bearer token (POST /api/v1/auth/token)
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import ipaddress
from typing import Any, Dict, List, Optional

import jwt
from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
import os
import json

from config.settings import get

logger = logging.getLogger(__name__)

app = FastAPI(
    title="MCP Threat Detection Agent API",
    description="Context-aware system monitoring and threat detection",
    version="1.0.0",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Agent reference (injected from main.py) ───────────────────────────────────

_agent = None  # MCPAgent instance

VPN_SUBNET = ipaddress.ip_network("10.8.0.0/24")

def set_agent(a) -> None:  # noqa: ANN001
    global _agent
    _agent = a


def get_agent():
    if _agent is None:
        raise HTTPException(status_code=503, detail="Agent not ready")
    return _agent


def _is_vpn_client(request: Request) -> bool:
    """Check if the request originates from the WireGuard VPN subnet or localhost."""
    client_ip = request.client.host if request.client else "0.0.0.0"
    # Also check X-Forwarded-For in case of reverse proxy
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if forwarded:
        client_ip = forwarded
    try:
        addr = ipaddress.ip_address(client_ip)
        return addr in VPN_SUBNET or addr == ipaddress.ip_address("127.0.0.1") or addr == ipaddress.ip_address("::1")
    except ValueError:
        return False


# ── Authentication ────────────────────────────────────────────────────────────

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token")

ADMIN_USER = get("dashboard", "admin_username", default="admin")
# In production, hash is stored in config. For dev we compare direct.
ADMIN_PASS = get("dashboard", "admin_password_hash", default="changeme")
JWT_SECRET = get("api", "secret_key", default="insecure-dev-secret-change-me")
JWT_ALG    = get("api", "jwt_algorithm", default="HS256")
JWT_EXP    = int(get("api", "access_token_expire_minutes", default=60))


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


def create_token(username: str) -> str:
    payload = {
        "sub": username,
        "iat": time.time(),
        "exp": time.time() + JWT_EXP * 60,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)


def verify_token(token: str = Depends(oauth2_scheme)) -> str:
    try:
        data = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
        return data["sub"]
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid token")


# ── Employee Management ───────────────────────────────────────────────────

# Use absolute path relative to project root for reliability
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EMPLOYEES_FILE = os.path.join(PROJECT_ROOT, "storage", "employees.json")
_emp_lock = asyncio.Lock()

class Employee(BaseModel):
    id: str
    name: str
    email: str
    public_key: str = Field(..., description="WireGuard Public Key")
    wireguard_ip: Optional[str] = None
    role: str = "Analyst"
    status: str = "offline"  # online/offline based on VPN connection

async def _load_employees() -> List[Employee]:
    async with _emp_lock:
        if not os.path.exists(EMPLOYEES_FILE):
            return []
        try:
            with open(EMPLOYEES_FILE, "r") as f:
                data = json.load(f)
                return [Employee(**e) for e in data]
        except Exception as e:
            logger.error(f"Error loading employees from {EMPLOYEES_FILE}: {e}")
            return []

async def _save_employees(employees: List[Employee]):
    async with _emp_lock:
        try:
            os.makedirs(os.path.dirname(EMPLOYEES_FILE), exist_ok=True)
            with open(EMPLOYEES_FILE, "w") as f:
                json.dump([e.dict() for e in employees], f, indent=2)
            logger.info(f"Saved {len(employees)} employees to {EMPLOYEES_FILE}")
        except Exception as e:
            logger.error(f"Failed to save employees: {e}")

@app.get("/api/v1/employees", tags=["employees"])
async def list_employees(user: str = Depends(verify_token)):
    return await _load_employees()

async def _configure_wg_background(employees: List[Employee], welcome_event_data: Optional[Dict] = None):
    """Background task to avoid blocking the API response."""
    try:
        from scripts.wireguard_manager import WireGuardManager
        wg = WireGuardManager()
        await wg.update_config(employees)
        
        if welcome_event_data:
            agent = get_agent()
            from agent.core import MCPEvent
            await agent.context.ingest(MCPEvent(**welcome_event_data))
            logger.info(f"Onboarding event ingested for {welcome_event_data['data'].get('employee_name')}")
    except Exception as e:
        logger.error(f"Background WG config failed: {e}")

from fastapi import BackgroundTasks

@app.post("/api/v1/employees", tags=["employees"])
async def add_employee(emp: Employee, bg_tasks: BackgroundTasks, user: str = Depends(verify_token)):
    emps = await _load_employees()
    
    # Check for duplicates
    if any(e.id == emp.id for e in emps):
        raise HTTPException(status_code=400, detail="Employee ID already exists")

    # Assign WireGuard IP if not provided
    if not emp.wireguard_ip:
        existing_ips = [e.wireguard_ip for e in emps if e.wireguard_ip]
        for i in range(2, 255):
            candidate = f"10.8.0.{i}"
            if candidate not in existing_ips:
                emp.wireguard_ip = candidate
                break
    
    emps.append(emp)
    await _save_employees(emps)
    
    # Prepare event data
    welcome_event_data = {
        "source": "api",
        "event_type": "employee_onboarded",
        "severity": "HIGH",
        "timestamp": time.time(),
        "threat_score": 0.0,
        "data": {
            "employee_name": emp.name,
            "email": emp.email,
            "wireguard_ip": emp.wireguard_ip,
            "message": f"New employee {emp.name} has been onboarded and assigned VPN IP {emp.wireguard_ip}"
        }
    }
    
    # Schedule background task
    bg_tasks.add_task(_configure_wg_background, emps, welcome_event_data)
    
    logger.info(f"Accepted employee {emp.name}, configuring in background...")
    return emp

@app.delete("/api/v1/employees/{emp_id}", tags=["employees"])
async def delete_employee(emp_id: str, bg_tasks: BackgroundTasks, user: str = Depends(verify_token)):
    emps = await _load_employees()
    new_emps = [e for e in emps if e.id != emp_id]
    if len(new_emps) == len(emps):
        raise HTTPException(404, "Employee not found")
        
    await _save_employees(new_emps)
    bg_tasks.add_task(_configure_wg_background, new_emps)
    return {"status": "deleted"}

@app.post("/api/v1/report/slack", tags=["reporting"])
async def send_slack_report(user: str = Depends(verify_token)):
    from agent.alerts.webhook_sender import WebhookSender
    agent = get_agent()
    
    # Generate a brief report
    posture = {}
    for d in agent._detectors:
        if hasattr(d, "current_posture"):
            posture = d.current_posture()
            
    stats = await agent.context.stats()
    
    report_text = (
        f"🚨 *MCP Security Report* 🚨\n"
        f"*Status:* {posture.get('severity', 'UNKNOWN')}\n"
        f"*Threat Score:* {posture.get('composite_score', 0)*100:.0f}%\n"
        f"*Active Incidents:* {len(agent._correlators[0].active_incidents()) if agent._correlators else 0}\n"
        f"*Events in Context:* {stats.get('total_events', 0)}\n"
        f"------------------------------\n"
        f"Report generated by: {user}"
    )
    
    for a in agent._alerters:
        if isinstance(a, WebhookSender):
            # We map "slack" to a mock event to use the existing dispatcher
            from agent.core import MCPEvent
            report_event = MCPEvent(
                source="manual_report",
                event_type="security_report",
                severity="HIGH",
                data={"message": report_text, "full_report": report_text}
            )
            # Find the specific slack hook config
            slack_cfg = next((h for h in a._hooks_cfg if h.get("name") == "slack"), None)
            if slack_cfg:
                await a._dispatch(slack_cfg, report_event)
                return {"status": "sent"}
            
    return {"status": "error", "message": "Slack alerter or config not found"}

@app.post("/api/v1/auth/token", response_model=TokenResponse, tags=["auth"])
async def login(form: OAuth2PasswordRequestForm = Depends()):
    if form.username != ADMIN_USER or form.password != ADMIN_PASS:
        raise HTTPException(status_code=401, detail="Bad credentials")
    return TokenResponse(access_token=create_token(form.username))


# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/api/v1/health", tags=["system"])
async def health():
    return {"status": "ok", "timestamp": time.time(), "agent_running": _agent is not None and _agent._running}


# ── Metrics ───────────────────────────────────────────────────────────────────

@app.get("/api/v1/metrics", tags=["system"])
async def get_metrics(user: str = Depends(verify_token)):
    from agent.collectors.system_metrics import SystemMetricsCollector
    agent = get_agent()
    # Find SystemMetricsCollector in registry
    for c in agent._collectors:
        if isinstance(c, SystemMetricsCollector):
            return c.current_snapshot()
    raise HTTPException(404, "Metrics collector not registered")


# ── Events ────────────────────────────────────────────────────────────────────

@app.get("/api/v1/events", tags=["events"])
async def get_events(
    user: str = Depends(verify_token),
    limit: int = Query(100, ge=1, le=1000),
    severity: Optional[str] = Query(None),
    source: Optional[str] = Query(None),
):
    agent = get_agent()
    events = list(reversed(agent.event_log[-2000:]))  # newest first
    if severity:
        events = [e for e in events if e.severity == severity.upper()]
    if source:
        events = [e for e in events if e.source == source]
    return {"total": len(events), "events": [e.as_dict() for e in events[:limit]]}


# ── Threats ───────────────────────────────────────────────────────────────────

@app.get("/api/v1/threats", tags=["threats"])
async def get_threats(user: str = Depends(verify_token)):
    from agent.detection.threat_scorer import ThreatScorer
    from agent.correlation.context_engine import ContextCorrelationEngine
    agent = get_agent()

    posture: Dict[str, Any] = {}
    incidents: List[Any] = []

    for d in agent._detectors:
        if isinstance(d, ThreatScorer):
            posture = d.current_posture()
    for c in agent._correlators:
        if isinstance(c, ContextCorrelationEngine):
            incidents = c.active_incidents()

    ctx_stats = await agent.context.stats()

    return {
        "posture": posture,
        "active_incidents": incidents,
        "context": ctx_stats,
    }


# ── Network ───────────────────────────────────────────────────────────────────

@app.get("/api/v1/network", tags=["network"])
async def get_network(user: str = Depends(verify_token)):
    from agent.collectors.network_monitor import NetworkMonitor
    from agent.response.response_engine import ResponseEngine
    agent = get_agent()

    connections: List[Any] = []
    blocked: List[Any] = []

    for c in agent._collectors:
        if isinstance(c, NetworkMonitor):
            connections = c.current_connections()
    for r in agent._responders:
        if isinstance(r, ResponseEngine):
            blocked = r.blocked_ips()

    return {"connections": connections, "blocked_ips": blocked}


# ── Actions ───────────────────────────────────────────────────────────────────

class BlockIPRequest(BaseModel):
    ip: str
    reason: Optional[str] = "manual"


@app.get("/api/v1/actions", tags=["actions"])
async def get_action_log(user: str = Depends(verify_token)):
    from agent.response.response_engine import ResponseEngine
    agent = get_agent()
    for r in agent._responders:
        if isinstance(r, ResponseEngine):
            return {"actions": r.action_log()}
    return {"actions": []}


@app.post("/api/v1/actions/block", tags=["actions"])
async def block_ip(body: BlockIPRequest, user: str = Depends(verify_token)):
    from agent.response.response_engine import ResponseEngine
    agent = get_agent()
    for r in agent._responders:
        if isinstance(r, ResponseEngine):
            await r._block_ip(body.ip, 0.99)
            return {"status": "blocked", "ip": body.ip}
    raise HTTPException(404, "Response engine not registered")


@app.post("/api/v1/actions/unblock", tags=["actions"])
async def unblock_ip(body: BlockIPRequest, user: str = Depends(verify_token)):
    from agent.response.response_engine import ResponseEngine
    agent = get_agent()
    for r in agent._responders:
        if isinstance(r, ResponseEngine):
            r._blocked_ips.pop(body.ip, None)
            # Remove iptables rule
            cmd = ["iptables", "-D", r._chain, "-s", body.ip, "-j", "DROP"]
            proc = await asyncio.create_subprocess_exec(*cmd)
            await proc.communicate()
            return {"status": "unblocked", "ip": body.ip}
    raise HTTPException(404, "Response engine not registered")


# ── VPN Status ────────────────────────────────────────────────────────────────

@app.get("/api/v1/vpn/status", tags=["vpn"])
async def vpn_status(request: Request, user: str = Depends(verify_token)):
    """Check if current client is connected via WireGuard VPN."""
    is_vpn = _is_vpn_client(request)
    client_ip = request.client.host if request.client else "unknown"
    return {
        "vpn_connected": is_vpn,
        "client_ip": client_ip,
        "vpn_subnet": str(VPN_SUBNET),
    }


@app.get("/api/v1/employees/{emp_id}/wg-config", tags=["employees"], response_class=PlainTextResponse)
async def get_employee_wg_config(emp_id: str, user: str = Depends(verify_token)):
    """Generate a WireGuard client config for an employee with split-tunneling.
    
    IMPORTANT: AllowedIPs is set to 10.8.0.0/24 only, so regular internet
    traffic continues to use the employee's normal gateway and does NOT break.
    """
    emps = await _load_employees()
    emp = next((e for e in emps if e.id == emp_id), None)
    if not emp:
        raise HTTPException(404, "Employee not found")
    
    from scripts.wireguard_manager import WireGuardManager
    wg = WireGuardManager()
    server_pub = wg.get_server_public_key()
    if not server_pub:
        raise HTTPException(500, "Server public key not available")
    
    server_endpoint = get("wireguard", "server_endpoint", default="")
    if not server_endpoint:
        # Fallback to public IP
        server_endpoint = os.environ.get("WG_SERVER_ENDPOINT", request.headers.get("Host", "").split(":")[0]) + ":51820"
    
    # Generate client config with SPLIT TUNNELING:
    # AllowedIPs = 10.8.0.0/24  → Only VPN-subnet traffic goes through tunnel
    # This ensures regular internet traffic (browsing, etc.) is NOT routed
    # through the VPN, preventing internet breakage.
    config = f"""[Interface]
Address = {emp.wireguard_ip}/32
PrivateKey = <REPLACE_WITH_YOUR_PRIVATE_KEY>
DNS = 1.1.1.1, 8.8.8.8

[Peer]
PublicKey = {server_pub}
Endpoint = {server_endpoint}
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 25
"""
    return config


# ── Notifications ─────────────────────────────────────────────────────────────

@app.get("/api/v1/notifications", tags=["notifications"])
async def get_notifications(request: Request, user: str = Depends(verify_token)):
    """Get notifications – requires VPN connection for sensitive incident data."""
    is_vpn = _is_vpn_client(request)
    
    from agent.alerts.internal_notification import InternalNotificationAlerter
    agent = get_agent()
    
    for a in agent._alerters:
        if isinstance(a, InternalNotificationAlerter):
            all_notifs = await a.get_notifications()
            if is_vpn:
                # VPN users: return all notifications (including sensitive incident data)
                return {"vpn_connected": True, "notifications": all_notifs}
            else:
                # Non-VPN users: return only non-sensitive (general) notifications
                # Filter out anything with threat_score > 0.5 or CRITICAL/HIGH severity
                general_notifs = [
                    n for n in all_notifs
                    if n.get("severity", "") not in ("CRITICAL", "HIGH")
                    and n.get("threat_score", 0) <= 0.5
                ]
                return {
                    "vpn_connected": False,
                    "notifications": general_notifs,
                    "vpn_required_count": len(all_notifs) - len(general_notifs),
                }
    return {"vpn_connected": is_vpn, "notifications": []}

@app.post("/api/v1/notifications/{notif_id}/read", tags=["notifications"])
async def mark_read(notif_id: str, request: Request, user: str = Depends(verify_token)):
    if not _is_vpn_client(request):
        raise HTTPException(403, "VPN connection required to manage notifications")
    from agent.alerts.internal_notification import InternalNotificationAlerter
    agent = get_agent()
    for a in agent._alerters:
        if isinstance(a, InternalNotificationAlerter):
            success = await a.mark_read(notif_id)
            if success: return {"status": "ok"}
    raise HTTPException(404, "Notification not found")

@app.post("/api/v1/notifications/clear", tags=["notifications"])
async def clear_notifications(request: Request, user: str = Depends(verify_token)):
    if not _is_vpn_client(request):
        raise HTTPException(403, "VPN connection required to manage notifications")
    from agent.alerts.internal_notification import InternalNotificationAlerter
    agent = get_agent()
    for a in agent._alerters:
        if isinstance(a, InternalNotificationAlerter):
            await a.clear_all()
            return {"status": "ok"}
    return {"status": "error"}

# ── WebSocket real-time feed ──────────────────────────────────────────────────

_ws_clients: List[Dict[str, Any]] = []


@app.websocket("/ws/events")
async def ws_events(websocket: WebSocket):
    await websocket.accept()
    
    # Check if client is on VPN (10.8.0.x)
    client_ip = websocket.client.host
    is_vpn = client_ip.startswith("10.8.0.") or client_ip == "127.0.0.1"
    
    client_entry = {"ws": websocket, "is_vpn": is_vpn}
    _ws_clients.append(client_entry)
    
    logger.info(f"WS Client connected from {client_ip} (VPN: {is_vpn})")
    
    try:
        while True:
            # Check WireGuard status for all employees
            from scripts.wireguard_manager import WireGuardManager
            wg = WireGuardManager()
            status_data = await wg.get_connection_statuses()
            
            await websocket.send_text(json.dumps({
                "type": "status_update",
                "data": status_data
            }))
            
            await asyncio.sleep(5)  # Update every 5 seconds
    except WebSocketDisconnect:
        pass
    finally:
        if client_entry in _ws_clients:
            _ws_clients.remove(client_entry)


async def broadcast_event(msg_dict: Dict[str, Any]) -> None:
    """Broadcast an event to all connected WebSocket clients."""
    dead = []
    for client in _ws_clients:
        ws = client["ws"]
        is_vpn = client["is_vpn"]
        
        # Security: Internal notifications (incidents) only sent to VPN clients
        if msg_dict.get("type") == "internal_notification" and not is_vpn:
            continue
            
        try:
            await ws.send_text(json.dumps(msg_dict))
        except Exception:
            dead.append(client)
            
    for d in dead:
        if d in _ws_clients:
            _ws_clients.remove(d)
