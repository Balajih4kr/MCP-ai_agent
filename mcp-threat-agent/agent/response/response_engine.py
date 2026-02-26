"""
agent/response/response_engine.py
───────────────────────────────────
Automated threat response engine.

Supported actions (all gate-kept by configurable min_threat_score):
  1. kill_process  – SIGKILL a suspicious PID
  2. block_ip      – Insert iptables DROP rule + record ban
  3. isolate_svc   – systemctl stop <service>

Operates in dry_run mode when configured — logs actions without executing.
All actions are idempotent and logged with a structured audit trail.
"""

from __future__ import annotations

import asyncio
import logging
import subprocess
import time
from typing import Any, Dict, List, Optional, Set

import psutil

from agent.core import ContextMemory, MCPEvent, PipelineComponent
from config.settings import get

logger = logging.getLogger(__name__)


class ResponseEngine(PipelineComponent):
    """
    Consumes high-threat events from context memory and dispatches
    the appropriate automated response.
    """

    name = "response_engine"

    def __init__(self) -> None:
        cfg = get("response")
        self._enabled: bool  = cfg.get("enabled", True)
        self._dry_run: bool  = cfg.get("dry_run", True)  # safe default

        actions = cfg.get("actions", {})
        self._kill_min:   float = actions.get("kill_process", {}).get("min_threat_score", 0.85)
        self._block_min:  float = actions.get("block_ip",     {}).get("min_threat_score", 0.70)
        self._isolate_min:float = actions.get("isolate_service", {}).get("min_threat_score", 0.90)
        self._ban_dur:    int   = actions.get("block_ip", {}).get("ban_duration", 3600)
        self._chain: str        = actions.get("block_ip", {}).get("chain", "INPUT")

        self._whitelist_ips: Set[str]   = set(cfg.get("whitelist_ips", []))
        self._whitelist_procs: Set[str] = set(cfg.get("whitelist_processes", []))

        self._blocked_ips: Dict[str, float] = {}   # ip → block expiry
        self._action_log: List[Dict[str, Any]] = []

    async def start(self) -> None:
        mode = "DRY-RUN" if self._dry_run else "LIVE"
        logger.info("[%s] Response engine online — mode: %s.", self.name, mode)

    async def run(self, context: ContextMemory) -> List[MCPEvent]:
        if not self._enabled:
            return []

        recent = await context.get_recent(30)
        acted_events: List[MCPEvent] = []

        for event in recent:
            score = event.threat_score
            data  = event.data

            # ── Block IP ───────────────────────────────────────────────────
            remote_ip = data.get("remote_ip")
            if remote_ip and score >= self._block_min:
                if remote_ip not in self._whitelist_ips:
                    result = await self._block_ip(remote_ip, score)
                    if result:
                        event.response_taken = f"block_ip:{remote_ip}"
                        acted_events.append(event)

            # ── Kill process ───────────────────────────────────────────────
            pid = data.get("pid")
            proc_name = data.get("name", "")
            if pid and score >= self._kill_min:
                if proc_name not in self._whitelist_procs:
                    result = await self._kill_process(int(pid), proc_name, score)
                    if result:
                        event.response_taken = f"kill_pid:{pid}"
                        acted_events.append(event)

        return acted_events

    # ── Response actions ──────────────────────────────────────────────────────

    async def _block_ip(self, ip: str, score: float) -> bool:
        """Add iptables DROP rule for `ip`.  Returns True if action was taken."""
        now = time.time()
        expiry = self._blocked_ips.get(ip, 0)
        if expiry > now:
            return False  # already blocked

        self._blocked_ips[ip] = now + self._ban_dur
        cmd = [
            "iptables", "-I", self._chain, "1",
            "-s", ip, "-j", "DROP",
            "-m", "comment", "--comment", f"mcp-agent-ban-{int(now)}"
        ]
        return await self._exec(cmd, f"block_ip:{ip}", {"ip": ip, "score": score})

    async def _kill_process(self, pid: int, name: str, score: float) -> bool:
        """Send SIGKILL to `pid`.  Returns True if action was taken."""
        try:
            proc = psutil.Process(pid)
        except psutil.NoSuchProcess:
            return False

        cmd = ["kill", "-9", str(pid)]
        return await self._exec(cmd, f"kill_process:{name}({pid})", {"pid": pid, "name": name, "score": score})

    async def _isolate_service(self, service: str, score: float) -> bool:
        """Stop a systemd service.  Returns True if action was taken."""
        cmd = ["systemctl", "stop", service]
        return await self._exec(cmd, f"isolate_service:{service}", {"service": service, "score": score})

    async def _exec(self, cmd: List[str], label: str, meta: Dict[str, Any]) -> bool:
        """Execute OS command (or log only in dry-run).  Returns True on success."""
        record: Dict[str, Any] = {
            "action": label,
            "cmd": " ".join(cmd),
            "timestamp": time.time(),
            "dry_run": self._dry_run,
            **meta,
        }

        if self._dry_run:
            logger.warning("[%s] DRY-RUN — would execute: %s", self.name, " ".join(cmd))
            record["status"] = "dry_run"
            self._action_log.append(record)
            return True

        try:
            result = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await result.communicate()
            rc = result.returncode
            record["returncode"] = rc
            record["stderr"] = stderr.decode(errors="replace").strip()
            record["status"] = "success" if rc == 0 else "failed"
            if rc != 0:
                logger.error("[%s] Command failed (%d): %s", self.name, rc, record["stderr"])
            else:
                logger.warning("[%s] Executed: %s", self.name, label)
        except Exception as exc:
            logger.error("[%s] Exception executing '%s': %s", self.name, label, exc)
            record["status"] = "error"
            record["error"] = str(exc)

        self._action_log.append(record)
        return record.get("status") == "success"

    # ── Public API helpers ────────────────────────────────────────────────────

    def blocked_ips(self) -> List[Dict[str, Any]]:
        now = time.time()
        return [
            {"ip": ip, "expires_in": int(expiry - now), "expires_at": expiry}
            for ip, expiry in self._blocked_ips.items()
            if expiry > now
        ]

    def action_log(self) -> List[Dict[str, Any]]:
        return list(reversed(self._action_log[-500:]))
