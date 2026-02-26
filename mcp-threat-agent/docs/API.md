# MCP Threat Agent – REST API Reference

Base URL: `http://<host>:8000/api/v1`  
Auth: `Authorization: Bearer <JWT>`

---

## Authentication

### POST `/auth/token`
Obtain JWT access token.

**Request** (application/x-www-form-urlencoded):
```
username=admin&password=changeme
```
**Response:**
```json
{ "access_token": "eyJ...", "token_type": "bearer" }
```

---

## System

### GET `/health`
Liveness probe (unauthenticated).
```json
{ "status": "ok", "timestamp": 1708700000.0, "agent_running": true }
```

### GET `/metrics`
Current system snapshot: CPU, memory, disk, net I/O, load, uptime.
```json
{
  "cpu_percent": 12.5,
  "mem_percent": 63.2,
  "disk_percent": 44.0,
  "net_bytes_sent": 123456789,
  "net_bytes_recv": 987654321,
  "load_avg_1m": 0.54,
  "uptime": 86400
}
```

---

## Events

### GET `/events`
Paginated event log.

| Query param | Type | Default | Description |
|-------------|------|---------|-------------|
| `limit` | int | 100 | Max events returned (max 1000) |
| `severity` | str | — | Filter: `INFO`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `source` | str | — | Filter by source name |

```json
{
  "total": 42,
  "events": [{
    "source": "network_monitor",
    "event_type": "conn_flood",
    "timestamp": 1708700000.0,
    "severity": "CRITICAL",
    "threat_score": 0.87,
    "data": { "remote_ip": "10.0.0.5", "connection_count": 215 }
  }]
}
```

---

## Threats

### GET `/threats`
Current threat posture, active incidents, context stats.
```json
{
  "posture": {
    "composite_score": 0.72,
    "severity": "HIGH",
    "dimensions": {
      "log_anomaly": 0.65, "network_anomaly": 0.80,
      "behavioral": 0.40,  "temporal": 0.05
    }
  },
  "active_incidents": [{
    "id": "INC-000001",
    "severity": "CRITICAL",
    "actor_ips": ["192.168.1.100"],
    "sources": ["network_monitor", "log_collector"],
    "composite_score": 0.91,
    "event_count": 47
  }],
  "context": { "total_events": 1240, "high_risk_ips": 2 }
}
```

---

## Network

### GET `/network`
Active ESTABLISHED connections + currently blocked IPs.
```json
{
  "connections": [{ "local_ip":"0.0.0.0", "local_port":8000, "remote_ip":"10.8.0.2", "remote_port":52100, "pid":12345 }],
  "blocked_ips": [{ "ip":"1.2.3.4", "expires_in":3540, "expires_at":1708703600.0 }]
}
```

---

## Actions

### GET `/actions`
Response engine audit log (most recent first).

### POST `/actions/block`
Manually block an IP via iptables.
```json
{ "ip": "1.2.3.4", "reason": "manual" }
```
Response: `{ "status": "blocked", "ip": "1.2.3.4" }`

### POST `/actions/unblock`
Remove iptables block for an IP.
```json
{ "ip": "1.2.3.4" }
```

---

## Context

### GET `/context`
Context memory statistics + 10-event sample from recent window.

---

## WebSocket

### `ws://<host>:8000/ws/events`
Real-time event stream.

**Message format:**
```json
{ "type": "event", "data": { ...MCPEvent fields... } }
```

Keepalive ping every 30 s:
```json
{ "type": "ping" }
```
