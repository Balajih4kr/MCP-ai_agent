# MCP-Based Context-Aware System Monitoring and Threat Detection Agent

> **Production-ready**, multi-layered, AI-powered security monitoring agent for Linux systems. Combines statistical and machine-learning anomaly detection with a context-aware correlation engine to detect real threats — not just rule-matching noise.

---

## Architecture Overview

```
┌──────────────────────────────────────────────────────────────────────┐
│                         MCP Agent Host                               │
│                                                                      │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────────────────┐    │
│  │ Log          │  │ Network      │  │ System Metrics          │    │
│  │ Collector   │  │ Monitor      │  │ Collector (psutil)      │    │
│  └──────┬──────┘  └──────┬───────┘  └────────────┬────────────┘    │
│         │                │                        │                  │
│         └────────────────┼────────────────────────┘                  │
│                          ▼                                           │
│           ┌──────────────────────────────┐                          │
│           │   Context Memory (MCP)       │  ← sliding window        │
│           │   ContextCorrelationEngine   │  ← multi-source fusion   │
│           └──────────────┬───────────────┘                          │
│                          ▼                                           │
│           ┌──────────────────────────────┐                          │
│           │   AnomalyDetector            │                          │
│           │   Tier1: EWMA/Z-score        │                          │
│           │   Tier2: Isolation Forest    │                          │
│           └──────────────┬───────────────┘                          │
│                          ▼                                           │
│           ┌──────────────────────────────┐                          │
│           │   ThreatScorer               │                          │
│           │   (weighted composite score) │                          │
│           └──────┬───────────────────────┘                          │
│                  │                                                    │
│          ┌───────┴──────────┐                                        │
│          ▼                  ▼                                         │
│  ┌──────────────┐  ┌────────────────────┐                           │
│  │ Response     │  │ Webhook Alerter    │                           │
│  │ Engine       │  │ (Slack/Discord)    │                           │
│  │ (iptables,   │  └────────────────────┘                           │
│  │  kill, stop) │                                                    │
│  └──────────────┘                                                    │
│                                                                      │
│  ┌────────────────────────────────────────┐                         │
│  │ FastAPI REST API (:8000)               │  ← JWT auth             │
│  │ Flask Dashboard  (:8080)               │  ← WebSocket live       │
│  └────────────────────────────────────────┘                         │
│                          │                                           │
│            WireGuard VPN tunnel (wg0)                                │
└──────────────────────────┼───────────────────────────────────────────┘
                           ▼
              [ Remote Dashboard / SIEM / SOC ]
```

## Key Modules

| Module | File | Purpose |
|--------|------|---------|
| Core Engine | `agent/core.py` | Orchestration, context memory, event model |
| Log Collector | `agent/collectors/log_collector.py` | inotify log tail, regex matching |
| Network Monitor | `agent/collectors/network_monitor.py` | PPS, connection flood, port-scan detection |
| System Metrics | `agent/collectors/system_metrics.py` | CPU/Mem/Disk/Process telemetry |
| Context Engine | `agent/correlation/context_engine.py` | Multi-source incident correlation |
| Anomaly Detector | `agent/detection/anomaly_detector.py` | EWMA + Isolation Forest |
| Threat Scorer | `agent/detection/threat_scorer.py` | Composite weighted scoring |
| Response Engine | `agent/response/response_engine.py` | iptables, kill, isolate |
| Webhook Sender | `agent/alerts/webhook_sender.py` | Slack/Discord/generic alerts |
| FastAPI | `api/main.py` | REST API + WebSocket |
| Dashboard | `dashboard/` | SPA frontend |

## Quick Start

### Docker (recommended)

```bash
git clone <repo> && cd mcp-threat-agent
cp .env.example .env
# Edit .env: set API_SECRET_KEY, DASHBOARD_USER, etc.
docker-compose up -d
```

- API:       http://localhost:8000/api/docs
- Dashboard: http://localhost:8080

### Bare-metal

```bash
sudo bash scripts/setup.sh
sudo bash scripts/harden.sh     # optional: harden OS
sudo systemctl start mcp-threat-agent
```

## Configuration

All configuration lives in `config/config.yaml`.  Secrets are injected
via environment variables (see `.env.example`).

Key settings:

```yaml
detection:
  isolation_forest:
    contamination: 0.05   # expected fraction of anomalies
  scoring:
    weights:
      log_anomaly:    0.30
      network_anomaly: 0.35
      behavioral:     0.20
      temporal:       0.15
    critical_threshold: 0.80

response:
  dry_run: true           # set false to enable live responses
```

## Context-Aware vs. Rule-Based Detection

| Capability | Traditional IDS (rule-based) | MCP Agent (context-aware) |
|------------|------------------------------|---------------------------|
| Detection method | Static signatures | ML anomaly + multi-source fusion |
| Alert correlation | None | Actor-pivoted incident clustering |
| False-positive rate | High | Reduced via composite threshold |
| Zero-day coverage | No | Yes (behavioural baseline deviation) |
| Temporal awareness | No | Yes (off-hours score boost) |
| Response | None / manual | Automated (iptables, kill, isolate) |

## API Authentication

```bash
# Get token
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/token \
  -d "username=admin&password=changeme" | jq -r .access_token)

# Use token
curl -H "Authorization: Bearer $TOKEN" http://localhost:8000/api/v1/metrics
```

## Threat Score Interpretation

| Score | Severity | Automatic Response |
|-------|----------|--------------------|
| 0.00 – 0.39 | INFO | None |
| 0.40 – 0.59 | MEDIUM | Alert webhook |
| 0.60 – 0.79 | HIGH | Alert + IP block |
| 0.80 – 1.00 | CRITICAL | Alert + IP block + process kill |

## WireGuard VPN

See [`wireguard/SETUP_GUIDE.md`](wireguard/SETUP_GUIDE.md) for complete
key generation, server/client configuration, and network restriction setup.

## Deployment Checklist

- [ ] Change all secrets in `.env`
- [ ] Set `response.dry_run: false` when ready for live mode
- [ ] Run `scripts/harden.sh` for OS-level hardening
- [ ] Configure WireGuard for encrypted agent↔dashboard communication
- [ ] Set minimum severity for each webhook destination
- [ ] Verify systemd service or Docker health-check is green
- [ ] Schedule log rotation (`logrotate` for `/var/log/mcp-agent.log`)

## Security Hardening Checklist

- [ ] iptables default-deny INPUT policy
- [ ] API only accessible via WireGuard subnet (10.8.0.0/24)
- [ ] JWT secret is `openssl rand -hex 32`, not default
- [ ] `PrivateKey` files chmod 600
- [ ] WireGuard keys rotated every 90 days
- [ ] Disable root SSH login
- [ ] Enable fail2ban
- [ ] sysctl: `net.ipv4.tcp_syncookies=1`, `kernel.randomize_va_space=2`

## Future Scope / Scalability

- **TimescaleDB** → replace SQLite for time-series metric storage at scale
- **Apache Kafka** → stream events from thousands of agents to central SIEM
- **MITRE ATT&CK mapping** → classify detected TTPs against ATT&CK matrix
- **Federated ML** → train Isolation Forest models across agents without sharing raw data
- **Cloud-native** → deploy via Kubernetes DaemonSet (one agent pod per node)
- **OpenTelemetry** → export metrics and traces to Grafana/Datadog

## License

MIT — For educational and security research purposes.
