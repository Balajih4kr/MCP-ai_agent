#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
# scripts/setup.sh  –  MCP Threat Agent – Linux Setup Script
# Run as root on Ubuntu 22.04 / Debian 12
# ─────────────────────────────────────────────────────────────
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERR]${NC}   $*" >&2; exit 1; }

[[ $EUID -ne 0 ]] && error "Run as root."

APP_DIR="/opt/mcp-threat-agent"
DATA_DIR="/var/lib/mcp-agent"
LOG_FILE="/var/log/mcp-agent.log"
SERVICE_USER="mcpagent"
PYTHON_MIN="3.10"

info "=== MCP Threat Detection Agent – Setup ==="

# ── 1. System packages ───────────────────────────────────────
info "Installing system dependencies…"
apt-get update -qq
apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv python3-dev \
    iptables iproute2 wireguard wireguard-tools \
    libssl-dev libffi-dev build-essential \
    curl git procps lsof net-tools

# ── 2. Create service user ───────────────────────────────────
info "Creating service user '${SERVICE_USER}'…"
if ! id "$SERVICE_USER" &>/dev/null; then
    useradd --system --no-create-home \
            --shell /usr/sbin/nologin \
            --comment "MCP Threat Agent" \
            "$SERVICE_USER"
fi

# ── 3. Application directory ─────────────────────────────────
info "Setting up application at ${APP_DIR}…"
mkdir -p "$APP_DIR" "$DATA_DIR"
cp -r . "$APP_DIR/"
chown -R "$SERVICE_USER:$SERVICE_USER" "$APP_DIR" "$DATA_DIR"

# ── 4. Python virtualenv ─────────────────────────────────────
info "Creating Python virtual environment…"
python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --upgrade pip wheel
"$APP_DIR/venv/bin/pip" install -r "$APP_DIR/requirements.txt"

# ── 5. Log file ──────────────────────────────────────────────
touch "$LOG_FILE"
chown "$SERVICE_USER:$SERVICE_USER" "$LOG_FILE"

# ── 6. Environment file ──────────────────────────────────────
info "Creating /etc/mcp-agent.env (fill in secrets before starting)…"
cat > /etc/mcp-agent.env <<'ENV'
API_SECRET_KEY=CHANGE_ME_USE_openssl_rand_-hex_32
DASHBOARD_USER=admin
DASHBOARD_PASSWORD_HASH=CHANGE_ME_plaintext_or_bcrypt_hash
SLACK_WEBHOOK_URL=
DISCORD_WEBHOOK_URL=
WG_SERVER_ENDPOINT=
WG_CLIENT_PRIVATE_KEY=
WG_SERVER_PUBLIC_KEY=
ENV
chmod 600 /etc/mcp-agent.env

# ── 7. Systemd service ───────────────────────────────────────
info "Installing systemd service…"
cat > /etc/systemd/system/mcp-threat-agent.service <<EOF
[Unit]
Description=MCP Context-Aware Threat Detection Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
WorkingDirectory=${APP_DIR}
EnvironmentFile=/etc/mcp-agent.env
ExecStart=${APP_DIR}/venv/bin/python main.py
Restart=on-failure
RestartSec=10
StandardOutput=append:${LOG_FILE}
StandardError=append:${LOG_FILE}

# Hardening
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=${DATA_DIR} /var/log /run
AmbientCapabilities=CAP_NET_ADMIN CAP_SYS_PTRACE
CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_PTRACE

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable mcp-threat-agent

info "=== Setup complete! ==="
info "Edit /etc/mcp-agent.env, then:"
info "  systemctl start mcp-threat-agent"
info "  systemctl status mcp-threat-agent"
info "Dashboard: http://<host>:8080"
info "API:       http://<host>:8000/api/docs"
