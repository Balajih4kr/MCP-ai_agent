## MCP Agent – WireGuard VPN Setup Guide

### Overview

WireGuard secures all communication between distributed MCP agents and the central
dashboard server through a high-performance, cryptographically modern VPN tunnel.

### Architecture

```
[ MCP Agent Host ]                    [ Dashboard Server ]
   wg0 10.8.0.2/32   ←──── UDP 51820 ────→  wg0 10.8.0.1/24
```

---

### 1. Install WireGuard

```bash
# Debian/Ubuntu
apt-get install -y wireguard wireguard-tools

# CentOS/RHEL 8+
dnf install -y wireguard-tools
```

---

### 2. Generate Key Pairs

**On each host (server AND agent):**
```bash
cd /etc/wireguard
umask 077

# Private key (never share)
wg genkey | tee server_private.key
# Public key (share with peer)
wg pubkey < server_private.key > server_public.key

cat server_private.key   # → SERVER_PRIVATE_KEY
cat server_public.key    # → SERVER_PUBLIC_KEY
```

---

### 3. Server Configuration (`/etc/wireguard/wg0.conf` on Dashboard Server)

```ini
[Interface]
Address    = 10.8.0.1/24
ListenPort = 51820
PrivateKey = <SERVER_PRIVATE_KEY>

# IP forwarding (for routing)
PostUp   = iptables -A FORWARD -i wg0 -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE

# ── Agent peer entries (one per monitored host) ──────────────
[Peer]
# Agent Host 1
PublicKey  = <AGENT_1_PUBLIC_KEY>
AllowedIPs = 10.8.0.2/32

[Peer]
# Agent Host 2
PublicKey  = <AGENT_2_PUBLIC_KEY>
AllowedIPs = 10.8.0.3/32
```

---

### 4. Agent Configuration (`/etc/wireguard/wg0.conf` on Agent Host)

```ini
[Interface]
Address    = 10.8.0.2/32
PrivateKey = <AGENT_PRIVATE_KEY>
DNS        = 1.1.1.1

[Peer]
PublicKey           = <SERVER_PUBLIC_KEY>
Endpoint            = <SERVER_PUBLIC_IP>:51820
AllowedIPs          = 10.8.0.0/24
PersistentKeepalive = 25
```

---

### 5. Enable and Start

```bash
# Enable kernel module
modprobe wireguard

# Start on both server and agent
systemctl enable --now wg-quick@wg0

# Verify
wg show
ping 10.8.0.1   # from agent → server
```

---

### 6. Restrict API to WireGuard Network

Edit `config/config.yaml`:
```yaml
api:
  whitelist_cidrs:
    - "10.8.0.0/24"
```

Or restrict at iptables level:
```bash
# Only allow API access from WireGuard peers
iptables -I INPUT -p tcp --dport 8000 -s 10.8.0.0/24 -j ACCEPT
iptables -I INPUT -p tcp --dport 8000 ! -s 10.8.0.0/24 -j DROP
```

---

### 7. Key Rotation

Rotate keys every 90 days:
```bash
# Generate new keypair
wg genkey | tee /etc/wireguard/new_private.key | wg pubkey > /etc/wireguard/new_public.key

# Update config, restart
systemctl restart wg-quick@wg0
```

---

### Security Checklist

- [ ] Private keys stored with `chmod 600`
- [ ] Pre-shared keys enabled (extra layer of symmetric encryption)
- [ ] Server firewall allows UDP 51820 only from known agent IPs
- [ ] API restricted to WireGuard subnet (`10.8.0.0/24`)
- [ ] Key rotation policy documented and scheduled
