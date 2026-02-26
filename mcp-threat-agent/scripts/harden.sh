#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────
# scripts/harden.sh  –  Production Security Hardening
# ─────────────────────────────────────────────────────────────
set -euo pipefail
[[ $EUID -ne 0 ]] && echo "Run as root" && exit 1

echo "[harden] 1. Flush + default-deny iptables policy"
iptables -F INPUT
iptables -F FORWARD
iptables -P INPUT   DROP
iptables -P FORWARD DROP
iptables -P OUTPUT  ACCEPT
# Allow established sessions and loopback
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
# SSH (adjust port as needed)
iptables -A INPUT -p tcp --dport 22 -j ACCEPT
# Agent API + Dashboard
iptables -A INPUT -p tcp --dport 8000 -j ACCEPT
iptables -A INPUT -p tcp --dport 8080 -j ACCEPT
# WireGuard
iptables -A INPUT -p udp --dport 51820 -j ACCEPT
# Persist
apt-get install -y iptables-persistent -qq
netfilter-persistent save

echo "[harden] 2. Sysctl hardening"
tee /etc/sysctl.d/99-mcp-harden.conf <<'SYSCTL'
# Network hardening
net.ipv4.conf.all.rp_filter          = 1
net.ipv4.conf.default.rp_filter      = 1
net.ipv4.conf.all.accept_source_route= 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.conf.all.log_martians       = 1
net.ipv4.tcp_syncookies              = 1
net.ipv6.conf.all.disable_ipv6       = 0
# Kernel hardening
kernel.randomize_va_space            = 2
kernel.dmesg_restrict                = 1
kernel.kptr_restrict                 = 2
fs.protected_hardlinks               = 1
fs.protected_symlinks                = 1
SYSCTL
sysctl -p /etc/sysctl.d/99-mcp-harden.conf

echo "[harden] 3. fail2ban"
apt-get install -y fail2ban -qq
systemctl enable --now fail2ban

echo "[harden] 4. Disable unnecessary services"
for svc in avahi-daemon cups bluetooth; do
    systemctl disable --now "$svc" 2>/dev/null || true
done

echo "[harden] 5. SSH hardening"
sed -i \
    -e 's/#PermitRootLogin.*/PermitRootLogin no/' \
    -e 's/#PasswordAuthentication.*/PasswordAuthentication no/' \
    -e 's/#X11Forwarding.*/X11Forwarding no/' \
    /etc/ssh/sshd_config
systemctl restart sshd

echo "[harden] Done. Review /etc/iptables and /etc/sysctl.d/99-mcp-harden.conf"
