import os
import subprocess
import asyncio
import logging
import time
from typing import List, Dict

logger = logging.getLogger(__name__)

WG_CONF_PATH = "/etc/wireguard/wg0.conf"
SERVER_PRIVATE_KEY_PATH = "/etc/wireguard/server_private.key"
SERVER_PUBLIC_KEY_PATH = "/etc/wireguard/server_public.key"

class WireGuardManager:
    def __init__(self):
        pass

    def ensure_keys(self):
        """Generate server key pair if not exists."""
        if not os.path.exists(SERVER_PRIVATE_KEY_PATH):
            logger.info("Generating WireGuard server keys...")
            try:
                os.makedirs(os.path.dirname(SERVER_PRIVATE_KEY_PATH), exist_ok=True)
                
                # Use wg genkey directly
                priv_key = subprocess.check_output("wg genkey", shell=True).decode().strip()
                pub_key = subprocess.check_output(f"echo '{priv_key}' | wg pubkey", shell=True).decode().strip()
                
                # Write with restrictive permissions
                fd = os.open(SERVER_PRIVATE_KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, 'w') as f:
                    f.write(priv_key)
                
                with open(SERVER_PUBLIC_KEY_PATH, "w") as f:
                    f.write(pub_key)
                os.chmod(SERVER_PUBLIC_KEY_PATH, 0o644)
                
                logger.info("WireGuard keys generated successfully.")
            except Exception as e:
                logger.error(f"Failed to generate WG keys: {e}")

    async def update_config(self, employees: List):
        """Update wg0.conf and restart the interface."""
        self.ensure_keys()
        
        if not os.path.exists(SERVER_PRIVATE_KEY_PATH):
            logger.error("Cannot update config: server private key missing.")
            return

        with open(SERVER_PRIVATE_KEY_PATH, "r") as f:
            priv_key = f.read().strip()

        # Auto-detect the default outgoing network interface 
        # instead of hardcoding 'eth0' which may not exist everywhere
        default_iface = "eth0"
        try:
            result = subprocess.check_output(
                "ip route get 8.8.8.8 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"dev\") print $(i+1)}'",
                shell=True
            ).decode().strip()
            if result:
                default_iface = result
                logger.info(f"Detected default outgoing interface: {default_iface}")
        except Exception:
            logger.warning(f"Could not detect default interface, using {default_iface}")

        # Build server config with proper NAT and IP forwarding
        # CRITICAL: The PostUp enables IPv4 forwarding and MASQUERADE 
        # so VPN clients can route through the server to reach the internet.
        # The FORWARD rules allow traffic from/to wg0.
        # The MASQUERADE rule NATs the VPN traffic to the server's public IP.
        config = [
            "[Interface]",
            "Address = 10.8.0.1/24",
            "ListenPort = 51820",
            f"PrivateKey = {priv_key}",
            "SaveConfig = false",
            # PostUp: enable forwarding + add iptables rules
            f"PostUp = sysctl -w net.ipv4.ip_forward=1; "
            f"iptables -A FORWARD -i wg0 -j ACCEPT; "
            f"iptables -A FORWARD -o wg0 -j ACCEPT; "
            f"iptables -t nat -A POSTROUTING -o {default_iface} -s 10.8.0.0/24 -j MASQUERADE",
            # PostDown: clean up iptables rules
            f"PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; "
            f"iptables -D FORWARD -o wg0 -j ACCEPT; "
            f"iptables -t nat -D POSTROUTING -o {default_iface} -s 10.8.0.0/24 -j MASQUERADE",
            ""
        ]

        for emp in employees:
            # Check if emp is an object (from API) or dict (from elsewhere)
            pub_key = getattr(emp, 'public_key', None) or (emp.get('public_key') if isinstance(emp, dict) else None)
            name = getattr(emp, 'name', 'Unknown') or (emp.get('name') if isinstance(emp, dict) else 'Unknown')
            email = getattr(emp, 'email', '') or (emp.get('email') if isinstance(emp, dict) else '')
            wg_ip = getattr(emp, 'wireguard_ip', None) or (emp.get('wireguard_ip') if isinstance(emp, dict) else None)

            if pub_key:
                config.extend([
                    f"# Employee: {name} ({email})",
                    "[Peer]",
                    f"PublicKey = {pub_key}",
                    f"AllowedIPs = {wg_ip}/32",
                    ""
                ])

        try:
            # Create file with 600 permissions
            if os.path.exists(WG_CONF_PATH):
                os.chmod(WG_CONF_PATH, 0o600)
            
            fd = os.open(WG_CONF_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, 'w') as f:
                f.write("\n".join(config))
            
            logger.info(f"Updated {WG_CONF_PATH}")
        except Exception as e:
            logger.error(f"Failed to write WG config: {e}")
            return

        # Ensure IP forwarding is enabled at kernel level
        try:
            subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], 
                          capture_output=True, check=False)
        except Exception:
            pass

        logger.info("Restarting WireGuard interface wg0...")
        try:
            # Down command might fail if interface is not up, which is fine
            down_proc = await asyncio.create_subprocess_exec("wg-quick", "down", "wg0", 
                                                           stdout=asyncio.subprocess.DEVNULL,
                                                           stderr=asyncio.subprocess.DEVNULL)
            await down_proc.communicate()
        except Exception:
            pass
        
        up_proc = await asyncio.create_subprocess_exec("wg-quick", "up", "wg0",
                                                        stdout=asyncio.subprocess.PIPE,
                                                        stderr=asyncio.subprocess.PIPE)
        stdout, stderr = await up_proc.communicate()
        if up_proc.returncode != 0:
            err_msg = stderr.decode().strip()
            logger.error(f"Failed to bring up wg0: {err_msg}")
        else:
            logger.info("WireGuard interface wg0 is up.")

    async def get_connection_statuses(self) -> Dict[str, str]:
        """Check which peers are online via 'wg show wg0 latest-handshake'."""
        try:
            # Check if interface exists first
            if not os.path.exists("/sys/class/net/wg0"):
                return {}

            proc = await asyncio.create_subprocess_exec("wg", "show", "wg0", "latest-handshake",
                                                       stdout=asyncio.subprocess.PIPE,
                                                       stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await proc.communicate()
            
            if proc.returncode != 0:
                # Silently return empty if wg0 is not up
                return {}

            output = stdout.decode().strip()
            statuses = {}
            current_time = int(time.time())
            
            for line in output.splitlines():
                parts = line.split()
                if len(parts) == 2:
                    pub_key = parts[0]
                    try:
                        handshake_time = int(parts[1])
                        # If handshake was in the last 3 minutes, consider online
                        if handshake_time > 0 and (current_time - handshake_time) < 180:
                            statuses[pub_key] = "online"
                        else:
                            statuses[pub_key] = "offline"
                    except ValueError:
                        continue
            return statuses
        except Exception as e:
            logger.error(f"Error getting WG status: {e}")
            return {}

    def get_server_public_key(self):
        if os.path.exists(SERVER_PUBLIC_KEY_PATH):
            try:
                with open(SERVER_PUBLIC_KEY_PATH, "r") as f:
                    return f.read().strip()
            except Exception:
                return None
        return None

    def generate_client_config(self, client_ip: str, server_endpoint: str = "") -> str:
        """Generate a WireGuard client configuration with SPLIT TUNNELING.
        
        CRITICAL for internet access:
        - AllowedIPs is set to 10.8.0.0/24 ONLY
        - This means only traffic destined for the VPN subnet goes through the tunnel
        - Regular internet traffic (browsing, etc.) uses the client's normal gateway
        - If AllowedIPs were set to 0.0.0.0/0, ALL traffic would be routed to VPN,
          breaking internet if the server doesn't properly route/NAT that traffic
        """
        server_pub = self.get_server_public_key()
        if not server_pub:
            return "# ERROR: Server public key not available"
        
        if not server_endpoint:
            server_endpoint = os.environ.get("WG_SERVER_ENDPOINT", "<SERVER_PUBLIC_IP>:51820")
        
        config = f"""[Interface]
Address = {client_ip}/32
PrivateKey = <REPLACE_WITH_YOUR_PRIVATE_KEY>
# DNS is set to public resolvers so DNS works regardless of VPN state
DNS = 1.1.1.1, 8.8.8.8

[Peer]
PublicKey = {server_pub}
Endpoint = {server_endpoint}
# SPLIT TUNNELING: Only VPN subnet traffic goes through tunnel.
# Regular internet traffic uses your normal connection.
# DO NOT change this to 0.0.0.0/0 unless the server is configured
# to handle full tunnel mode with proper NAT.
AllowedIPs = 10.8.0.0/24
PersistentKeepalive = 25
"""
        return config

