import asyncio
import logging
import subprocess
import time
from typing import List, Dict, Set

from agent.core import MCPEvent, PipelineComponent
from scripts.wireguard_manager import WireGuardManager

logger = logging.getLogger(__name__)

class WireGuardCollector(PipelineComponent):
    """
    Monitors WireGuard interface for new connections and generates events.
    """
    name = "wireguard_collector"

    def __init__(self) -> None:
        self._manager = WireGuardManager()
        self._online_peers: Set[str] = set()

    async def run(self, context) -> List[MCPEvent]:
        new_events = []
        statuses = await self._manager.get_connection_statuses()
        
        current_online = {k for k, v in statuses.items() if v == 'online'}
        
        # Detect new connections
        for pub_key in current_online:
            if pub_key not in self._online_peers:
                logger.info(f"[VPN] New connection established: {pub_key}")
                new_events.append(MCPEvent(
                    source=self.name,
                    event_type="vpn_connection",
                    severity="HIGH",
                    data={
                        "public_key": pub_key,
                        "status": "online",
                        "message": f"Employee with public key {pub_key[:10]}... connected to VPN"
                    }
                ))
        
        # Detect disconnections
        for pub_key in self._online_peers:
            if pub_key not in current_online:
                logger.info(f"[VPN] Connection closed: {pub_key}")
                new_events.append(MCPEvent(
                    source=self.name,
                    event_type="vpn_disconnection",
                    severity="INFO",
                    data={
                        "public_key": pub_key,
                        "status": "offline",
                        "message": f"Employee with public key {pub_key[:10]}... disconnected from VPN"
                    }
                ))

        self._online_peers = current_online
        return new_events
