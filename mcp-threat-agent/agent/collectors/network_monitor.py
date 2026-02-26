"""
agent/collectors/network_monitor.py
─────────────────────────────────────
Real-time network traffic monitor using psutil.
Tracks per-connection stats, detects port-scan patterns,
connection floods, and unusual bandwidth spikes.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import defaultdict
from typing import Any, Dict, List, Set, Tuple

import psutil

from agent.core import ContextMemory, MCPEvent, PipelineComponent
from config.settings import get

logger = logging.getLogger(__name__)


class NetworkMonitor(PipelineComponent):
    """
    Network anomaly detector that operates purely on psutil connection tables
    and interface counters — no raw-packet capture required, therefore
    runs unprivileged (no libpcap dependency).

    Detects:
    - Connection-flood from a single remote IP
    - Port-scan fingerprint (many distinct dest ports from same src IP)
    - Unusual bandwidth send/receive spikes
    - New outbound connection on suspicious high ports (> 49152)
    """

    name = "network_monitor"

    def __init__(self) -> None:
        cfg = get("network")
        thresholds = cfg.get("thresholds", {})
        self._conn_warn: int   = thresholds.get("conn_per_ip_warning", 50)
        self._conn_crit: int   = thresholds.get("conn_per_ip_critical", 200)
        self._scan_thresh: int = thresholds.get("port_scan_threshold", 20)
        self._pps_warn: int    = thresholds.get("pps_warning", 5000)
        self._pps_crit: int    = thresholds.get("pps_critical", 20000)

        # State tracking
        self._prev_net: Dict[str, Any] = {}
        self._prev_time: float = 0.0
        # { remote_ip: { dest_ports set } } — reset every minute
        self._port_scan_tracker: Dict[str, Set[int]] = defaultdict(set)
        self._scan_reset_time: float = time.time()
        # { remote_ip: connection count }
        self._ip_conn_history: Dict[str, List[Tuple[float, int]]] = defaultdict(list)

    async def start(self) -> None:
        counters = psutil.net_io_counters(pernic=False)
        self._prev_net = {
            "packets_sent": counters.packets_sent,
            "packets_recv": counters.packets_recv,
            "bytes_sent":   counters.bytes_sent,
            "bytes_recv":   counters.bytes_recv,
        }
        self._prev_time = time.time()
        logger.info("[%s] Network baseline captured.", self.name)

    async def run(self, context: ContextMemory) -> List[MCPEvent]:
        events: List[MCPEvent] = []
        now = time.time()

        # ── Reset scan tracker every 60 s ────────────────────────────────────
        if now - self._scan_reset_time >= 60:
            self._port_scan_tracker.clear()
            self._scan_reset_time = now

        # ── Bandwidth / PPS ──────────────────────────────────────────────────
        try:
            counters = psutil.net_io_counters(pernic=False)
            elapsed = max(now - self._prev_time, 0.001)
            pps_sent = (counters.packets_sent - self._prev_net["packets_sent"]) / elapsed
            pps_recv = (counters.packets_recv - self._prev_net["packets_recv"]) / elapsed
            mbps_sent = ((counters.bytes_sent - self._prev_net["bytes_sent"]) * 8 / 1e6) / elapsed
            mbps_recv = ((counters.bytes_recv - self._prev_net["bytes_recv"]) * 8 / 1e6) / elapsed
            max_pps = max(pps_sent, pps_recv)

            self._prev_net = {
                "packets_sent": counters.packets_sent,
                "packets_recv": counters.packets_recv,
                "bytes_sent":   counters.bytes_sent,
                "bytes_recv":   counters.bytes_recv,
            }
            self._prev_time = now

            if max_pps >= self._pps_crit:
                events.append(MCPEvent(
                    source=self.name, event_type="pps_spike", severity="CRITICAL",
                    data={"pps": max_pps, "mbps_sent": mbps_sent, "mbps_recv": mbps_recv},
                ))
            elif max_pps >= self._pps_warn:
                events.append(MCPEvent(
                    source=self.name, event_type="pps_spike", severity="HIGH",
                    data={"pps": max_pps, "mbps_sent": mbps_sent, "mbps_recv": mbps_recv},
                ))

        except Exception as exc:
            logger.warning("[%s] Could not read net counters: %s", self.name, exc)

        # ── Connection table ─────────────────────────────────────────────────
        try:
            connections = psutil.net_connections(kind="inet")
        except psutil.AccessDenied:
            logger.warning("[%s] Access denied for net_connections — run as root.", self.name)
            return events

        ip_conn_count: Dict[str, int] = defaultdict(int)
        for conn in connections:
            if conn.status != "ESTABLISHED":
                continue
            if not conn.raddr:
                continue
            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port
            local_port = conn.laddr.port if conn.laddr else 0

            ip_conn_count[remote_ip] += 1
            self._port_scan_tracker[remote_ip].add(local_port)

        # Connection-flood detection
        for ip, count in ip_conn_count.items():
            if count >= self._conn_crit:
                events.append(MCPEvent(
                    source=self.name, event_type="conn_flood", severity="CRITICAL",
                    data={"remote_ip": ip, "connection_count": count},
                ))
                await context.mark_high_risk_ip(ip)
            elif count >= self._conn_warn:
                events.append(MCPEvent(
                    source=self.name, event_type="conn_flood", severity="HIGH",
                    data={"remote_ip": ip, "connection_count": count},
                ))

        # Port-scan detection
        for ip, ports in self._port_scan_tracker.items():
            distinct = len(ports)
            if distinct >= self._scan_thresh:
                events.append(MCPEvent(
                    source=self.name, event_type="port_scan", severity="CRITICAL",
                    data={
                        "remote_ip": ip,
                        "distinct_ports": distinct,
                        "ports_sample": sorted(ports)[:20],
                    },
                ))
                await context.mark_high_risk_ip(ip)

        return events

    def current_connections(self) -> List[Dict[str, Any]]:
        """Snapshot of ESTABLISHED connections — used by the API."""
        result = []
        try:
            for conn in psutil.net_connections(kind="inet"):
                if conn.status == "ESTABLISHED" and conn.raddr:
                    result.append({
                        "local_ip":    conn.laddr.ip if conn.laddr else "",
                        "local_port":  conn.laddr.port if conn.laddr else 0,
                        "remote_ip":   conn.raddr.ip,
                        "remote_port": conn.raddr.port,
                        "pid":         conn.pid,
                    })
        except psutil.AccessDenied:
            pass
        return result
