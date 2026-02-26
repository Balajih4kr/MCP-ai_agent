"""
agent/collectors/system_metrics.py
────────────────────────────────────
Collects CPU, memory, disk, and process metrics using psutil.
Emits events when thresholds are breached.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List

import psutil

from agent.core import ContextMemory, MCPEvent, PipelineComponent
from config.settings import get

logger = logging.getLogger(__name__)


class SystemMetricsCollector(PipelineComponent):
    """
    Polls OS-level metrics every cycle and emits threshold-breach events.
    Tracks rolling baselines for adaptive alerting.
    """

    name = "system_metrics"

    # Soft defaults – overridden from config
    CPU_WARN = 80.0
    CPU_CRIT = 95.0
    MEM_WARN = 80.0
    MEM_CRIT = 95.0
    DISK_WARN = 85.0
    DISK_CRIT = 95.0

    def __init__(self) -> None:
        self._history: Dict[str, List[float]] = {"cpu": [], "mem": [], "disk": []}
        self._window = 60  # keep 60 samples for rolling mean

    async def start(self) -> None:
        logger.info("[%s] Initialising — performing initial psutil probe.", self.name)
        psutil.cpu_percent(interval=None)  # discard first (always 0.0)

    async def run(self, context: ContextMemory) -> List[MCPEvent]:
        events: List[MCPEvent] = []

        # ── CPU ──────────────────────────────────────────────────────────────
        cpu = psutil.cpu_percent(interval=1)
        self._record("cpu", cpu)
        if cpu >= self.CPU_CRIT:
            events.append(self._make_event(
                "metric_spike", "CRITICAL",
                {"metric": "cpu_percent", "value": cpu, "threshold": self.CPU_CRIT},
            ))
        elif cpu >= self.CPU_WARN:
            events.append(self._make_event(
                "metric_warning", "HIGH",
                {"metric": "cpu_percent", "value": cpu, "threshold": self.CPU_WARN},
            ))

        # ── Memory ───────────────────────────────────────────────────────────
        mem = psutil.virtual_memory()
        mem_pct = mem.percent
        self._record("mem", mem_pct)
        if mem_pct >= self.MEM_CRIT:
            events.append(self._make_event(
                "metric_spike", "CRITICAL",
                {"metric": "mem_percent", "value": mem_pct, "available_mb": mem.available // (1024**2)},
            ))
        elif mem_pct >= self.MEM_WARN:
            events.append(self._make_event(
                "metric_warning", "HIGH",
                {"metric": "mem_percent", "value": mem_pct},
            ))

        # ── Disk ─────────────────────────────────────────────────────────────
        disk = psutil.disk_usage("/")
        disk_pct = disk.percent
        self._record("disk", disk_pct)
        if disk_pct >= self.DISK_CRIT:
            events.append(self._make_event(
                "metric_spike", "CRITICAL",
                {"metric": "disk_percent", "value": disk_pct},
            ))
        elif disk_pct >= self.DISK_WARN:
            events.append(self._make_event(
                "metric_warning", "MEDIUM",
                {"metric": "disk_percent", "value": disk_pct},
            ))

        # ── Suspicious processes ─────────────────────────────────────────────
        for proc in psutil.process_iter(["pid", "name", "username", "cpu_percent", "status"]):
            try:
                info = proc.info
                if info["cpu_percent"] and info["cpu_percent"] > 90:
                    events.append(self._make_event(
                        "process_spike", "HIGH",
                        {
                            "pid": info["pid"],
                            "name": info["name"],
                            "user": info["username"],
                            "cpu": info["cpu_percent"],
                        },
                    ))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        return events

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _record(self, key: str, value: float) -> None:
        buf = self._history[key]
        buf.append(value)
        if len(buf) > self._window:
            self._history[key] = buf[-self._window:]

    def rolling_mean(self, key: str) -> float:
        buf = self._history.get(key, [])
        return sum(buf) / len(buf) if buf else 0.0

    def current_snapshot(self) -> Dict[str, Any]:
        """Latest system snapshot — used by the API layer."""
        mem = psutil.virtual_memory()
        disk = psutil.disk_usage("/")
        net = psutil.net_io_counters()
        load = psutil.getloadavg()
        return {
            "cpu_percent": psutil.cpu_percent(interval=None),
            "cpu_count": psutil.cpu_count(),
            "mem_percent": mem.percent,
            "mem_total_mb": mem.total // (1024**2),
            "mem_available_mb": mem.available // (1024**2),
            "disk_percent": disk.percent,
            "disk_total_gb": disk.total // (1024**3),
            "disk_free_gb": disk.free // (1024**3),
            "net_bytes_sent": net.bytes_sent,
            "net_bytes_recv": net.bytes_recv,
            "load_avg_1m": load[0],
            "load_avg_5m": load[1],
            "load_avg_15m": load[2],
            "uptime": int(time.time() - psutil.boot_time()),
            "timestamp": time.time(),
        }

    @staticmethod
    def _make_event(etype: str, severity: str, data: Dict[str, Any]) -> MCPEvent:
        return MCPEvent(
            source="system_metrics",
            event_type=etype,
            severity=severity,
            data=data,
        )
