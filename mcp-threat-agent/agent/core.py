"""
agent/core.py
─────────────
MCP Agent Core Engine

The Model Context Protocol (MCP) agent maintains a rolling "context window"
of system events. All collectors feed into this engine asynchronously; the
correlation and detection pipeline is triggered on each ingestion cycle.
"""

from __future__ import annotations

import asyncio
import logging
import signal
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Coroutine, Dict, List, Optional

from config.settings import get

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────────────
# Event model (shared between collectors)
# ──────────────────────────────────────────────────────────────────────────────

@dataclass
class MCPEvent:
    """Normalized event envelope passed through the pipeline."""

    source: str                          # collector name
    event_type: str                      # log_match | metric_spike | net_anomaly …
    timestamp: float = field(default_factory=time.time)
    severity: str = "INFO"              # INFO | MEDIUM | HIGH | CRITICAL
    data: Dict[str, Any] = field(default_factory=dict)
    threat_score: float = 0.0
    correlated: bool = False
    response_taken: Optional[str] = None

    def as_dict(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "event_type": self.event_type,
            "timestamp": self.timestamp,
            "severity": self.severity,
            "data": self.data,
            "threat_score": self.threat_score,
            "correlated": self.correlated,
            "response_taken": self.response_taken,
        }


# ──────────────────────────────────────────────────────────────────────────────
# MCP Context Memory
# ──────────────────────────────────────────────────────────────────────────────

class ContextMemory:
    """
    Sliding-window circular buffer that holds the agent's current situational
    awareness.  Consumers query this to build feature vectors or apply rules
    across multiple correlated signals.
    """

    def __init__(self, max_events: int = 10_000, retention: int = 3600):
        self._max_events = max_events
        self._retention = retention           # seconds
        self._events: List[MCPEvent] = []
        self._high_risk_ips: Dict[str, float] = {}   # ip → expiry timestamp
        self._lock = asyncio.Lock()

    async def ingest(self, event: MCPEvent) -> None:
        async with self._lock:
            self._events.append(event)
            self._evict()

    def _evict(self) -> None:
        cutoff = time.time() - self._retention
        self._events = [e for e in self._events if e.timestamp > cutoff]
        if len(self._events) > self._max_events:
            self._events = self._events[-self._max_events:]

    async def get_recent(self, seconds: int, source: Optional[str] = None) -> List[MCPEvent]:
        async with self._lock:
            cutoff = time.time() - seconds
            return [
                e for e in self._events
                if e.timestamp > cutoff and (source is None or e.source == source)
            ]

    async def mark_high_risk_ip(self, ip: str, ttl: int = 86400) -> None:
        async with self._lock:
            self._high_risk_ips[ip] = time.time() + ttl

    async def is_high_risk_ip(self, ip: str) -> bool:
        async with self._lock:
            expiry = self._high_risk_ips.get(ip)
            if expiry and expiry > time.time():
                return True
            self._high_risk_ips.pop(ip, None)
            return False

    async def stats(self) -> Dict[str, Any]:
        async with self._lock:
            return {
                "total_events": len(self._events),
                "high_risk_ips": len(self._high_risk_ips),
            }


# ──────────────────────────────────────────────────────────────────────────────
# Pipeline component protocol
# ──────────────────────────────────────────────────────────────────────────────

class PipelineComponent:
    """Base class for all pluggable pipeline stages."""

    name: str = "base"

    async def start(self) -> None:  # noqa: D401
        """Called once when the agent starts."""

    async def stop(self) -> None:
        """Called when the agent shuts down."""

    async def run(self, context: ContextMemory) -> List[MCPEvent]:
        """Return new events produced during this cycle."""
        return []


# ──────────────────────────────────────────────────────────────────────────────
# Core Agent Engine
# ──────────────────────────────────────────────────────────────────────────────

class MCPAgent:
    """
    Orchestrates all pipeline components is an asyncio event loop.

    Flow per cycle:
      1. Each collector yields raw events.
      2. Events are fed into ContextMemory.
      3. Correlation engine annotates related events.
      4. Threat detector scores every new event.
      5. Response engine acts on high-score events.
      6. Webhook sender dispatches alerts.
    """

    def __init__(self) -> None:
        cfg = get("agent")
        self.name: str = cfg.get("name", "mcp-agent")
        self.poll_interval: int = int(cfg.get("poll_interval", 5))
        self.context = ContextMemory(
            max_events=get("context_memory", "max_events", default=10_000),
            retention=get("context_memory", "retention_seconds", default=3600),
        )

        # Registered pipeline stages – order matters
        self._collectors: List[PipelineComponent] = []
        self._correlators: List[PipelineComponent] = []
        self._detectors: List[PipelineComponent] = []
        self._responders: List[PipelineComponent] = []
        self._alerters: List[PipelineComponent] = []

        # All events produced this session (for API exposure)
        self.event_log: List[MCPEvent] = []
        self._running = False
        self._shutdown_event = asyncio.Event()

    # ── Registration helpers ────────────────────────────────────────────────

    def register_collector(self, c: PipelineComponent) -> None:
        self._collectors.append(c)

    def register_correlator(self, c: PipelineComponent) -> None:
        self._correlators.append(c)

    def register_detector(self, c: PipelineComponent) -> None:
        self._detectors.append(c)

    def register_responder(self, c: PipelineComponent) -> None:
        self._responders.append(c)

    def register_alerter(self, c: PipelineComponent) -> None:
        self._alerters.append(c)

    # ── Lifecycle ───────────────────────────────────────────────────────────

    async def _start_all(self) -> None:
        all_components = (
            self._collectors + self._correlators +
            self._detectors + self._responders + self._alerters
        )
        await asyncio.gather(*[c.start() for c in all_components])
        logger.info("[%s] All pipeline components started.", self.name)

    async def _stop_all(self) -> None:
        all_components = (
            self._collectors + self._correlators +
            self._detectors + self._responders + self._alerters
        )
        await asyncio.gather(*[c.stop() for c in all_components])
        logger.info("[%s] All pipeline components stopped.", self.name)

    # ── Main loop ───────────────────────────────────────────────────────────

    async def _cycle(self) -> None:
        """Execute one full collection → detection → response cycle."""
        new_events: List[MCPEvent] = []

        # 1. Collect
        for collector in self._collectors:
            try:
                events = await collector.run(self.context)
                new_events.extend(events)
            except Exception as exc:
                logger.error("[Collector:%s] %s", collector.name, exc, exc_info=True)

        # 2. Ingest into context memory
        for event in new_events:
            await self.context.ingest(event)

        # 3. Correlate
        for correlator in self._correlators:
            try:
                correlated = await correlator.run(self.context)
                new_events.extend(correlated)
            except Exception as exc:
                logger.error("[Correlator:%s] %s", correlator.name, exc, exc_info=True)

        # 4. Detect / Score
        scored_events: List[MCPEvent] = []
        for detector in self._detectors:
            try:
                scored = await detector.run(self.context)
                scored_events.extend(scored)
            except Exception as exc:
                logger.error("[Detector:%s] %s", detector.name, exc, exc_info=True)

        # Merge scores back onto new_events and ingest scored events
        event_map = {id(e): e for e in new_events}
        for se in scored_events:
            original = event_map.get(id(se))
            if original:
                original.threat_score = se.threat_score
                original.severity = se.severity

        all_actionable = [e for e in new_events if e.threat_score > 0]

        # 5. Respond
        for responder in self._responders:
            try:
                await responder.run(self.context)
            except Exception as exc:
                logger.error("[Responder:%s] %s", responder.name, exc, exc_info=True)

        # 6. Alert
        high_priority = [
            e for e in all_actionable
            if e.severity in ("HIGH", "CRITICAL")
        ]
        for alerter in self._alerters:
            try:
                for event in high_priority:
                    await alerter.handle_event(event)  # type: ignore[attr-defined]
            except Exception as exc:
                logger.error("[Alerter:%s] %s", alerter.name, exc, exc_info=True)

        # Append to session log (cap at 50k)
        self.event_log.extend(new_events)
        if len(self.event_log) > 50_000:
            self.event_log = self.event_log[-50_000:]

        if new_events:
            logger.debug("[%s] Cycle complete — %d new events.", self.name, len(new_events))

    async def run(self) -> None:
        """Start the agent and block until shutdown signal."""
        self._running = True
        await self._start_all()

        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.add_signal_handler(sig, self._shutdown_event.set)

        logger.info("[%s] Agent running — poll interval: %ds", self.name, self.poll_interval)

        try:
            while not self._shutdown_event.is_set():
                cycle_start = time.monotonic()
                await self._cycle()
                elapsed = time.monotonic() - cycle_start
                sleep_for = max(0.0, self.poll_interval - elapsed)
                try:
                    await asyncio.wait_for(
                        asyncio.shield(self._shutdown_event.wait()),
                        timeout=sleep_for,
                    )
                except asyncio.TimeoutError:
                    pass
        finally:
            await self._stop_all()
            self._running = False
            logger.info("[%s] Shutdown complete.", self.name)
