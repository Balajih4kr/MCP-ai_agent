"""
agent/correlation/context_engine.py
────────────────────────────────────
Multi-source context correlation engine.

Unlike static rule-based IDS that evaluate individual events in isolation,
the MCP context engine clusters events within configurable time windows,
groups them by actor (IP / PID / user), and computes a composite threat
context that is richer than any single signal.

Key concepts
──────────────
• Temporal clustering  – events that co-occur within `correlation_window`
  seconds are grouped into an Incident.
• Actor pivoting       – if the same IP appears in both a network flood event
  and a log authentication failure, those signals reinforce each other.
• Context escalation   – an Incident's severity can only increase, never
  decrease, as more correlated events arrive.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set

from agent.core import ContextMemory, MCPEvent, PipelineComponent
from config.settings import get

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────────────
# Incident data class
# ──────────────────────────────────────────────────────────────────────────────

SEV_RANK = {"INFO": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

@dataclass
class Incident:
    id: str
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    severity: str = "INFO"
    actor_ips: Set[str] = field(default_factory=set)
    actor_pids: Set[int] = field(default_factory=set)
    actor_users: Set[str] = field(default_factory=set)
    sources: Set[str] = field(default_factory=set)
    event_count: int = 0
    composite_score: float = 0.0

    def absorb(self, event: MCPEvent) -> None:
        """Merge an event into this incident."""
        self.event_count += 1
        self.updated_at = time.time()
        self.sources.add(event.source)

        # Escalate severity (never downgrade)
        if SEV_RANK.get(event.severity, 0) > SEV_RANK.get(self.severity, 0):
            self.severity = event.severity

        # Extract actors
        data = event.data
        if "remote_ip" in data:
            self.actor_ips.add(data["remote_ip"])
        if "pid" in data:
            self.actor_pids.add(int(data["pid"]))
        if "user" in data:
            self.actor_users.add(str(data["user"]))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "severity": self.severity,
            "actor_ips": list(self.actor_ips),
            "actor_pids": list(self.actor_pids),
            "actor_users": list(self.actor_users),
            "sources": list(self.sources),
            "event_count": self.event_count,
            "composite_score": self.composite_score,
        }


# ──────────────────────────────────────────────────────────────────────────────
# Correlation engine
# ──────────────────────────────────────────────────────────────────────────────

class ContextCorrelationEngine(PipelineComponent):
    """
    Groups raw events into Incidents and emits synthetic correlation events
    when multi-source overlap is detected.

    Why this beats rule-based IDS
    ──────────────────────────────
    • A single SSH failure is INFO-level noise.
    • 10 SSH failures from the same IP within 30 s + a port scan from that
      IP → Incident escalated to CRITICAL automatically.
    • No static threshold tuning required; context window is dynamic.
    """

    name = "context_correlator"

    def __init__(self) -> None:
        cfg = get("context_memory")
        self._window: int = cfg.get("correlation_window", 60)
        self._active_incidents: Dict[str, Incident] = {}
        self._incident_counter = 0

    async def start(self) -> None:
        logger.info("[%s] Context correlation engine online.", self.name)

    async def run(self, context: ContextMemory) -> List[MCPEvent]:
        """Inspect recent context and emit correlated incident events."""
        recent = await context.get_recent(self._window)
        correlated_events: List[MCPEvent] = []

        if not recent:
            return correlated_events

        # --- Group events by actor IP ------------------------------------------
        ip_events: Dict[str, List[MCPEvent]] = {}
        for event in recent:
            ip = event.data.get("remote_ip")
            if ip:
                ip_events.setdefault(ip, []).append(event)

        for ip, evts in ip_events.items():
            sources = {e.source for e in evts}
            max_sev = max((SEV_RANK.get(e.severity, 0) for e in evts), default=0)

            # Multi-source overlap — this is the key context-awareness signal
            if len(sources) >= 2 and max_sev >= SEV_RANK["HIGH"]:
                incident = self._get_or_create_incident(ip)
                for e in evts:
                    incident.absorb(e)
                    e.correlated = True

                # Boost composite score based on source diversity
                diversity_bonus = (len(sources) - 1) * 0.15
                incident.composite_score = min(
                    1.0,
                    (max_sev / 3.0) + diversity_bonus + (min(len(evts), 20) / 100),
                )

                ce = self._make_incident_event(incident, ip)
                correlated_events.append(ce)

        # Expire stale incidents
        now = time.time()
        expired = [
            iid for iid, inc in self._active_incidents.items()
            if now - inc.updated_at > self._window * 3
        ]
        for iid in expired:
            del self._active_incidents[iid]

        return correlated_events

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _get_or_create_incident(self, actor_ip: str) -> Incident:
        if actor_ip not in self._active_incidents:
            self._incident_counter += 1
            self._active_incidents[actor_ip] = Incident(
                id=f"INC-{self._incident_counter:06d}"
            )
        return self._active_incidents[actor_ip]

    @staticmethod
    def _make_incident_event(incident: Incident, actor_ip: str) -> MCPEvent:
        return MCPEvent(
            source="context_correlator",
            event_type="correlated_incident",
            severity=incident.severity,
            threat_score=incident.composite_score,
            correlated=True,
            data=incident.to_dict(),
        )

    def active_incidents(self) -> List[Dict[str, Any]]:
        return [inc.to_dict() for inc in self._active_incidents.values()]
