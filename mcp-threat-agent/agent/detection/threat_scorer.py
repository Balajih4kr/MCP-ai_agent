"""
agent/detection/threat_scorer.py
──────────────────────────────────
Composite threat scoring system.

Combines signals from:
  - Log anomaly events
  - Network anomaly events
  - Behavioural indicators (process, user activity)
  - Temporal patterns (time-of-day, frequency)
  - Context correlation engine output
  - Historical high-risk IP flag

The final threat_score is a weighted sum normalised in [0, 1].
A confidence band is also computed indicating certainty of the score.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional

from agent.core import ContextMemory, MCPEvent, PipelineComponent
from config.settings import get

logger = logging.getLogger(__name__)

WEIGHT_DEFAULTS = {
    "log_anomaly":    0.30,
    "network_anomaly": 0.35,
    "behavioral":     0.20,
    "temporal":       0.15,
}


class ThreatScorer(PipelineComponent):
    """
    Reads the context window and computes a per-event composite threat score.

    Output:
      Each MCPEvent is annotated with .threat_score and .severity.
      Additionally emits a synthetic threat_assessment event reflecting the
      overall current threat posture of the host.
    """

    name = "threat_scorer"

    def __init__(self) -> None:
        cfg = get("detection", "scoring", default={})
        self._weights: Dict[str, float] = cfg.get("weights", WEIGHT_DEFAULTS)
        self._thresholds = {
            "critical": cfg.get("critical_threshold", 0.80),
            "high":     cfg.get("high_threshold", 0.60),
            "medium":   cfg.get("medium_threshold", 0.40),
        }
        # Tracks per-source contribution over past N cycles
        self._source_scores: Dict[str, float] = {
            "log_anomaly":     0.0,
            "network_anomaly": 0.0,
            "behavioral":      0.0,
            "temporal":        0.0,
        }

    async def start(self) -> None:
        logger.info("[%s] Threat scorer online.", self.name)

    async def run(self, context: ContextMemory) -> List[MCPEvent]:
        recent = await context.get_recent(60)
        if not recent:
            return []

        # Decay existing scores
        for key in self._source_scores:
            self._source_scores[key] *= 0.85

        # Extract per-dimension scores from recent events
        for event in recent:
            src_score = event.threat_score or self._base_score(event)

            if event.source in ("log_collector",):
                self._source_scores["log_anomaly"] = max(
                    self._source_scores["log_anomaly"], src_score
                )
            elif event.source in ("network_monitor",):
                self._source_scores["network_anomaly"] = max(
                    self._source_scores["network_anomaly"], src_score
                )
            elif event.source in ("system_metrics",) and event.event_type == "process_spike":
                self._source_scores["behavioral"] = max(
                    self._source_scores["behavioral"], src_score
                )
            elif event.source == "anomaly_detector":
                # Anomaly detector already combines both dims
                self._source_scores["log_anomaly"] = max(
                    self._source_scores["log_anomaly"],
                    event.data.get("statistical_score", 0.0),
                )
                self._source_scores["network_anomaly"] = max(
                    self._source_scores["network_anomaly"],
                    event.data.get("ml_score", 0.0),
                )
            elif event.source == "context_correlator":
                self._source_scores["behavioral"] = max(
                    self._source_scores["behavioral"],
                    event.data.get("composite_score", 0.0),
                )

        # Temporal score — attacks are more likely in off-hours
        hour = time.localtime().tm_hour
        self._source_scores["temporal"] = 0.3 if (hour < 6 or hour > 22) else 0.05

        # Weighted composite
        composite = sum(
            self._weights.get(dim, 0.0) * score
            for dim, score in self._source_scores.items()
        )
        composite = min(composite, 1.0)

        # Confidence: how many dimensions contributed meaningfully
        active_dims = sum(1 for s in self._source_scores.values() if s > 0.05)
        confidence = active_dims / len(self._source_scores)

        assessment = MCPEvent(
            source=self.name,
            event_type="threat_assessment",
            severity=self._severity(composite),
            threat_score=composite,
            data={
                "composite_score": composite,
                "confidence": confidence,
                "dimensions": dict(self._source_scores),
                "weights": dict(self._weights),
            },
        )

        # Annotate all recent events with the composite score
        for event in recent:
            if event.threat_score == 0.0:
                event.threat_score = self._base_score(event)

        return [assessment]

    @staticmethod
    def _base_score(event: MCPEvent) -> float:
        """Heuristic score based on severity label."""
        return {"INFO": 0.05, "MEDIUM": 0.30, "HIGH": 0.65, "CRITICAL": 0.90}.get(
            event.severity, 0.0
        )

    def _severity(self, score: float) -> str:
        if score >= self._thresholds["critical"]:
            return "CRITICAL"
        if score >= self._thresholds["high"]:
            return "HIGH"
        if score >= self._thresholds["medium"]:
            return "MEDIUM"
        return "INFO"

    def current_posture(self) -> Dict[str, Any]:
        composite = sum(
            self._weights.get(d, 0.0) * s for d, s in self._source_scores.items()
        )
        return {
            "composite_score": min(composite, 1.0),
            "severity": self._severity(min(composite, 1.0)),
            "dimensions": dict(self._source_scores),
        }
