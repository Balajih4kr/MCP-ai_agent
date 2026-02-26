"""
agent/detection/anomaly_detector.py
────────────────────────────────────
Two-tier anomaly detection:

  Tier 1 – Statistical (Z-score + EWMA)
    Fast, lightweight, runs every cycle.  Detects numeric metric outliers
    without requiring training data.

  Tier 2 – Machine Learning (Isolation Forest)
    Trains on rolling feature windows.  Provides a model-based anomaly
    score for multi-dimensional feature vectors extracted from context.

Both tiers emit a normalised anomaly_score in [0, 1].
"""

from __future__ import annotations

import asyncio
import logging
import math
import time
from collections import deque
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

try:
    from sklearn.ensemble import IsolationForest
    _SKLEARN_AVAILABLE = True
except ImportError:  # pragma: no cover
    _SKLEARN_AVAILABLE = False
    logging.getLogger(__name__).warning(
        "scikit-learn not installed — Isolation Forest disabled."
    )

from agent.core import ContextMemory, MCPEvent, PipelineComponent
from config.settings import get

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────────────
# Tier 1 — Statistical Detector
# ──────────────────────────────────────────────────────────────────────────────

class StatisticalDetector:
    """
    EWMA (Exponentially Weighted Moving Average) + Z-score anomaly detector.

    EWMA smooths out transient noise while remaining responsive to sustained
    deviations.  Z-score flags values more than N standard deviations from
    the rolling mean.
    """

    def __init__(self, alpha: float = 0.1, z_threshold: float = 3.0, window: int = 100) -> None:
        self._alpha = alpha
        self._z_thresh = z_threshold
        self._window = window
        self._ewma: Dict[str, float] = {}
        self._ewma_var: Dict[str, float] = {}
        self._history: Dict[str, deque] = {}

    def update(self, key: str, value: float) -> float:
        """
        Update state for metric `key` and return anomaly score in [0, 1].
        Score == 0 means normal; 1 means extreme outlier.
        """
        # Initialise
        if key not in self._ewma:
            self._ewma[key] = value
            self._ewma_var[key] = 0.0
            self._history[key] = deque(maxlen=self._window)
            self._history[key].append(value)
            return 0.0

        buf = self._history[key]
        buf.append(value)

        # EWMA update
        prev_ewma = self._ewma[key]
        self._ewma[key] += self._alpha * (value - prev_ewma)
        self._ewma_var[key] += self._alpha * ((value - prev_ewma) ** 2 - self._ewma_var[key])

        std = math.sqrt(max(self._ewma_var[key], 1e-9))
        z = abs(value - self._ewma[key]) / std

        # Sigmoid transform so score saturates gracefully
        score = 1.0 / (1.0 + math.exp(-0.5 * (z - self._z_thresh)))
        return min(score, 1.0)

    def all_ewma(self) -> Dict[str, float]:
        return dict(self._ewma)


# ──────────────────────────────────────────────────────────────────────────────
# Tier 2 — Isolation Forest (ML)
# ──────────────────────────────────────────────────────────────────────────────

class IsolationForestDetector:
    """
    Trains an Isolation Forest on rolling feature vectors extracted from
    the MCP context window.  Re-trains every `retrain_every` cycles when
    enough samples have accumulated.
    """

    MIN_SAMPLES = 50

    def __init__(
        self,
        n_estimators: int = 200,
        contamination: float = 0.05,
        retrain_every: int = 30,
        random_state: int = 42,
    ) -> None:
        if not _SKLEARN_AVAILABLE:
            raise RuntimeError("scikit-learn required for IsolationForestDetector.")
        self._model = IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            random_state=random_state,
            warm_start=False,
        )
        self._retrain_every = retrain_every
        self._cycle_count = 0
        self._training_data: List[List[float]] = []
        self._is_trained = False

    def _extract_features(self, events: List[MCPEvent]) -> Optional[List[float]]:
        """
        Build a fixed-length feature vector from a batch of events.
        Features chosen for orthogonality and low-correlation:
          [cpu_avg, mem_avg, pps_avg, conn_flood_count, log_match_count,
           process_spike_count, correlated_incident_count, max_threat_score]
        """
        if not events:
            return None

        cpu_vals, mem_vals, pps_vals = [], [], []
        conn_flood = log_match = proc_spike = corr_incident = 0
        max_score = 0.0

        for e in events:
            if e.event_type in ("metric_spike", "metric_warning"):
                metric = e.data.get("metric", "")
                val = e.data.get("value", 0.0)
                if metric == "cpu_percent":
                    cpu_vals.append(val)
                elif metric == "mem_percent":
                    mem_vals.append(val)
            elif e.event_type == "pps_spike":
                pps_vals.append(e.data.get("pps", 0.0))
            elif e.event_type == "conn_flood":
                conn_flood += 1
            elif e.event_type == "log_match":
                log_match += 1
            elif e.event_type == "process_spike":
                proc_spike += 1
            elif e.event_type == "correlated_incident":
                corr_incident += 1
            max_score = max(max_score, e.threat_score)

        return [
            sum(cpu_vals) / max(len(cpu_vals), 1),
            sum(mem_vals) / max(len(mem_vals), 1),
            sum(pps_vals) / max(len(pps_vals), 1),
            conn_flood,
            log_match,
            proc_spike,
            corr_incident,
            max_score,
        ]

    def train_or_update(self, events: List[MCPEvent]) -> None:
        fv = self._extract_features(events)
        if fv is None:
            return
        self._training_data.append(fv)

        self._cycle_count += 1
        if (
            self._cycle_count % self._retrain_every == 0
            and len(self._training_data) >= self.MIN_SAMPLES
        ):
            X = np.array(self._training_data[-2000:])  # cap at 2000
            self._model.fit(X)
            self._is_trained = True
            logger.info(
                "[IsolationForest] Retrained on %d samples.", len(X)
            )

    def score(self, events: List[MCPEvent]) -> float:
        """
        Returns [0, 1] anomaly score.  0 = normal, 1 = highly anomalous.
        Falls back to 0 if model not yet trained.
        """
        if not self._is_trained:
            return 0.0
        fv = self._extract_features(events)
        if fv is None:
            return 0.0
        raw = self._model.decision_function([fv])[0]
        # decision_function: negative → anomalous, positive → normal
        # Map to [0, 1]: lower is more anomalous
        score = 1.0 / (1.0 + math.exp(5 * raw))
        return float(min(max(score, 0.0), 1.0))


# ──────────────────────────────────────────────────────────────────────────────
# PipelineComponent wrapper
# ──────────────────────────────────────────────────────────────────────────────

class AnomalyDetector(PipelineComponent):
    """Combines Tier-1 (statistical) and Tier-2 (ML) detectors."""

    name = "anomaly_detector"

    # Weights for combining Tier-1 and Tier-2 scores
    W_STAT = 0.6
    W_ML   = 0.4

    def __init__(self) -> None:
        cfg = get("detection")
        stat_cfg = cfg.get("statistical", {})
        if_cfg   = cfg.get("isolation_forest", {})

        self._stat = StatisticalDetector(
            alpha=stat_cfg.get("ewma_alpha", 0.1),
            z_threshold=stat_cfg.get("zscore_threshold", 3.0),
        )
        self._use_ml = _SKLEARN_AVAILABLE
        if self._use_ml:
            self._ml = IsolationForestDetector(
                n_estimators=if_cfg.get("n_estimators", 200),
                contamination=if_cfg.get("contamination", 0.05),
                random_state=if_cfg.get("random_state", 42),
            )

    async def run(self, context: ContextMemory) -> List[MCPEvent]:
        recent = await context.get_recent(60)
        if not recent:
            return []

        ml_score = 0.0
        if self._use_ml:
            await asyncio.get_event_loop().run_in_executor(
                None, self._ml.train_or_update, recent
            )
            ml_score = await asyncio.get_event_loop().run_in_executor(
                None, self._ml.score, recent
            )

        # Per-metric statistical scores
        stat_scores = []
        for event in recent:
            if event.event_type in ("metric_spike", "metric_warning"):
                metric = event.data.get("metric", "unknown")
                value = float(event.data.get("value", 0.0))
                pct_score = self._stat.update(metric, value)
                stat_scores.append(pct_score)

        stat_score = max(stat_scores) if stat_scores else 0.0
        combined = self.W_STAT * stat_score + self.W_ML * ml_score

        if combined > 0.01:
            event = MCPEvent(
                source=self.name,
                event_type="anomaly_detected",
                severity=self._severity(combined),
                threat_score=combined,
                data={
                    "statistical_score": stat_score,
                    "ml_score": ml_score,
                    "combined_score": combined,
                    "events_analyzed": len(recent),
                },
            )
            return [event]
        return []

    @staticmethod
    def _severity(score: float) -> str:
        if score >= 0.80:
            return "CRITICAL"
        if score >= 0.60:
            return "HIGH"
        if score >= 0.40:
            return "MEDIUM"
        return "INFO"
