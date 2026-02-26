"""
agent/alerts/webhook_sender.py
────────────────────────────────
Secure webhook alert dispatcher.

Features:
  - Async HTTP via aiohttp (non-blocking)
  - HMAC-SHA256 request signing
  - Retry logic with exponential back-off
  - Payload templating per webhook type (Slack, Discord, generic)
  - Minimum severity gate
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import time
from typing import Any, Dict, List, Optional

import aiohttp

from agent.core import MCPEvent, PipelineComponent
from config.settings import get

logger = logging.getLogger(__name__)

SEV_RANK = {"INFO": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

COLOUR_MAP = {
    "INFO":     "#36a64f",
    "MEDIUM":   "#f0c300",
    "HIGH":     "#e05000",
    "CRITICAL": "#cc0000",
}


class WebhookSender(PipelineComponent):
    """
    Reads high-priority events from the event queue and dispatches
    webhook notifications to configured endpoints.
    """

    name = "webhook_sender"

    def __init__(self) -> None:
        self._hooks_cfg: List[Dict[str, Any]] = get("webhooks") or []
        self._session: Optional[aiohttp.ClientSession] = None
        self._pending_events: asyncio.Queue = asyncio.Queue(maxsize=500)

    async def start(self) -> None:
        self._session = aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=15),
            headers={"User-Agent": "mcp-threat-agent/1.0"},
        )
        logger.info("[%s] Webhook sender online — %d hook(s) configured.", self.name, len(self._hooks_cfg))

    async def stop(self) -> None:
        if self._session:
            await self._session.close()

    async def handle_event(self, event: MCPEvent) -> None:
        """Push an event into the pending queue (non-blocking)."""
        try:
            self._pending_events.put_nowait(event)
        except asyncio.QueueFull:
            logger.warning("[%s] Alert queue full — dropping event.", self.name)

    async def run(self, context) -> List[MCPEvent]:  # type: ignore[override]
        """Flush pending alerts."""
        tasks = []
        while not self._pending_events.empty():
            try:
                event = self._pending_events.get_nowait()
            except asyncio.QueueEmpty:
                break
            for hook_cfg in self._hooks_cfg:
                if not hook_cfg.get("enabled", False):
                    continue
                min_sev = hook_cfg.get("min_severity", "HIGH")
                if SEV_RANK.get(event.severity, 0) < SEV_RANK.get(min_sev, 0):
                    continue
                tasks.append(self._dispatch(hook_cfg, event))

        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        return []

    # ── Dispatch logic ────────────────────────────────────────────────────────

    async def _dispatch(self, hook_cfg: Dict[str, Any], event: MCPEvent) -> None:
        name = hook_cfg.get("name", "unnamed")
        url  = hook_cfg.get("url", "")
        if not url:
            return

        payload = self._build_payload(name, event)
        headers = dict(hook_cfg.get("headers", {}))
        headers["Content-Type"] = "application/json"

        # Optional HMAC signing
        secret = hook_cfg.get("signing_secret")
        if secret:
            body_bytes = json.dumps(payload).encode()
            sig = hmac.new(secret.encode(), body_bytes, hashlib.sha256).hexdigest()
            headers["X-MCP-Signature"] = f"sha256={sig}"

        for attempt in range(3):
            try:
                async with self._session.post(url, json=payload, headers=headers) as resp:
                    if resp.status < 400:
                        logger.info("[%s] Alert sent to '%s' (HTTP %d).", self.name, name, resp.status)
                        return
                    logger.warning(
                        "[%s] Hook '%s' returned HTTP %d (attempt %d).",
                        self.name, name, resp.status, attempt + 1,
                    )
            except Exception as exc:
                logger.error("[%s] Dispatch error for '%s' (attempt %d): %s", self.name, name, attempt + 1, exc)

            if attempt < 2:
                await asyncio.sleep(2 ** attempt)

    # ── Payload builders ──────────────────────────────────────────────────────

    def _build_payload(self, hook_name: str, event: MCPEvent) -> Dict[str, Any]:
        if hook_name == "slack":
            return self._slack_payload(event)
        if hook_name == "discord":
            return self._discord_payload(event)
        return self._generic_payload(event)

    @staticmethod
    def _slack_payload(event: MCPEvent) -> Dict[str, Any]:
        colour = COLOUR_MAP.get(event.severity, "#888888")
        return {
            "attachments": [{
                "color":  colour,
                "title": f"[{event.severity}] {event.event_type.upper()}",
                "text":  f"Source: `{event.source}`\nScore: `{event.threat_score:.2f}`",
                "fields": [
                    {"title": k, "value": str(v)[:200], "short": True}
                    for k, v in event.data.items()
                    if k not in ("line",)  # skip verbose raw log lines
                ],
                "footer": f"MCP Threat Agent | {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(event.timestamp))}",
                "ts": int(event.timestamp),
            }]
        }

    @staticmethod
    def _discord_payload(event: MCPEvent) -> Dict[str, Any]:
        colour_int = int(COLOUR_MAP.get(event.severity, "#888888").lstrip("#"), 16)
        return {
            "embeds": [{
                "title":       f"🔴 {event.severity} — {event.event_type}",
                "description": f"**Source:** `{event.source}`\n**Score:** `{event.threat_score:.2f}`",
                "color":       colour_int,
                "fields": [
                    {"name": k, "value": str(v)[:1000], "inline": True}
                    for k, v in list(event.data.items())[:5]
                ],
            }]
        }

    @staticmethod
    def _generic_payload(event: MCPEvent) -> Dict[str, Any]:
        return event.as_dict()
