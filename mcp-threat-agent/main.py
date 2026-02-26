"""
main.py
────────────────────────────────────────────────────────────────────────
MCP Threat Detection Agent – primary entrypoint.

Wires all pipeline components into the MCPAgent and starts both the
asyncio agent loop and the FastAPI server concurrently.

Usage:
  python main.py
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys

import uvicorn

from agent.core import MCPAgent
from agent.collectors.log_collector import LogCollector
from agent.collectors.network_monitor import NetworkMonitor
from agent.collectors.system_metrics import SystemMetricsCollector
from agent.correlation.context_engine import ContextCorrelationEngine
from agent.detection.anomaly_detector import AnomalyDetector
from agent.detection.threat_scorer import ThreatScorer
from agent.response.response_engine import ResponseEngine
from agent.alerts.webhook_sender import WebhookSender
from config.settings import get

# ── Logging ──────────────────────────────────────────────────────────────────

def _configure_logging() -> None:
    level_str = get("agent", "log_level", default="INFO")
    level = getattr(logging, level_str.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        handlers=[
            logging.StreamHandler(sys.stdout),
            logging.FileHandler("/var/log/mcp-agent.log", mode="a"),
        ],
    )

# ── Agent factory ────────────────────────────────────────────────────────────

def build_agent() -> MCPAgent:
    agent = MCPAgent()

    # Collectors
    agent.register_collector(SystemMetricsCollector())
    agent.register_collector(LogCollector())
    agent.register_collector(NetworkMonitor())
    
    from agent.collectors.wireguard_collector import WireGuardCollector
    agent.register_collector(WireGuardCollector())

    # Correlation
    agent.register_correlator(ContextCorrelationEngine())

    # Detection
    agent.register_detector(AnomalyDetector())
    agent.register_detector(ThreatScorer())

    # Response
    agent.register_responder(ResponseEngine())

    # Alerting
    agent.register_alerter(WebhookSender())
    
    from agent.alerts.internal_notification import InternalNotificationAlerter
    agent.register_alerter(InternalNotificationAlerter())

    return agent


# ── Main ─────────────────────────────────────────────────────────────────────

async def main() -> None:
    _configure_logging()
    logger = logging.getLogger(__name__)

    # Ensure runtime dirs exist
    os.makedirs("/var/lib/mcp-agent", exist_ok=True)
    os.makedirs("/var/log", exist_ok=True)

    agent = build_agent()

    # Share agent instance with the API
    from api.main import app, set_agent, broadcast_event
    set_agent(agent)
    
    # Set broadcast callback for internal notifications
    from agent.alerts.internal_notification import InternalNotificationAlerter
    for alerter in agent._alerters:
        if isinstance(alerter, InternalNotificationAlerter):
            alerter.set_broadcast_callback(broadcast_event)

    api_cfg = get("api")
    api_host = api_cfg.get("host", "0.0.0.0")
    api_port = int(api_cfg.get("port", 8000))

    config = uvicorn.Config(app, host=api_host, port=api_port, log_level="warning")
    server = uvicorn.Server(config)

    logger.info("Starting MCP-Threat-Agent...")
    await asyncio.gather(
        agent.run(),
        server.serve(),
    )


if __name__ == "__main__":
    asyncio.run(main())
