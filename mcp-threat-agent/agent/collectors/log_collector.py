"""
agent/collectors/log_collector.py
──────────────────────────────────
Tails log files using watchdog (inotify) and emits structured events when
configured patterns match.  Pattern matching is regex-based and non-blocking.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
import time
from collections import deque
from pathlib import Path
from threading import Thread
from typing import Any, Deque, Dict, List, Optional, Set

from watchdog.events import FileModifiedEvent, FileSystemEventHandler
from watchdog.observers import Observer

from agent.core import ContextMemory, MCPEvent, PipelineComponent
from config.settings import get

logger = logging.getLogger(__name__)


# ──────────────────────────────────────────────────────────────────────────────
# Log-line → Event mapping
# ──────────────────────────────────────────────────────────────────────────────

SEVERITY_MAP: Dict[str, str] = {
    "failed_login":   "HIGH",
    "root_access":    "HIGH",
    "ssh_brute":      "CRITICAL",
    "privilege_esc":  "CRITICAL",
    "default":        "MEDIUM",
}


class LogTailHandler(FileSystemEventHandler):
    """
    inotify-based handler that tails modified log files and pushes
    matching lines into a thread-safe queue consumed by the async agent.
    """

    def __init__(
        self,
        paths: List[str],
        patterns: Dict[str, str],
        queue: Deque[MCPEvent],
    ) -> None:
        self._patterns = {name: re.compile(pat, re.IGNORECASE) for name, pat in patterns.items()}
        self._queue = queue
        self._seek_positions: Dict[str, int] = {}
        self._watched: Set[str] = set()

        for path in paths:
            if os.path.exists(path):
                self._seek_positions[path] = os.path.getsize(path)
                self._watched.add(path)
            else:
                logger.warning("[log_collector] Log file not found: %s", path)

    def on_modified(self, event: FileModifiedEvent) -> None:  # type: ignore[override]
        if event.is_directory or event.src_path not in self._watched:
            return
        self._tail(event.src_path)

    def _tail(self, path: str) -> None:
        pos = self._seek_positions.get(path, 0)
        try:
            with open(path, "r", errors="replace") as fh:
                # Handle log rotation (file truncated)
                size = os.path.getsize(path)
                if size < pos:
                    pos = 0
                fh.seek(pos)
                new_lines = fh.readlines()
                self._seek_positions[path] = fh.tell()

            for line in new_lines:
                stripped = line.strip()
                if not stripped:
                    continue
                self._match_line(stripped, path)

        except OSError as exc:
            logger.error("[log_collector] Failed to tail %s: %s", path, exc)

    def _match_line(self, line: str, source_path: str) -> None:
        # Simple IPv4 extraction regex
        ip_match = re.search(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", line)
        remote_ip = ip_match.group(1) if ip_match else None

        for name, pattern in self._patterns.items():
            if pattern.search(line):
                event = MCPEvent(
                    source="log_collector",
                    event_type="log_match",
                    severity=SEVERITY_MAP.get(name, "MEDIUM"),
                    data={
                        "rule": name,
                        "line": line,
                        "file": source_path,
                    },
                )
                if remote_ip:
                    event.data["remote_ip"] = remote_ip
                
                self._queue.append(event)
                logger.debug("[log_collector] Matched rule '%s' in %s", name, source_path)
                break  # first match wins


# ──────────────────────────────────────────────────────────────────────────────
# PipelineComponent wrapper
# ──────────────────────────────────────────────────────────────────────────────

class LogCollector(PipelineComponent):
    """
    Aggregates log-tail events from watchdog and delivers them to the MCP engine.
    Uses a deque as a thread-safe bridge between the watchdog thread and asyncio.
    """

    name = "log_collector"

    def __init__(self) -> None:
        cfg = get("log_collection")
        self._paths: List[str] = cfg.get("watch_paths", [])
        self._patterns: Dict[str, str] = cfg.get("patterns", {})
        self._batch_size: int = cfg.get("batch_size", 100)
        self._queue: Deque[MCPEvent] = deque(maxlen=5000)
        self._observer: Optional[Observer] = None
        self._handler: Optional[LogTailHandler] = None

    async def start(self) -> None:
        self._handler = LogTailHandler(self._paths, self._patterns, self._queue)
        self._observer = Observer()

        # Watch only directories that actually exist
        watched_dirs: Set[str] = set()
        for path in self._paths:
            directory = str(Path(path).parent)
            if not os.path.isdir(directory):
                logger.warning("[%s] Skipping missing log directory: %s", self.name, directory)
                continue
            if directory not in watched_dirs:
                try:
                    self._observer.schedule(self._handler, directory, recursive=False)
                    watched_dirs.add(directory)
                    logger.info("[%s] Watching directory: %s", self.name, directory)
                except Exception as exc:
                    logger.warning("[%s] Could not watch %s: %s", self.name, directory, exc)

        if watched_dirs:
            self._observer.start()
            logger.info("[%s] Watching %d log path(s) in %d directories.", self.name, len(self._paths), len(watched_dirs))
        else:
            logger.warning("[%s] No valid log directories found — log collector inactive.", self.name)

    async def stop(self) -> None:
        if self._observer and self._observer.is_alive():
            self._observer.stop()
            self._observer.join()
        logger.info("[%s] Stopped.", self.name)

    async def run(self, context: ContextMemory) -> List[MCPEvent]:
        events: List[MCPEvent] = []
        for _ in range(self._batch_size):
            if not self._queue:
                break
            events.append(self._queue.popleft())
        return events
