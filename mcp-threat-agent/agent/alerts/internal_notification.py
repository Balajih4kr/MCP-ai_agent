from __future__ import annotations
import asyncio
import json
import logging
import os
import time
from typing import Dict, List, Any, Callable, Optional, Awaitable
from agent.core import MCPEvent, PipelineComponent

logger = logging.getLogger(__name__)

class InternalNotificationAlerter(PipelineComponent):
    """
    Alerter that stores high-priority events internally for the Dashboard.
    These are persisted to storage/notifications.json.
    """
    name = "internal_notification"

    def __init__(self, storage_path: str = "storage/notifications.json"):
        self._storage_path = storage_path
        self._notifications: List[Dict[str, Any]] = []
        self._lock = asyncio.Lock()
        self._broadcast_callback: Optional[Callable[[Dict[str, Any]], Awaitable[None]]] = None

    def set_broadcast_callback(self, callback: Callable[[Dict[str, Any]], Awaitable[None]]) -> None:
        self._broadcast_callback = callback

    async def start(self) -> None:
        await self._load()
        logger.info("[InternalNotification] Initialized with %d notifications.", len(self._notifications))

    async def _load(self) -> None:
        if os.path.exists(self._storage_path):
            try:
                with open(self._storage_path, "r") as f:
                    self._notifications = json.load(f)
            except Exception as e:
                logger.error(f"Failed to load notifications: {e}")

    async def _save(self) -> None:
        try:
            os.makedirs(os.path.dirname(self._storage_path), exist_ok=True)
            with open(self._storage_path, "w") as f:
                json.dump(self._notifications, f, indent=2)
        except Exception as e:
            logger.error(f"Failed to save notifications: {e}")

    async def handle_event(self, event: MCPEvent) -> None:
        """Called by the agent core for HIGH/CRITICAL events."""
        async with self._lock:
            notif = event.as_dict()
            notif["id"] = f"notif-{int(time.time())}-{id(event)}"
            notif["read"] = False
            
            # Prepend to list
            self._notifications.insert(0, notif)
            
            # Cap at 200 notifications
            if len(self._notifications) > 200:
                self._notifications = self._notifications[:200]
            
            await self._save()
            
            if self._broadcast_callback:
                try:
                    await self._broadcast_callback({"type": "internal_notification", "data": notif})
                except Exception as e:
                    logger.error(f"Broadcast failed: {e}")

    async def get_notifications(self) -> List[Dict[str, Any]]:
        async with self._lock:
            return list(self._notifications)

    async def mark_read(self, notif_id: str) -> bool:
        async with self._lock:
            for n in self._notifications:
                if n["id"] == notif_id:
                    n["read"] = True
                    await self._save()
                    return True
            return False

    async def clear_all(self) -> None:
        async with self._lock:
            self._notifications = []
            await self._save()
