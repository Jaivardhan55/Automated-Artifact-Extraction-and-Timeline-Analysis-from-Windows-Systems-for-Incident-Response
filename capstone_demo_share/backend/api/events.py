from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncGenerator
from typing import Any


class EventBroadcaster:
    def __init__(self) -> None:
        self.subscribers: set[asyncio.Queue[str]] = set()

    async def subscribe(self) -> AsyncGenerator[str, None]:
        queue: asyncio.Queue[str] = asyncio.Queue()
        self.subscribers.add(queue)
        try:
            while True:
                message = await queue.get()
                yield f"data: {message}\n\n"
        finally:
            self.subscribers.discard(queue)

    async def publish(self, event_type: str, payload: dict[str, Any]) -> None:
        message = json.dumps({"type": event_type, "payload": payload}, ensure_ascii=True)
        dead: list[asyncio.Queue[str]] = []
        for queue in self.subscribers:
            try:
                queue.put_nowait(message)
            except asyncio.QueueFull:
                dead.append(queue)
        for queue in dead:
            self.subscribers.discard(queue)


broadcaster = EventBroadcaster()
