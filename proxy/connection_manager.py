"""Connection concurrency control and runtime status heartbeat manager."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Set


class ConnectionManager:
    """Tracks active client tasks, enforces concurrency limits, and writes status heartbeat."""

    def __init__(
        self,
        *,
        max_connections: int,
        status_file: Path,
        host: str,
        port: int,
    ) -> None:
        self.max_connections = max(1, int(max_connections))
        self.semaphore = asyncio.Semaphore(self.max_connections)
        self.status_file = Path(status_file)
        self.host = host
        self.port = port
        self.active_tasks: Set[asyncio.Task] = set()
        self.active_count = 0
        self.total_accepted = 0
        self.started_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def register_task(self, task: asyncio.Task) -> None:
        self.active_tasks.add(task)
        self.active_count += 1
        self.total_accepted += 1
        task.add_done_callback(self._on_task_done)

    def _on_task_done(self, task: asyncio.Task) -> None:
        self.active_tasks.discard(task)
        self.active_count = max(0, self.active_count - 1)

    def write_status(self, state: str = "RUNNING") -> None:
        self.status_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "status": state,
            "pid": os.getpid(),
            "host": self.host,
            "port": self.port,
            "started_at": self.started_at,
            "last_heartbeat": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "active_connections": self.active_count,
            "max_connections": self.max_connections,
            "total_accepted": self.total_accepted,
        }
        tmp = self.status_file.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.replace(tmp, self.status_file)
        except OSError:
            pass

    async def shutdown(self, timeout: float = 5.0) -> None:
        """Wait briefly for active client tasks to drain, then cancel remaining tasks."""
        if not self.active_tasks:
            self.write_status("STOPPED")
            return

        pending = list(self.active_tasks)
        _done, still_pending = await asyncio.wait(pending, timeout=timeout)
        for task in still_pending:
            task.cancel()
        if still_pending:
            await asyncio.gather(*still_pending, return_exceptions=True)
        self.write_status("STOPPED")
