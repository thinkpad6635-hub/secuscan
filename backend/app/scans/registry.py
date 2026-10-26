"""In-memory, thread-safe progress registry for running scans.

Results live in the database. This registry only holds the lightweight live
state (percent, current module, recent log lines) that the UI polls while a
scan is running. It is intentionally replaceable and never the source of truth.
"""

from __future__ import annotations

import threading
from datetime import datetime, timezone

MAX_LOG_LINES = 200


class ScanRegistry:
    """Keep live progress for each scan id."""

    def __init__(self, max_log_lines: int = MAX_LOG_LINES):
        self.max_log_lines = max_log_lines
        self._entries: dict[int, dict] = {}
        self._lock = threading.Lock()

    def _entry(self, scan_id: int) -> dict:
        return self._entries.setdefault(
            scan_id,
            {
                "scan_id": scan_id,
                "percent": 0,
                "current_module": "queued",
                "log": [],
                "status": "queued",
            },
        )

    def start(self, scan_id: int) -> None:
        with self._lock:
            self._entries[scan_id] = {
                "scan_id": scan_id,
                "percent": 0,
                "current_module": "crawl",
                "log": [],
                "status": "running",
            }

    def update(self, scan_id: int, percent: int, current_module: str) -> None:
        with self._lock:
            entry = self._entry(scan_id)
            # Progress must never go backwards, even if modules run out of order.
            entry["percent"] = max(entry["percent"], max(0, min(100, int(percent))))
            entry["current_module"] = current_module

    def log(self, scan_id: int, message: str) -> None:
        with self._lock:
            entry = self._entry(scan_id)
            entry["log"].append(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "message": message,
                }
            )
            if len(entry["log"]) > self.max_log_lines:
                entry["log"] = entry["log"][-self.max_log_lines:]

    def finish(self, scan_id: int, status: str = "completed") -> None:
        with self._lock:
            entry = self._entry(scan_id)
            entry["status"] = status
            entry["current_module"] = "done" if status == "completed" else "failed"
            if status == "completed":
                entry["percent"] = 100

    def get(self, scan_id: int) -> dict | None:
        with self._lock:
            entry = self._entries.get(scan_id)
            if entry is None:
                return None
            return {
                **entry,
                "log": [dict(line) for line in entry["log"]],
            }

    def remove(self, scan_id: int) -> None:
        with self._lock:
            self._entries.pop(scan_id, None)


# One registry shared by the API and the background runner.
registry = ScanRegistry()
