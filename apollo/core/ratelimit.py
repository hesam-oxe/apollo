"""Per-host token-bucket rate limiting and a global concurrency semaphore."""

from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque


class HostRateLimiter:
    def __init__(self, max_rate_per_host: float = 10.0):
        self.min_interval = 1.0 / max(0.1, max_rate_per_host)
        self._lock = asyncio.Lock()
        self._last: dict[str, float] = {}

    async def acquire(self, host: str) -> None:
        while True:
            async with self._lock:
                now = time.monotonic()
                last = self._last.get(host, 0.0)
                delta = now - last
                if delta >= self.min_interval:
                    self._last[host] = now
                    return
            await asyncio.sleep(self.min_interval - delta)


class ConcurrencyGate:
    def __init__(self, max_concurrent: int = 20):
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.in_flight = 0


class RequestStats:
    def __init__(self) -> None:
        self.sent = 0
        self.errors = 0
        self.status_counts: dict[int, int] = defaultdict(int)
        self._recent: deque[float] = deque(maxlen=200)

    def record(self, status: int | None, elapsed: float, is_error: bool) -> None:
        if is_error:
            self.errors += 1
        else:
            self.sent += 1
            if status is not None:
                self.status_counts[status] += 1
        self._recent.append(elapsed)

    @property
    def avg_latency(self) -> float:
        return sum(self._recent) / len(self._recent) if self._recent else 0.0
