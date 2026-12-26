"""A token bucket for every client address."""

import time
from collections import OrderedDict


class Limiter:
    def __init__(self, per_second: float, burst: int, remember: int = 50_000):
        self.per_second = per_second
        self.burst = burst
        self.remember = remember
        self._buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()

    def allow(self, client: str, now: float | None = None) -> bool:
        if not self.per_second:
            return True
        now = time.monotonic() if now is None else now
        tokens, last = self._buckets.pop(client, (float(self.burst), now))
        tokens = min(self.burst, tokens + (now - last) * self.per_second)
        allowed = tokens >= 1
        self._buckets[client] = (tokens - 1 if allowed else tokens, now)
        if len(self._buckets) > self.remember:
            self._buckets.popitem(last=False)
        return allowed

    def wait(self) -> int:
        """Seconds until one more request is allowed."""
        return max(1, round(1 / self.per_second)) if self.per_second else 0
