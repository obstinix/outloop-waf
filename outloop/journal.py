"""Records what happened to every request: a JSON line on disk, recent entries and counts in memory."""

import asyncio
import json
import logging
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from logging.handlers import RotatingFileHandler

from .engine import SECRET, Hit

# What happened. The first two reached the application.
OUTCOMES = ("passed", "flagged", "blocked", "limited", "denied", "refused", "failed")
BUCKETS = (0.5, 1, 2, 5, 10, 25, 50, 100, 250, 1000)


@dataclass
class Entry:
    id: str
    time: float
    client: str
    method: str
    target: str
    outcome: str
    status: int
    score: int = 0
    hits: list[Hit] = field(default_factory=list)
    reason: str = ""
    inspect_ms: float = 0.0
    total_ms: float = 0.0
    agent: str = ""


def redact(target: str) -> str:
    """The target with the values of password-like parameters removed."""
    path, mark, query = target.partition("?")
    if not mark:
        return path[:1000]
    parts = []
    for pair in query.split("&"):
        name, eq, _ = pair.partition("=")
        parts.append(f"{name}=(hidden)" if eq and SECRET.search(name) else pair)
    return f"{path}?{'&'.join(parts)}"[:1000]


class Journal:
    def __init__(self, file: str = "", keep: int = 1000):
        self.started = time.time()
        self.recent: deque[dict] = deque(maxlen=keep)
        self.outcomes: Counter[str] = Counter()
        self.rules: Counter[str] = Counter()
        self.minutes: dict[int, Counter[str]] = {}
        self.latency: Counter[float] = Counter()
        self.latency_sum = 0.0
        self._listeners: set[asyncio.Queue] = set()
        self._log = None
        if file:
            handler = RotatingFileHandler(file, maxBytes=20 << 20, backupCount=5, encoding="utf-8", delay=True)
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._log = logging.Logger("outloop.requests")
            self._log.addHandler(handler)

    def add(self, entry: Entry) -> None:
        data = asdict(entry)
        self.recent.append(data)
        self.outcomes[entry.outcome] += 1
        self.rules.update(h.rule for h in entry.hits)
        minute = int(entry.time // 60)
        self.minutes.setdefault(minute, Counter())[entry.outcome] += 1
        for old in [m for m in self.minutes if m < minute - 60]:
            del self.minutes[old]
        if entry.inspect_ms:
            self.latency[next((b for b in BUCKETS if entry.inspect_ms <= b), float("inf"))] += 1
            self.latency_sum += entry.inspect_ms
        if self._log:
            self._log.info(json.dumps(data, ensure_ascii=False))  # A failed write is reported on stderr and does not stop traffic.
        for queue in self._listeners:
            if queue.full():
                queue.get_nowait()
            queue.put_nowait(data)

    def listen(self) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(500)
        self._listeners.add(queue)
        return queue

    def leave(self, queue: asyncio.Queue) -> None:
        self._listeners.discard(queue)

    def summary(self) -> dict:
        now = int(time.time() // 60)
        return {
            "started": self.started,
            "outcomes": {name: self.outcomes[name] for name in OUTCOMES},
            "rules": self.rules.most_common(),
            "minutes": [{"minute": m * 60, **{k: v for k, v in self.minutes.get(m, {}).items()}} for m in range(now - 59, now + 1)],
            "latency": [[b, self.latency[b]] for b in BUCKETS] + [["more", self.latency[float("inf")]]],
        }

    def prometheus(self) -> str:
        lines = ["# TYPE outloop_requests_total counter"]
        lines += [f'outloop_requests_total{{outcome="{name}"}} {self.outcomes[name]}' for name in OUTCOMES]
        lines.append("# TYPE outloop_rule_hits_total counter")
        lines += [f'outloop_rule_hits_total{{rule="{rule}"}} {n}' for rule, n in sorted(self.rules.items())]
        lines.append("# TYPE outloop_inspect_ms histogram")
        total = 0
        for bucket in BUCKETS:
            total += self.latency[bucket]
            lines.append(f'outloop_inspect_ms_bucket{{le="{bucket}"}} {total}')
        total += self.latency[float("inf")]
        lines += [f'outloop_inspect_ms_bucket{{le="+Inf"}} {total}', f"outloop_inspect_ms_sum {self.latency_sum:.3f}", f"outloop_inspect_ms_count {total}"]
        return "\n".join(lines) + "\n"
