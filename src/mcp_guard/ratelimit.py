"""Token-bucket rate limits keyed by client, rule and (optionally) tool."""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .policy import RateLimit


@dataclass(slots=True)
class _Bucket:
    tokens: float
    updated: float


class RateLimiter:
    """All matching limits must have a token for a call to pass; then each spends one.

    Checking every bucket before spending any keeps a call that is refused by the
    second limit from silently using up the first limit's budget.
    """

    def __init__(self, limits: Sequence[RateLimit], clock: Callable[[], float] = time.monotonic):
        self._limits = list(limits)
        self._clock = clock
        self._buckets: dict[tuple[str, int, str], _Bucket] = {}

    def acquire(self, client: str, tool: str) -> float | None:
        """Spend a token. Returns ``None`` on success, else seconds until a retry can pass."""
        now = self._clock()
        selected: list[_Bucket] = []
        wait = 0.0
        for i, limit in enumerate(self._limits):
            if not limit.matches_name(tool):
                continue
            capacity, period = limit.rate
            refill = capacity / period
            key = (client, i, tool if limit.per == "tool" else "*")
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = self._buckets[key] = _Bucket(float(capacity), now)
            bucket.tokens = min(capacity, bucket.tokens + (now - bucket.updated) * refill)
            bucket.updated = now
            if bucket.tokens < 1.0:
                wait = max(wait, (1.0 - bucket.tokens) / refill)
            selected.append(bucket)
        if wait > 0:
            return wait
        for bucket in selected:
            bucket.tokens -= 1.0
        return None
