"""Token-bucket per-client rate limiter for abuse and DoS mitigation."""

from __future__ import annotations

from dataclasses import dataclass
import threading
import time


@dataclass(slots=True)
class RateLimitResult:
    allowed: bool
    remaining: int
    retry_after_seconds: int


@dataclass(slots=True)
class _Bucket:
    tokens: float
    last_refill: float


class TokenBucketRateLimiter:
    """Thread-safe per-client-IP token bucket rate limiter."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        requests_per_minute: int = 240,
        burst_capacity: int = 60,
    ) -> None:
        self.enabled = bool(enabled)
        self.requests_per_minute = max(1, int(requests_per_minute))
        self.burst_capacity = max(1, int(burst_capacity))
        self._rate_per_sec = self.requests_per_minute / 60.0
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()

    def configure(
        self,
        *,
        enabled: bool,
        requests_per_minute: int,
        burst_capacity: int,
    ) -> None:
        with self._lock:
            self.enabled = bool(enabled)
            self.requests_per_minute = max(1, int(requests_per_minute))
            self.burst_capacity = max(1, int(burst_capacity))
            self._rate_per_sec = self.requests_per_minute / 60.0

    def allow_request(self, client_ip: str) -> RateLimitResult:
        """Consume 1 token for client_ip and return allow/deny decision with Retry-After."""
        if not self.enabled:
            return RateLimitResult(allowed=True, remaining=self.burst_capacity, retry_after_seconds=0)

        now = time.monotonic()
        with self._lock:
            bucket = self._buckets.get(client_ip)
            if bucket is None:
                bucket = _Bucket(tokens=float(self.burst_capacity), last_refill=now)
                self._buckets[client_ip] = bucket
            else:
                elapsed = max(0.0, now - bucket.last_refill)
                bucket.tokens = min(
                    float(self.burst_capacity),
                    bucket.tokens + elapsed * self._rate_per_sec,
                )
                bucket.last_refill = now

            if bucket.tokens >= 1.0:
                bucket.tokens -= 1.0
                return RateLimitResult(
                    allowed=True,
                    remaining=int(bucket.tokens),
                    retry_after_seconds=0,
                )

            deficit = 1.0 - bucket.tokens
            retry_after = max(1, int((deficit / self._rate_per_sec) + 0.999))
            return RateLimitResult(allowed=False, remaining=0, retry_after_seconds=retry_after)
