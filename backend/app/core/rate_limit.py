import time
from dataclasses import dataclass

import redis


@dataclass
class RateLimitResult:
    allowed: bool
    remaining: int
    retry_after: int


class SharedRateLimiter:
    def __init__(self, redis_url: str, fallback_limit: int = 60):
        self.fallback_limit = fallback_limit
        self._fallback: dict[str, list[float]] = {}
        try:
            self.redis = redis.from_url(redis_url, socket_connect_timeout=1, socket_timeout=1)
        except Exception:
            self.redis = None

    def check(self, key: str, limit: int, window_seconds: int = 60) -> RateLimitResult:
        now = time.time()
        redis_key = f"nexus:ratelimit:{key}:{int(now // window_seconds)}"
        if self.redis is not None:
            try:
                count = int(self.redis.incr(redis_key))
                if count == 1:
                    self.redis.expire(redis_key, window_seconds)
                if count <= limit:
                    return RateLimitResult(True, max(limit - count, 0), 0)
                ttl = self.redis.ttl(redis_key)
                return RateLimitResult(False, 0, max(ttl, 1))
            except (redis.RedisError, OSError, TimeoutError):
                pass

        timestamps = [timestamp for timestamp in self._fallback.get(key, []) if now - timestamp < window_seconds]
        timestamps.append(now)
        self._fallback[key] = timestamps
        if len(timestamps) <= limit:
            return RateLimitResult(True, max(limit - len(timestamps), 0), 0)
        return RateLimitResult(False, 0, window_seconds)
