import json
import logging
import re
import time
from collections import deque
from threading import Lock

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware


class SensitiveQueryFilter(logging.Filter):
    _credentials = re.compile(
        r"([?&](?:access_token|refresh_token|token|password|secret|api_key|authorization)=)[^&\s\"']+",
        re.IGNORECASE,
    )

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        redacted = self._credentials.sub(r"\1[REDACTED]", message)
        if redacted != message:
            record.msg = redacted
            record.args = ()
        return True


_sensitive_query_filter = SensitiveQueryFilter()
logging.getLogger("uvicorn.error").addFilter(_sensitive_query_filter)
logging.getLogger("uvicorn.access").addFilter(_sensitive_query_filter)


class JsonFormatter(logging.Formatter):
    def format(self, record):
        payload = {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        if hasattr(record, "nexus"):
            payload.update(record.nexus)
        return json.dumps(payload)


def configure_logging():
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger("nexus")
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    return root


logger = configure_logging()


class Metrics:
    def __init__(self, capacity: int = 10000):
        self.response_times_ms: deque[float] = deque(maxlen=capacity)
        self.request_counts: dict[str, int] = {}
        self.status_counts: dict[str, int] = {}
        self.lock = Lock()

    def record(self, method: str, path: str, status: int, duration_ms: float):
        with self.lock:
            self.response_times_ms.append(duration_ms)
            key = f"{method} {path}"
            self.request_counts[key] = self.request_counts.get(key, 0) + 1
            code = str(status)
            self.status_counts[code] = self.status_counts.get(code, 0) + 1

    def snapshot(self):
        with self.lock:
            values = list(self.response_times_ms)
            return {
                "request_count": sum(self.request_counts.values()),
                "average_response_time_ms": round(sum(values) / len(values), 3) if values else 0,
                "max_response_time_ms": round(max(values), 3) if values else 0,
                "request_counts": dict(self.request_counts),
                "status_counts": dict(self.status_counts),
            }


metrics = Metrics()


class ObservabilityMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        started = time.perf_counter()
        response = await call_next(request)
        duration_ms = (time.perf_counter() - started) * 1000
        path = request.url.path
        metrics.record(request.method, path, response.status_code, duration_ms)
        response.headers["X-Response-Time-Ms"] = f"{duration_ms:.3f}"
        logger.info(
            "http_request",
            extra={"nexus": {
                "method": request.method,
                "path": path,
                "status": response.status_code,
                "duration_ms": round(duration_ms, 3),
            }},
        )
        return response
