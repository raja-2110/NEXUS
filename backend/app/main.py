from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError
import os

from app.api.routes import router
from app.core.config import settings
from app.database.session import Base, engine
from app.models.entities import (
    ActionLog,
    AuditEvent,
    BrowserEvent,
    ContentAnalysis,
    Device,
    Notification,
    User,
    WebsiteAnalysis,
)
from app.core.observability import ObservabilityMiddleware, metrics
from app.core.rate_limit import SharedRateLimiter


app = FastAPI(
    title="NEXUS API",
    description="AI-Powered Browser Intelligence Ecosystem",
    version="1.0.0",
)

rate_limiter = SharedRateLimiter(settings.redis_url)


@app.middleware("http")
async def mutate_request_rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api/v1/auth/"):
        limit = settings.rate_limit_auth_per_minute
    elif (
        "/analyze/" in request.url.path
        or request.url.path.startswith("/api/v1/assistant/")
        or request.url.path == "/api/v1/models/predict"
    ):
        limit = settings.rate_limit_analysis_per_minute
    elif request.method in {"POST", "PATCH", "PUT", "DELETE"}:
        limit = settings.rate_limit_mutations_per_minute
    else:
        limit = None
    if limit is not None:
        client = request.client.host if request.client else "unknown"
        result = rate_limiter.check(f"{client}:{request.url.path}", limit)
        if not result.allowed:
            return JSONResponse(
                status_code=429,
                headers={"Retry-After": str(result.retry_after)},
                content={"detail": "Too many requests"},
            )
    return await call_next(request)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
if settings.require_https:
    @app.middleware("http")
    async def require_https(request: Request, call_next):
        forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip()
        if forwarded_proto != "https" and request.url.scheme != "https":
            return JSONResponse(status_code=400, content={"detail": "HTTPS is required"})
        return await call_next(request)
app.add_middleware(ObservabilityMiddleware)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.exception_handler(SQLAlchemyError)
async def database_error_handler(request: Request, exc: SQLAlchemyError):
    return JSONResponse(
        status_code=500,
        content={"detail": "A database error occurred.", "path": str(request.url.path)},
    )


@app.on_event("startup")
def startup():
    if settings.environment.lower() == "production" and settings.secret_key == "change-this-development-secret":
        raise RuntimeError("NEXUS_SECRET_KEY must be configured in production")
    Base.metadata.create_all(bind=engine)


app.include_router(router)


@app.get("/api/v1/metrics")
def operational_metrics():
    return metrics.snapshot()
