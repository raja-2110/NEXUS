import logging
import os
from datetime import datetime, timedelta, timezone

os.environ["NEXUS_DATABASE_URL"] = "sqlite:///./test_services.db"

from app.core.rate_limit import SharedRateLimiter
from app.core.observability import SensitiveQueryFilter
from app.database.session import Base, engine, SessionLocal
from app.models.entities import BrowserEvent, User
from app.security.auth import hash_password
from app.services.retention import apply_retention
from pydantic import ValidationError
from app.core.config import Settings


def test_sensitive_query_credentials_are_redacted_from_server_logs():
    record = logging.LogRecord(
        "uvicorn.error",
        logging.INFO,
        __file__,
        1,
        'WebSocket %s?token=%s&safe=value accepted',
        ("/api/v1/ws/sync", "sentinel-secret"),
        None,
    )
    assert SensitiveQueryFilter().filter(record)
    message = record.getMessage()
    assert "sentinel-secret" not in message
    assert "token=[REDACTED]" in message
    assert "safe=value" in message


def test_shared_rate_limiter_falls_back_safely_without_redis():
    limiter = SharedRateLimiter("redis://127.0.0.1:1/0")
    results = [limiter.check("fallback-key", 2) for _ in range(3)]
    assert results[0].allowed is True
    assert results[1].allowed is True
    assert results[2].allowed is False


def test_retention_cleanup_honors_user_window():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        user = User(
            email="retention@example.com",
            hashed_password=hash_password("strong-password"),
            retention_days=7,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        event = BrowserEvent(
            user_id=user.id,
            event_type="navigation",
            url="https://example.com",
            deduplication_key="old-retention-event",
        )
        event.created_at = datetime.now(timezone.utc) - timedelta(days=30)
        db.add(event)
        db.commit()

        deleted = apply_retention(db, user.id)
        assert deleted["browser_events"] == 1
    finally:
        db.close()


def test_production_settings_reject_development_secret():
    try:
        Settings(environment="production", secret_key="change-this-development-secret")
    except ValidationError:
        assert True
    else:
        raise AssertionError("Production settings accepted the development secret")


def test_settings_reject_unknown_llm_provider():
    try:
        Settings(llm_provider="unconfigured-provider")
    except ValidationError:
        assert True
    else:
        raise AssertionError("Unknown LLM provider was silently accepted")
