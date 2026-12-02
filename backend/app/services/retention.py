from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.models.entities import (
    ActionLog,
    AuditEvent,
    BrowserEvent,
    ContentAnalysis,
    Notification,
    User,
    WebsiteAnalysis,
)


def apply_retention(db: Session, user_id: int | None = None) -> dict:
    deleted = {}
    if user_id is None:
        users = db.scalars(select(User)).all()
    else:
        user = db.get(User, user_id)
        users = [user] if user is not None else []
    for user in users:
        cutoff = datetime.now(timezone.utc) - timedelta(days=user.retention_days)
        tables = [
            ("browser_events", BrowserEvent),
            ("website_analyses", WebsiteAnalysis),
            ("content_analyses", ContentAnalysis),
            ("notifications", Notification),
            ("action_logs", ActionLog),
            ("audit_events", AuditEvent),
        ]
        for name, model in tables:
            result = db.execute(
                delete(model).where(model.user_id == user.id, model.created_at < cutoff)
            )
            deleted[name] = deleted.get(name, 0) + (result.rowcount or 0)
    db.commit()
    return deleted
