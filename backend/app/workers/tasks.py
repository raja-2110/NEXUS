from app.database.session import SessionLocal
from app.services.retention import apply_retention


try:
    from celery import Celery
    from app.core.config import settings

    celery_app = Celery("nexus", broker=settings.redis_url, backend=settings.redis_url)
    celery_app.conf.beat_schedule = {
        "nexus-retention-cleanup": {
            "task": "app.workers.tasks.cleanup_retention",
            "schedule": settings.cleanup_interval_minutes * 60,
        }
    }

    @celery_app.task(name="app.workers.tasks.cleanup_retention")
    def cleanup_retention():
        db = SessionLocal()
        try:
            return apply_retention(db)
        finally:
            db.close()
except ImportError:
    celery_app = None
