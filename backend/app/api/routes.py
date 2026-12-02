import json
import asyncio
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

import jwt
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import get_db
from app.database.session import SessionLocal
from app.intelligence.content_analysis import compare_content
from app.intelligence.ml_pipeline import ModelPredictor
from app.intelligence.certificate_intelligence import inspect_url as inspect_certificate_url
from app.intelligence.evidence_correlation import correlate_evidence
from app.intelligence.independent_validation import validate_candidate
from app.intelligence.policy_engine import evaluate_action
from app.intelligence.providers import ProviderError, analyze_with_provider
from app.intelligence.threat_providers import create_configured_service
from app.intelligence.url_analysis import analyze_url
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
from app.schemas.api import (
    ActionRequest,
    AssistantRequest,
    AnalysisResponse,
    BrowserEventRequest,
    ContentAnalysisRequest,
    ContentAnalysisResponse,
    ContentComparisonRequest,
    LoginRequest,
    ModelFeedbackRequest,
    NotificationReadRequest,
    PrivacySettingsRequest,
    RegisterRequest,
    TokenResponse,
    UserResponse,
    URLAnalysisRequest,
)
from app.security.auth import create_access_token, get_current_user, hash_password, verify_password
from app.services.retention import apply_retention


router = APIRouter(prefix="/api/v1")
logger = logging.getLogger(__name__)
active_connections: dict[int, set[WebSocket]] = {}
threat_service = create_configured_service()
websocket_process_id = os.urandom(8).hex()


def _enrich_with_threat_intelligence(result: dict, url: str) -> None:
    reputation = threat_service.lookup(url)
    result["reputation"] = reputation
    for provider_result in reputation["providers"]:
        provider = provider_result.get("provider")
        status_value = provider_result.get("status")
        if provider not in {"urlhaus", "phishtank"} or status_value not in {
            "confirmed_malicious",
            "suspicious",
        }:
            continue
        indicator_status = (
            "confirmed_malicious" if status_value == "confirmed_malicious" else "suspicious"
        )
        indicator = f"threat_provider_{provider}_{indicator_status}"
        if indicator not in result["indicators"]:
            result["indicators"].append(indicator)
        evidence = provider_result.get("evidence")
        attribution = provider_result.get("attribution")
        source_timestamp = provider_result.get("source_timestamp")
        if isinstance(evidence, str):
            details = [evidence]
            if isinstance(attribution, str):
                details.append(f"Source: {attribution}.")
            if isinstance(source_timestamp, str):
                details.append(f"Provider source timestamp: {source_timestamp}.")
            sourced_evidence = " ".join(details)
            if sourced_evidence not in result["evidence"]:
                result["evidence"].append(sourced_evidence)
    if reputation["status"] == "confirmed_malicious":
        result["risk_score"] = max(result["risk_score"], 90.0)
        result["classification"] = "high_risk"
        result["threat_status"] = "confirmed_malicious"
        result["explanation"] = (
            f"An enabled threat-intelligence provider reported a confirmed malicious indicator for "
            f"{result['domain']}; NEXUS marks this assessment high risk. This sourced observation does not "
            "guarantee the site's current behavior."
        )
    elif reputation["status"] == "suspicious":
        result["threat_status"] = "suspicious"
        result["explanation"] += (
            " An enabled threat-intelligence provider returned a suspicious listing that is not fully confirmed."
        )


def _saved_reputation(assessment: WebsiteAnalysis | None) -> dict:
    if assessment is None:
        return {
            "status": "unknown",
            "source": None,
            "note": "No saved provider-backed reputation observation exists.",
        }
    indicators = assessment.indicators or []
    confirmed = sorted({
        indicator.removeprefix("threat_provider_").removesuffix("_confirmed_malicious")
        for indicator in indicators
        if indicator.startswith("threat_provider_") and indicator.endswith("_confirmed_malicious")
    })
    suspicious = sorted({
        indicator.removeprefix("threat_provider_").removesuffix("_suspicious")
        for indicator in indicators
        if indicator.startswith("threat_provider_") and indicator.endswith("_suspicious")
    })
    if confirmed:
        source_names = {
            "urlhaus": "URLhaus Community API by abuse.ch",
            "phishtank": "PhishTank API by Cisco",
        }
        return {
            "status": "confirmed_malicious",
            "source": [source_names.get(name, name) for name in confirmed],
            "observed_at": assessment.created_at.isoformat(),
            "note": "Sourced provider indicators saved with this assessment; this is historical evidence.",
        }
    if suspicious:
        source_names = {
            "urlhaus": "URLhaus Community API by abuse.ch",
            "phishtank": "PhishTank API by Cisco",
        }
        return {
            "status": "suspicious",
            "source": [source_names.get(name, name) for name in suspicious],
            "observed_at": assessment.created_at.isoformat(),
            "note": "Provider listing was not fully confirmed when this assessment was saved.",
        }
    return {
        "status": "unknown",
        "source": None,
        "observed_at": assessment.created_at.isoformat(),
        "note": "No provider-backed reputation evidence was saved; local history is not a benign verdict.",
    }


async def broadcast_user(user_id: int, message: dict):
    for connection in tuple(active_connections.get(user_id, set())):
        try:
            await connection.send_json(message)
        except (WebSocketDisconnect, RuntimeError):
            active_connections.get(user_id, set()).discard(connection)
    try:
        from redis.asyncio import Redis

        client = Redis.from_url(settings.redis_url, socket_connect_timeout=1, socket_timeout=1)
        try:
            envelope = {"origin": websocket_process_id, "message": message}
            await client.publish(f"nexus:ws:user:{user_id}", json.dumps(envelope))
        finally:
            await client.aclose()
    except Exception as error:
        # Local delivery above remains available when Redis is unavailable.
        logger.warning("Redis WebSocket publish unavailable (%s)", type(error).__name__)


async def forward_redis_events(pubsub, websocket: WebSocket) -> None:
    async for event in pubsub.listen():
        if event.get("type") != "message":
            continue
        try:
            envelope = json.loads(event["data"])
            if envelope.get("origin") == websocket_process_id:
                continue
            message = envelope["message"]
        except (ValueError, KeyError, TypeError):
            logger.warning("Ignoring malformed Redis WebSocket event")
            continue
        await websocket.send_json(message)


async def subscribe_user_events(user_id: int, websocket: WebSocket) -> None:
    from redis.asyncio import Redis
    from redis.exceptions import RedisError

    channel = f"nexus:ws:user:{user_id}"
    retry_delay = 1
    while True:
        client = Redis.from_url(settings.redis_url, socket_connect_timeout=1, socket_timeout=1)
        pubsub = None
        try:
            pubsub = client.pubsub()
            await pubsub.subscribe(channel)
            retry_delay = 1
            await forward_redis_events(pubsub, websocket)
        except asyncio.CancelledError:
            raise
        except (WebSocketDisconnect, RuntimeError):
            return
        except (RedisError, OSError, TimeoutError) as error:
            logger.warning("Redis WebSocket subscription interrupted (%s)", type(error).__name__)
        finally:
            if pubsub:
                await pubsub.aclose()
            await client.aclose()
        await asyncio.sleep(retry_delay)
        retry_delay = min(retry_delay * 2, 30)


def audit(db: Session, user_id: int | None, actor: str, action: str, outcome: str, metadata: dict | None = None):
    db.add(AuditEvent(user_id=user_id, actor=actor, action=action, outcome=outcome, metadata_json=metadata or {}))
    db.commit()


@router.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(select(1))
    redis_status = "unavailable"
    try:
        import redis
        redis_status = "connected" if redis.from_url(settings.redis_url, socket_timeout=1).ping() else "unavailable"
    except Exception:
        pass
    return {
        "status": "healthy",
        "service": "nexus-backend",
        "database": "connected",
        "redis": redis_status,
        "time": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/retention/cleanup")
def cleanup_retention(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    deleted = apply_retention(db, user.id)
    audit(db, user.id, "user", "retention.cleanup", "success", deleted)
    return {"deleted": deleted}


@router.post("/auth/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    existing = db.scalar(select(User).where(User.email == str(payload.email).lower()))
    if existing:
        raise HTTPException(status_code=409, detail="A user with this email already exists")
    user = User(
        email=str(payload.email).lower(),
        hashed_password=hash_password(payload.password),
        display_name=payload.display_name,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    audit(db, user.id, "user", "auth.register", "success")
    return user


@router.post("/auth/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == str(payload.email).lower()))
    if user is None or not verify_password(payload.password, user.hashed_password):
        audit(db, user.id if user else None, "user", "auth.login", "failure", {"email": str(payload.email)})
        raise HTTPException(status_code=401, detail="Invalid email or password")
    audit(db, user.id, "user", "auth.login", "success")
    return TokenResponse(access_token=create_access_token(user.id))


@router.get("/users/me", response_model=UserResponse)
def me(user: User = Depends(get_current_user)):
    return user


@router.get("/privacy")
def privacy_settings(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return {
        "retention_days": user.retention_days,
        "autonomous_enabled": user.autonomous_enabled,
    }


@router.patch("/privacy")
def update_privacy_settings(
    payload: PrivacySettingsRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    user.retention_days = payload.retention_days
    user.autonomous_enabled = payload.autonomous_enabled
    audit(db, user.id, "user", "privacy.update", "success", {
        "retention_days": payload.retention_days,
        "autonomous_enabled": payload.autonomous_enabled,
    })
    db.commit()
    db.refresh(user)
    return {
        "retention_days": user.retention_days,
        "autonomous_enabled": user.autonomous_enabled,
    }


@router.post("/analyze/url", response_model=AnalysisResponse)
def analyze_url_endpoint(
    payload: URLAnalysisRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    result = analyze_url(payload.url, payload.redirect_chain)
    if result["classification"] != "invalid":
        _enrich_with_threat_intelligence(result, payload.url)
    result["model_prediction"] = None
    if settings.ml_model_enabled and settings.ml_model_path:
        try:
            result["model_prediction"] = ModelPredictor.load(settings.ml_model_path).predict(payload.url)
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise HTTPException(status_code=503, detail="Configured model artifact is unavailable or invalid.") from error
    if payload.url.lower().startswith("https://"):
        result["certificate"] = inspect_certificate_url(
            payload.url,
            timeout=settings.certificate_timeout_seconds,
        )
    else:
        result["certificate"] = {
            "status": "UNKNOWN",
            "hostname": None,
            "issuer": None,
            "subject_alt_names": [],
            "not_after": None,
            "revocation_status": "UNKNOWN",
            "error": "No TLS certificate exists for an HTTP destination.",
        }
    result["evidence_correlation"] = correlate_evidence(
        result,
        result["certificate"],
        result["model_prediction"],
    )
    db.add(WebsiteAnalysis(
        user_id=user.id,
        url=payload.url,
        domain=result["domain"],
        classification=result["classification"],
        risk_score=result["risk_score"],
        confidence=result["confidence"],
        explanation=result["explanation"],
        evidence=result["evidence"],
        indicators=result["indicators"],
    ))
    audit(db, user.id, "user", "analysis.url", "success", {"domain": result["domain"]})
    db.commit()
    background_tasks.add_task(broadcast_user, user.id, {"type": "analysis.result", "analysis": result})
    return AnalysisResponse(**result)


@router.get("/intelligence/history")
def intelligence_history(
    domain: str = Query(min_length=1, max_length=255),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    normalized_domain = domain.lower().rstrip(".")
    records = db.scalars(
        select(WebsiteAnalysis)
        .where(WebsiteAnalysis.user_id == user.id, WebsiteAnalysis.domain == normalized_domain)
        .order_by(WebsiteAnalysis.created_at.desc())
        .limit(limit)
    ).all()
    return {
        "domain": normalized_domain,
        "reputation": _saved_reputation(records[0] if records else None),
        "total": len(records),
        "assessments": [
            {
                "classification": item.classification,
                "risk_score": item.risk_score,
                "confidence": item.confidence,
                "indicators": item.indicators,
                "evidence": item.evidence,
                "created_at": item.created_at.isoformat(),
            }
            for item in records
        ],
    }


@router.get("/intelligence/history/recent")
def recent_intelligence_history(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    records = db.scalars(
        select(WebsiteAnalysis)
        .where(WebsiteAnalysis.user_id == user.id)
        .order_by(WebsiteAnalysis.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    total = db.scalar(
        select(func.count(WebsiteAnalysis.id)).where(WebsiteAnalysis.user_id == user.id)
    ) or 0
    return {
        "items": [
            {
                "domain": item.domain,
                "url": item.url,
                "classification": item.classification,
                "risk_score": item.risk_score,
                "confidence": item.confidence,
                "evidence": item.evidence,
                "indicators": item.indicators,
                "created_at": item.created_at.isoformat(),
            }
            for item in records
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/intelligence/threats")
def threat_intelligence(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    assessments = db.scalars(
        select(WebsiteAnalysis)
        .where(WebsiteAnalysis.user_id == user.id, WebsiteAnalysis.risk_score > 0)
        .order_by(WebsiteAnalysis.created_at.desc())
        .limit(limit)
    ).all()
    confirmed_indicators = []
    items = []
    for item in assessments:
        provider_indicators = [
            indicator for indicator in (item.indicators or [])
            if indicator.startswith("threat_provider_")
        ]
        confirmed = [
            indicator for indicator in provider_indicators
            if indicator.endswith("_confirmed_malicious")
        ]
        status_value = "confirmed_malicious" if confirmed else "suspicious"
        assessment_item = {
            "domain": item.domain,
            "status": status_value,
            "classification": item.classification,
            "risk_score": item.risk_score,
            "indicators": item.indicators,
            "evidence": item.evidence,
            "created_at": item.created_at.isoformat(),
        }
        items.append(assessment_item)
        if confirmed:
            confirmed_indicators.append({
                "domain": item.domain,
                "indicators": confirmed,
                "evidence": item.evidence,
                "created_at": item.created_at.isoformat(),
            })
    return {
        "source": "NEXUS local checks and provider evidence persisted at analysis time",
        "confirmed_malicious_indicators": confirmed_indicators,
        "items": items,
    }


@router.get("/analytics/intelligence-trends")
def intelligence_trends(
    days: int = Query(default=30, ge=1, le=365),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    since = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    since -= timedelta(days=days - 1)
    records = db.scalars(
        select(WebsiteAnalysis)
        .where(WebsiteAnalysis.user_id == user.id, WebsiteAnalysis.created_at >= since)
        .order_by(WebsiteAnalysis.created_at.asc())
    ).all()
    buckets: dict[str, dict[str, int]] = {}
    for record in records:
        day = record.created_at.date().isoformat()
        bucket = buckets.setdefault(day, {"total": 0, "high_risk": 0, "suspicious": 0, "low_risk": 0})
        bucket["total"] += 1
        if record.classification in bucket:
            bucket[record.classification] += 1
    return {
        "days": days,
        "source": "user's persisted NEXUS website assessments",
        "items": [{"date": date, **counts} for date, counts in sorted(buckets.items())],
    }


@router.get("/models/performance")
def model_performance(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    feedback_rows = db.execute(
        select(AuditEvent.outcome, func.count(AuditEvent.id))
        .where(AuditEvent.user_id == user.id, AuditEvent.action == "model.feedback")
        .group_by(AuditEvent.outcome)
    ).all()
    feedback_tracking = {outcome: count for outcome, count in feedback_rows}
    if not settings.ml_model_enabled or not settings.ml_model_path:
        return {
            "status": "not_trained",
            "version": None,
            "dataset": None,
            "evaluation": None,
            "feedback_tracking": feedback_tracking,
            "message": "No approved model is enabled; no performance metrics are activated.",
        }
    try:
        with open(settings.ml_model_path, encoding="utf-8") as artifact_file:
            artifact = json.load(artifact_file)
        predictor = ModelPredictor(artifact)
        if artifact.get("artifact_format") == "nexus-phiusiil-baseline-v1":
            card_path = Path(settings.ml_model_path).resolve().parent / "model-card.json"
            with card_path.open(encoding="utf-8") as card_file:
                card = json.load(card_file)
            artifact = card
            selected_name = card["selected_model"]
            artifact["dataset"] = card["dataset"]
            artifact["evaluation"] = card["test_results"][selected_name]
            artifact["version"] = card["model_version"]
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise HTTPException(status_code=503, detail="Configured model artifact is unavailable or invalid.") from error
    return {
        "status": "ready",
        "version": artifact["version"],
        "dataset": artifact["dataset"],
        "evaluation": artifact["evaluation"],
        "feedback_tracking": feedback_tracking,
    }


@router.get("/models/independent-validation")
def independent_model_validation(user: User = Depends(get_current_user)):
    dataset_path = Path(__file__).resolve().parents[3] / "datasets/raw/phishing-websites-uci327.zip"
    if not dataset_path.is_file():
        raise HTTPException(status_code=503, detail="Independent validation dataset is unavailable.")
    return validate_candidate(dataset_path)


@router.post("/intelligence/certificate")
def certificate_intelligence(
    payload: URLAnalysisRequest,
    user: User = Depends(get_current_user),
):
    if not payload.url.lower().startswith("https://"):
        return {
            "status": "UNKNOWN",
            "hostname": None,
            "issuer": None,
            "subject_alt_names": [],
            "not_after": None,
            "revocation_status": "UNKNOWN",
            "error": "No TLS certificate exists for an HTTP destination.",
        }
    return inspect_certificate_url(payload.url, timeout=settings.certificate_timeout_seconds)


@router.post("/models/predict")
def model_prediction(
    payload: URLAnalysisRequest,
    user: User = Depends(get_current_user),
):
    if not settings.ml_model_enabled or not settings.ml_model_path:
        raise HTTPException(status_code=503, detail="No trained model artifact is configured.")
    if analyze_url(payload.url)["classification"] == "invalid":
        raise HTTPException(status_code=422, detail="A valid HTTP(S) URL is required for model prediction.")
    try:
        prediction = ModelPredictor.load(settings.ml_model_path).predict(payload.url)
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise HTTPException(status_code=503, detail="Configured model artifact is unavailable or invalid.") from error
    return prediction


@router.post("/models/feedback")
def model_feedback(
    payload: ModelFeedbackRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if not settings.ml_model_enabled or not settings.ml_model_path:
        raise HTTPException(status_code=503, detail="No trained model artifact is configured.")
    if analyze_url(payload.url)["classification"] == "invalid":
        raise HTTPException(status_code=422, detail="A valid HTTP(S) URL is required for model feedback.")
    try:
        prediction = ModelPredictor.load(settings.ml_model_path).predict(payload.url)
    except (OSError, ValueError, KeyError, TypeError) as error:
        raise HTTPException(status_code=503, detail="Configured model artifact is unavailable or invalid.") from error
    predicted_label = int(prediction["prediction"] == "malicious")
    outcome = (
        "false_positive" if predicted_label == 1 and payload.actual_label == 0
        else "false_negative" if predicted_label == 0 and payload.actual_label == 1
        else "true_positive" if predicted_label == 1
        else "true_negative"
    )
    audit(
        db,
        user.id,
        "user",
        "model.feedback",
        outcome,
        {
            "domain": analyze_url(payload.url)["domain"],
            "actual_label": payload.actual_label,
            "predicted_label": predicted_label,
            "model_version": prediction["model_version"],
            "verification_status": "user_reported_unverified",
        },
    )
    return {
        "reported_outcome": outcome,
        "model_version": prediction["model_version"],
        "verification_status": "user_reported_unverified",
    }


@router.post("/analyze/content", response_model=ContentAnalysisResponse)
def analyze_content_endpoint(
    payload: ContentAnalysisRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        result = analyze_with_provider(payload.text, payload.question, payload.allow_external_processing)
    except ProviderError as error:
        raise HTTPException(status_code=502, detail=str(error)) from error
    db.add(ContentAnalysis(
        user_id=user.id,
        content_type="text",
        input_text=payload.text,
        summary=result["summary"],
        keywords=result["keywords"],
        answer=result["answer"],
    ))
    audit(db, user.id, "user", "analysis.content", "success")
    db.commit()
    return ContentAnalysisResponse(**result)


@router.post("/assistant/query")
def assistant_query(
    payload: AssistantRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    question = payload.question.strip()
    content_result = None
    analysis = None
    evidence: list[str] = []
    answer = ""

    if payload.url:
        analysis = analyze_url(payload.url)
        if analysis["classification"] != "invalid":
            _enrich_with_threat_intelligence(analysis, payload.url)
        analysis["model_prediction"] = None
        if settings.ml_model_enabled and settings.ml_model_path:
            try:
                analysis["model_prediction"] = ModelPredictor.load(settings.ml_model_path).predict(payload.url)
            except (OSError, ValueError, KeyError, TypeError) as error:
                raise HTTPException(status_code=503, detail="Configured model artifact is unavailable or invalid.") from error
        if payload.url.lower().startswith("https://"):
            analysis["certificate"] = inspect_certificate_url(
                payload.url,
                timeout=settings.certificate_timeout_seconds,
            )
        else:
            analysis["certificate"] = {
                "status": "UNKNOWN",
                "hostname": None,
                "issuer": None,
                "subject_alt_names": [],
                "not_after": None,
                "revocation_status": "UNKNOWN",
                "error": "No TLS certificate exists for an HTTP destination.",
            }
        analysis["evidence_correlation"] = correlate_evidence(
            analysis,
            analysis["certificate"],
            analysis["model_prediction"],
        )
        db.add(WebsiteAnalysis(
            user_id=user.id,
            url=payload.url,
            domain=analysis["domain"],
            classification=analysis["classification"],
            risk_score=analysis["risk_score"],
            confidence=analysis["confidence"],
            explanation=analysis["explanation"],
            evidence=analysis["evidence"],
            indicators=analysis["indicators"],
        ))
        evidence.extend(analysis["evidence"])
        lowered_question = question.lower()
        if any(term in lowered_question for term in ("changed", "change", "previous", "before")):
            db.flush()
            assessments = db.scalars(
                select(WebsiteAnalysis)
                .where(WebsiteAnalysis.user_id == user.id, WebsiteAnalysis.domain == analysis["domain"])
                .order_by(WebsiteAnalysis.created_at.desc(), WebsiteAnalysis.id.desc())
                .limit(2)
            ).all()
            if len(assessments) < 2:
                answer = "No previous assessment exists for this domain, so NEXUS cannot report what changed."
            else:
                current, previous = assessments
                changes = []
                if current.classification != previous.classification:
                    changes.append(f"classification changed from {previous.classification} to {current.classification}")
                if current.risk_score != previous.risk_score:
                    changes.append(f"risk score changed from {previous.risk_score:.1f} to {current.risk_score:.1f}")
                added = sorted(set(current.indicators) - set(previous.indicators))
                removed = sorted(set(previous.indicators) - set(current.indicators))
                if added:
                    changes.append(f"new indicators: {', '.join(added)}")
                if removed:
                    changes.append(f"indicators no longer present: {', '.join(removed)}")
                answer = "Since the previous saved assessment, " + "; ".join(changes) + "." if changes else (
                    "No classification, score, or indicator changes were found between the two latest saved assessments."
                )
                evidence.append(f"Compared saved assessments from {previous.created_at.isoformat()} and {current.created_at.isoformat()}.")
        elif any(term in lowered_question for term in ("safe", "security", "risk", "flag", "threat", "phish", "malicious", "score", "website", "site")):
            reputation_status = analysis["reputation"]["status"]
            if reputation_status == "confirmed_malicious":
                reputation_summary = "An enabled threat provider returned a confirmed malicious indicator."
            elif reputation_status == "suspicious":
                reputation_summary = "An enabled threat provider returned a suspicious, not fully confirmed listing."
            else:
                reputation_summary = "External reputation remains unknown; no enabled provider confirmed this URL."
            answer = (
                f"NEXUS's checks classify {analysis['domain']} as {analysis['classification']} "
                f"with a risk score of {analysis['risk_score']:.1f}/100. {reputation_summary} "
                "This is not a guarantee of safety or current site behavior, and HTTPS alone is not proof of trust."
            )
        else:
            answer = "No webpage text was supplied for that question; the URL checks can only answer questions about observed security indicators."

    if payload.text:
        try:
            content_result = analyze_with_provider(
                payload.text,
                question,
                payload.allow_external_processing,
            )
        except ProviderError as error:
            raise HTTPException(status_code=502, detail=str(error)) from error
        db.add(ContentAnalysis(
            user_id=user.id,
            content_type="assistant",
            input_text=payload.text,
            summary=content_result["summary"],
            keywords=content_result["keywords"],
            answer=content_result["answer"],
        ))
        if any(term in question.lower() for term in ("summar", "overview")):
            answer = content_result["summary"]
        elif not payload.url or answer.startswith("No webpage text was supplied"):
            answer = content_result["answer"]
        evidence.extend(content_result["key_information"][:3])

    db.add(AuditEvent(
        user_id=user.id,
        actor="user",
        action="assistant.query",
        outcome="success",
        metadata_json={"domain": analysis["domain"] if analysis else None, "content_supplied": bool(payload.text)},
    ))
    db.commit()
    if analysis:
        background_tasks.add_task(broadcast_user, user.id, {"type": "analysis.result", "analysis": analysis})
    return {
        "answer": answer,
        "evidence": evidence,
        "analysis": analysis,
        "content": content_result,
        "grounding": "NEXUS URL checks and/or supplied webpage text",
    }


@router.post("/analyze/compare")
def compare_content_endpoint(
    payload: ContentComparisonRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    result = compare_content(payload.first_text, payload.second_text)
    audit(db, user.id, "user", "analysis.compare", "success")
    return result


@router.post("/browser/events", status_code=201)
def receive_browser_event(
    payload: BrowserEventRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if payload.deduplication_key:
        existing = db.scalar(select(BrowserEvent).where(BrowserEvent.deduplication_key == payload.deduplication_key))
        if existing:
            return {"accepted": True, "duplicate": True, "id": existing.id}

    domain = None
    if payload.url:
        domain = (urlparse(payload.url).hostname or "").lower().rstrip(".") or None
    event = BrowserEvent(
        user_id=user.id,
        event_type=payload.event_type,
        url=payload.url,
        domain=domain,
        title=payload.title,
        payload=payload.payload,
        deduplication_key=payload.deduplication_key,
    )
    db.add(event)
    audit(db, user.id, "extension", "browser.event", "success", {"event_type": payload.event_type, "domain": domain})
    db.commit()
    db.refresh(event)
    return {"accepted": True, "duplicate": False, "id": event.id}


@router.get("/history")
def history(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    events = db.scalars(
        select(BrowserEvent)
        .where(BrowserEvent.user_id == user.id)
        .order_by(BrowserEvent.created_at.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    total = db.scalar(select(func.count(BrowserEvent.id)).where(BrowserEvent.user_id == user.id)) or 0
    return {
        "items": [
            {
                "id": event.id,
                "event_type": event.event_type,
                "url": event.url,
                "domain": event.domain,
                "title": event.title,
                "created_at": event.created_at.isoformat(),
            }
            for event in events
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/analytics/overview")
def analytics(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    event_count = db.scalar(select(func.count(BrowserEvent.id)).where(BrowserEvent.user_id == user.id)) or 0
    analysis_count = db.scalar(select(func.count(WebsiteAnalysis.id)).where(WebsiteAnalysis.user_id == user.id)) or 0
    high_risk = db.scalar(
        select(func.count(WebsiteAnalysis.id)).where(
            WebsiteAnalysis.user_id == user.id,
            WebsiteAnalysis.classification == "high_risk",
        )
    ) or 0
    unread = db.scalar(
        select(func.count(Notification.id)).where(Notification.user_id == user.id, Notification.read == False)
    ) or 0
    recent = db.scalars(
        select(WebsiteAnalysis)
        .where(WebsiteAnalysis.user_id == user.id)
        .order_by(WebsiteAnalysis.created_at.desc())
        .limit(10)
    ).all()
    return {
        "browser_events": event_count,
        "website_analyses": analysis_count,
        "high_risk_sites": high_risk,
        "unread_notifications": unread,
        "recent_analyses": [
            {
                "domain": item.domain,
                "classification": item.classification,
                "risk_score": item.risk_score,
                "created_at": item.created_at.isoformat(),
            }
            for item in recent
        ],
    }


@router.post("/actions/evaluate")
def evaluate_action_endpoint(
    payload: ActionRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    result = evaluate_action(payload.action_type, payload.target, user.autonomous_enabled, False)
    db.add(ActionLog(
        user_id=user.id,
        action_type=payload.action_type,
        target=payload.target,
        status="evaluated",
        policy_result=result["classification"],
        detail=result["reason"],
    ))
    audit(db, user.id, "policy_engine", "action.evaluate", result["classification"], {"action": payload.action_type})
    db.commit()
    return result


@router.post("/actions/approve")
def approve_action(
    payload: ActionRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if payload.action_type in {"delete_history", "disable_monitoring", "export_data"}:
        raise HTTPException(status_code=400, detail="This action requires a dedicated authorized workflow")
    result = evaluate_action(payload.action_type, payload.target, user.autonomous_enabled, True)
    if not result["allowed"]:
        raise HTTPException(status_code=403, detail=result["reason"])
    db.add(ActionLog(
        user_id=user.id,
        action_type=payload.action_type,
        target=payload.target,
        status="approved",
        policy_result=result["classification"],
        detail=result["reason"],
    ))
    db.commit()
    return {"approved": True, **result}


@router.get("/devices")
def devices(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    items = db.scalars(select(Device).where(Device.user_id == user.id).order_by(Device.last_seen_at.desc())).all()
    return [
        {
            "id": item.id,
            "name": item.name,
            "device_type": item.device_type,
            "last_seen_at": item.last_seen_at.isoformat(),
        }
        for item in items
    ]


@router.get("/notifications")
def notifications(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    items = db.scalars(
        select(Notification)
        .where(Notification.user_id == user.id)
        .order_by(Notification.created_at.desc())
        .limit(100)
    ).all()
    return [
        {"id": item.id, "title": item.title, "message": item.message, "severity": item.severity,
         "read": item.read, "created_at": item.created_at.isoformat()}
        for item in items
    ]


@router.patch("/notifications/{notification_id}")
def update_notification(
    notification_id: int,
    payload: NotificationReadRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    notification = db.get(Notification, notification_id)
    if notification is None or notification.user_id != user.id:
        raise HTTPException(status_code=404, detail="Notification not found")
    notification.read = payload.read
    db.commit()
    db.refresh(notification)
    return {"id": notification.id, "read": notification.read}


@router.get("/audit")
def audit_history(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    items = db.scalars(
        select(AuditEvent)
        .where(AuditEvent.user_id == user.id)
        .order_by(AuditEvent.created_at.desc())
        .limit(100)
    ).all()
    return [
        {"id": item.id, "actor": item.actor, "action": item.action, "outcome": item.outcome,
         "metadata": item.metadata_json, "created_at": item.created_at.isoformat()}
        for item in items
    ]


@router.websocket("/ws/sync")
async def websocket_sync(websocket: WebSocket, token: str):
    db = SessionLocal()
    try:
        payload = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
        user_id = int(payload["sub"])
        user = db.get(User, user_id)
        if user is None or not user.is_active:
            raise jwt.PyJWTError("User is inactive or unknown")
    except Exception:
        db.close()
        await websocket.close(code=1008)
        return
    await websocket.accept()
    active_connections.setdefault(user_id, set()).add(websocket)
    redis_task = None
    try:
        await websocket.send_json({"type": "connected", "message": "NEXUS synchronization connected"})
        redis_task = asyncio.create_task(subscribe_user_events(user_id, websocket))
        while True:
            message = await websocket.receive_text()
            await websocket.send_json({"type": "ack", "message": message})
    except WebSocketDisconnect:
        active_connections[user_id].discard(websocket)
    finally:
        if redis_task:
            redis_task.cancel()
            try:
                await redis_task
            except asyncio.CancelledError:
                pass
        active_connections.get(user_id, set()).discard(websocket)
        db.close()
