import asyncio
import re
from . import copilot as assistant
import hashlib
import json
import os
import secrets
import sqlite3
from . import storage, hosting
import time
from collections import defaultdict, deque
from contextlib import contextmanager, asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4

import bcrypt
from fastapi import (
    FastAPI,
    APIRouter,
    Header,
    Depends,
    HTTPException,
    WebSocket,
    WebSocketDisconnect,
    Request,
)
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, EmailStr, Field, AwareDatetime, ValidationError
from .reputation import feed
from .intelligence import analyze, utc, check, severity, POLICY

HERE = Path(__file__).parent
DB = Path(os.getenv("NEXUS_DB", ".local/nexus.db"))
DAY = 86400
DUMMY_HASH = bcrypt.hashpw(secrets.token_bytes(32), bcrypt.gensalt())


@contextmanager
def database(read=False):
    if storage.POSTGRES:
        with storage.postgres(read) as pg:
            yield pg
        return
    db = sqlite3.connect(DB, timeout=5, check_same_thread=False)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    try:
        with db:
            db.execute("BEGIN" if read else "BEGIN IMMEDIATE")
            yield db
    finally:
        db.close()


def init():
    if storage.POSTGRES:
        if os.getenv("PGUSER") == "nexus_runtime":
            with storage.postgres(read=True) as db:
                db.execute("SELECT digest FROM invitations LIMIT 0")
            return
        return storage.initialize()
    DB.parent.mkdir(exist_ok=True, parents=True)
    with database() as db:
        if db.execute("PRAGMA user_version").fetchone()[0] > 1:
            raise RuntimeError("Database requires a newer NEXUS build")
        db.executescript((HERE / "schema.sql").read_text())
        if "feedback" not in {
            r["name"] for r in db.execute("PRAGMA table_info(records)")
        }:
            db.execute(
                "ALTER TABLE records ADD COLUMN feedback TEXT CHECK (feedback IN ('too_high','reasonable','too_low'))"
            )


def cleanup(db):
    now = time.time()
    db.execute("DELETE FROM invitations WHERE expires<=?", (now,))
    db.execute("DELETE FROM credentials WHERE expires<=?", (now,))
    db.execute(
        "DELETE FROM stream WHERE created < ? - 86400*(SELECT CASE WHEN days<7 THEN days ELSE 7 END FROM users WHERE id=stream.owner)",
        (now,),
    )
    db.execute(
        "DELETE FROM records WHERE received < ? - 86400*(SELECT days FROM users WHERE id=records.owner)",
        (now,),
    )


def publish(db, user, kind, record=None):
    db.execute(
        "INSERT INTO stream(owner,record,kind,created) VALUES(?,?,?,?)",
        (user, record, kind, time.time()),
    )


def alert(db, user, rid, target, score):
    if (
        score < 50
        or db.execute("SELECT muted FROM users WHERE id=?", (user,)).fetchone()[0]
    ):
        return
    if db.execute(
        "SELECT 1 FROM records WHERE owner=? AND target=? AND alert IS NOT NULL AND received>?",
        (user, target, time.time() - 1800),
    ).fetchone():
        return
    db.execute("UPDATE records SET alert='unread' WHERE id=?", (rid,))
    publish(db, user, "alert_created", rid)


def add(
    db,
    user,
    url,
    kind="scan",
    device=None,
    event=None,
    observed=None,
    origin=None,
    sources=(),
):
    target, reasons = analyze(url)
    score = min(100, sum(r["points"] for r in reasons))
    rid = str(uuid4())
    facts = {s: {"status": "pending"} for s in sources}
    db.execute(
        "INSERT INTO records(owner,id,device,event,kind,observed,received,target,origin,score,reasons,facts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            user,
            rid,
            device,
            event,
            kind,
            observed or utc(),
            time.time(),
            target,
            origin,
            score,
            json.dumps(reasons),
            json.dumps(facts),
        ),
    )
    publish(db, user, "assessment_updated" if kind == "scan" else "event_created", rid)
    alert(db, user, rid, target, score)
    return rid


def present(row):
    item = dict(row)
    item.pop("owner")
    item["received"] = datetime.fromtimestamp(
        item["received"], timezone.utc
    ).isoformat()
    item["reasons"] = json.loads(item["reasons"])
    facts = item["facts"] = json.loads(item["facts"])
    for fact in facts.values():
        if fact.get("observed") and fact.get("ttl"):
            fact["expires_at"] = datetime.fromtimestamp(
                datetime.fromisoformat(fact["observed"]).timestamp() + fact["ttl"],
                timezone.utc,
            ).isoformat()
        if (
            fact.get("ttl")
            and datetime.fromisoformat(fact["observed"]).timestamp() + fact["ttl"]
            <= time.time()
        ):
            fact["status"] = "stale"
    completed = 1 + sum(
        f["status"]
        in ("success", "invalid", "mismatch", "nxdomain", "match", "no_match")
        for f in facts.values()
    )
    return {
        **item,
        "severity": ("Unverified" if item["score"] < 25 else severity(item["score"])),
        "policy": POLICY
        + (
            "+embedded-1"
            if any(r["code"] == "embedded_domain" for r in item["reasons"])
            else ""
        )
        + ("+reputation-1" if "reputation" in facts else "")
        + ("+phishing-2" if any(r["code"] == "phishing_listed" for r in item["reasons"]) else ""),
        "coverage": f"{completed}/{1 + len(facts)}",
        "reputation_checked": all(
            facts.get(name, {}).get("status") in ("match", "no_match")
            for name in ("reputation", "phishing")
        ),
    }


def detail(db, user, rid):
    row = db.execute(
        "SELECT * FROM records WHERE owner=? AND id=?", (user, rid)
    ).fetchone()
    if not row:
        raise HTTPException(404, "Assessment not found")
    return present(row)


# Pending evidence is the durable job. One local worker resumes unfinished rows after restart.
def pending(clean):
    with database() as db:
        if clean:
            cleanup(db)
        return db.execute(
            """SELECT * FROM records WHERE facts LIKE '%"pending"%' ORDER BY seq LIMIT 1"""
        ).fetchone()


def reusable(row):
    """Derive a per-account cache from retained evidence. Never extend source expiry."""
    hits = {}
    with database(read=True) as db:
        recent = db.execute(
            """SELECT facts FROM records WHERE owner=? AND target=? AND seq<? AND received>? AND facts!='{}' ORDER BY seq DESC LIMIT 20""",
            (row["owner"], row["target"], row["seq"], time.time() - 3600),
        )
        for prior in recent:
            for name, fact in json.loads(prior["facts"]).items():
                if name in hits or not fact.get("ttl"):
                    continue
                if fact["status"] != "success" and not (
                    name in ("reputation", "phishing")
                    and fact["status"] in ("match", "no_match")
                ):
                    continue
                if (
                    datetime.fromisoformat(fact["observed"]).timestamp() + fact["ttl"]
                    > time.time()
                ):
                    hits[name] = {**fact, "cached": True}
    return hits


def finish(row, facts):
    with database() as db:
        if not db.execute(
            "SELECT 1 FROM records WHERE id=? AND facts=?",
            (row["id"], row["facts"]),
        ).fetchone():
            return
        reasons = json.loads(row["reasons"])
        if facts.get("reputation", {}).get("status") == "match":
            reasons.append(
                dict(code="listed", text="Domain listed by HaGeZi TIF Mini", points=70)
            )
        if facts.get("phishing", {}).get("status") == "match":
            reasons.append(
                dict(code="phishing_listed", text="Exact hostname listed by Phishing.Database", points=75)
            )
        if facts.get("tls", {}).get("status") == "mismatch":
            reasons.append(
                dict(code="mismatch", text="TLS hostname mismatch", points=15)
            )
        score = min(100, sum(r["points"] for r in reasons))
        db.execute(
            "UPDATE records SET facts=?,reasons=?,feedback=CASE WHEN score=? THEN feedback ELSE NULL END,score=? WHERE id=?",
            (json.dumps(facts), json.dumps(reasons), score, score, row["id"]),
        )
        publish(db, row["owner"], "assessment_updated", row["id"])
        alert(db, row["owner"], row["id"], row["target"], score)


async def work():
    if not storage.POSTGRES:
        return await process_jobs()
    import psycopg

    while True:
        try:
            await process_jobs()
        except psycopg.OperationalError:
            # Pending rows remain durable across temporary database outages.
            await asyncio.sleep(3)


async def process_jobs():
    tick = 0
    while True:
        clean = time.monotonic() >= tick
        row = await asyncio.to_thread(pending, clean)
        if clean:
            tick = time.monotonic() + 60
        if not row:
            await asyncio.sleep(0.4)
            continue
        sources = [
            s for s, f in json.loads(row["facts"]).items() if f["status"] == "pending"
        ]
        hits = await asyncio.to_thread(reusable, row)
        missing = [source for source in sources if source not in hits]
        facts = {s: hits[s] for s in sources if s in hits}
        facts.update(
            zip(
                missing,
                await asyncio.gather(*(check(row["target"], s) for s in missing)),
            )
        )
        await asyncio.to_thread(finish, row, facts)


@asynccontextmanager
async def lifespan(app):
    init()
    app.state.limiter = None
    if os.getenv("NEXUS_REDIS_URL"):
        from redis.asyncio import Redis

        app.state.limiter = Redis.from_url(
            os.environ["NEXUS_REDIS_URL"], socket_timeout=2, socket_connect_timeout=2
        )
        await app.state.limiter.ping()
    app.state.worker = asyncio.create_task(work())
    yield
    if app.state.limiter is not None:
        await app.state.limiter.aclose()
    app.state.worker.cancel()
    await asyncio.gather(app.state.worker, return_exceptions=True)


app = FastAPI(
    title="NEXUS",
    lifespan=lifespan,
    openapi_url=None if hosting.HOST else "/openapi.json",
)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=[hosting.HOST, "127.0.0.1"]
    if hosting.HOST
    else ["127.0.0.1", "localhost", "testserver"],
)
api = APIRouter(prefix="/api/v1")
limits = defaultdict(deque)
latency = deque(maxlen=1000)


def browser_origin_allowed(headers, *, socket=False):
    origin = headers.get("origin")
    if origin is None:
        return not (socket and hosting.HOST)
    if not socket and re.fullmatch(r"chrome-extension://[a-p]{32}", origin):
        return True
    if hosting.HOST:
        return origin == "https://" + hosting.HOST
    host = headers.get("host", "")
    return origin in ("http://" + host, "https://" + host)


@app.middleware("http")
async def security(request: Request, call_next):
    start = time.monotonic()
    if request.url.path.startswith("/api/"):
        if not browser_origin_allowed(request.headers):
            return JSONResponse({"detail": "Unexpected browser origin"}, 403)
        length = request.headers.get("content-length", "0")
        if not re.fullmatch("[0-9]{1,12}", length):
            return JSONResponse({"detail": "Invalid body length"}, 400)
        if int(length) > 131072 or "transfer-encoding" in request.headers:
            return JSONResponse({"detail": "Body too large"}, 413)
        key = (
            "auth"
            if "/auth/" in request.url.path or request.url.path.endswith("/pair")
            else "api"
        )
        limit = 30 if key == "auth" else 600
        if hosting.HOST:
            key += ":" + hosting.client_bucket(request.headers.get("x-nexus-peer", ""))
        if app.state.limiter is not None:
            from redis.exceptions import RedisError

            try:
                async with app.state.limiter.pipeline() as pipe:
                    name = "nexus:limit:" + key
                    now = time.time()
                    pipe.zremrangebyscore(name, "-inf", now - 60)
                    pipe.zadd(name, {str(uuid4()): now})
                    pipe.zcard(name)
                    pipe.zremrangebyrank(name, limit, -1)
                    pipe.expire(name, 61)
                    exceeded = (await pipe.execute())[2] > limit
            except RedisError:
                return JSONResponse({"detail": "Service unavailable"}, 503)
        else:
            bucket = limits[key]
            while bucket and bucket[0] < start - 60:
                bucket.popleft()
            exceeded = len(bucket) >= limit
            if not exceeded:
                bucket.append(start)
        if exceeded:
            return JSONResponse({"detail": "Slow down and retry shortly"}, 429)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["X-Request-ID"] = str(uuid4())
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    if not request.url.path.startswith(("/docs", "/redoc")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"
        )
    latency.append((time.monotonic() - start) * 1000)
    return response


@app.exception_handler(RequestValidationError)
async def invalid(request, exc):
    return JSONResponse({"detail": "Check your input and try again"}, 422)


@api.get("/health")
def health():
    with database(read=True) as db:
        db.execute("SELECT 1 FROM users LIMIT 1")
    return {"status": "ok"}


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def issue(db, user, kind, lifetime):
    token = secrets.token_urlsafe(32) if kind != "code" else secrets.token_hex(6)
    db.execute(
        "INSERT INTO credentials(digest,owner,kind,expires,id,created) VALUES(?,?,?,?,?,?)",
        (digest(token), user, kind, time.time() + lifetime, str(uuid4()), time.time()),
    )
    return token


def identity(db, token, kinds):
    row = db.execute(
        "SELECT * FROM credentials WHERE digest=? AND expires>?",
        (digest(token), time.time()),
    ).fetchone()
    if not row or row["kind"] not in kinds:
        raise HTTPException(401, "Sign in or pair again")
    return row


def authorized(*kinds):
    def auth(authorization: str = Header("")):
        with database() as db:
            if not authorization.startswith("Bearer "):
                raise HTTPException(401, "Bearer token required")
            yield db, identity(db, authorization.removeprefix("Bearer "), kinds)

    return Depends(auth)


account = authorized("session")
device = authorized("device")
either = authorized("session", "device")


def registration_mode():
    mode = os.getenv("NEXUS_REGISTRATION", "open" if not storage.POSTGRES else "invite")
    if hosting.HOST and mode == "open":
        return "closed"
    return mode if mode in ("open", "invite") else "closed"


@api.get("/auth/registration")
def registration():
    return {"mode": registration_mode()}


class Login(BaseModel):
    invitation: str = Field(default="", max_length=128)
    email: EmailStr
    password: str = Field(min_length=10, max_length=72)


@api.post("/auth/register", status_code=201)
@api.post("/auth/login")
def login(request: Request, data: Login):
    email = data.email.lower()
    password = hashlib.sha256(data.password.encode()).digest()
    if request.url.path.endswith("register"):
        mode = registration_mode()
        if mode == "closed":
            raise HTTPException(403, "Registration is closed")
        code = digest(data.invitation.strip())
        if mode == "invite":
            with database(read=True) as check:
                if not check.execute(
                    "SELECT 1 FROM invitations WHERE digest=? AND expires>?",
                    (code, time.time()),
                ).fetchone():
                    raise HTTPException(403, "Invalid or expired invitation")
        hashed = bcrypt.hashpw(password, bcrypt.gensalt())
        with database() as db:
            if (
                mode == "invite"
                and not db.execute(
                    "DELETE FROM invitations WHERE digest=? AND expires>?",
                    (code, time.time()),
                ).rowcount
            ):
                raise HTTPException(403, "Invalid or expired invitation")
            row = db.execute(
                "INSERT INTO users(email,password) VALUES(?,?) ON CONFLICT(email) DO NOTHING RETURNING id",
                (email, hashed),
            ).fetchone()
            if not row:
                raise HTTPException(409, "Account already exists")
            return {"token": issue(db, row["id"], "session", 3600)}
    with database() as db:
        row = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not bcrypt.checkpw(password, row["password"] if row else DUMMY_HASH) or not row:
        raise HTTPException(401, "Invalid email or password")
    with database() as db:
        # Password verification intentionally runs outside the SQLite write lock.
        # Recheck identity before granting a session in case the account changed.
        if not db.execute(
            "SELECT 1 FROM users WHERE id=? AND email=? AND password=?",
            (row["id"], email, row["password"]),
        ).fetchone():
            raise HTTPException(401, "Account changed. Sign in again")
        return {"token": issue(db, row["id"], "session", 3600)}


@api.post("/auth/logout")
@api.post("/auth/refresh")
def rotate(request: Request, ctx=account):
    db, c = ctx
    db.execute("DELETE FROM credentials WHERE id=?", (c["id"],))
    return (
        {"token": issue(db, c["owner"], "session", 3600)}
        if request.url.path.endswith("refresh")
        else {"ok": True}
    )


@api.delete("/auth/other-sessions")
def revoke_others(ctx=account):
    db, c = ctx
    count = db.execute(
        "DELETE FROM credentials WHERE owner=? AND kind='session' AND id<>?",
        (c["owner"], c["id"]),
    ).rowcount
    return {"revoked": count}


@api.post("/devices/code")
def code(ctx=account):
    db, c = ctx
    db.execute("DELETE FROM credentials WHERE owner=? AND kind='code'", (c["owner"],))
    return {"code": issue(db, c["owner"], "code", 300)}


class Pair(BaseModel):
    code: str = Field(max_length=32)


@api.post("/devices/pair")
def pair(data: Pair):
    with database() as db:
        c = identity(db, data.code.strip(), ["code"])
        db.execute("DELETE FROM credentials WHERE id=?", (c["id"],))
        return {"token": issue(db, c["owner"], "device", 90 * DAY)}


@api.get("/devices")
def devices(ctx=account):
    db, c = ctx
    return db.execute(
        "SELECT id,created,monitoring FROM credentials WHERE owner=? AND kind='device' AND expires>?",
        (c["owner"], time.time()),
    ).fetchall()


@api.delete("/devices/{device_id}")
def unlink(device_id: str, ctx=either):
    db, c = ctx
    if c["kind"] == "device" and device_id != "self":
        raise HTTPException(403)
    db.execute(
        "DELETE FROM credentials WHERE owner=? AND id=? AND kind='device'",
        (c["owner"], c["id"] if device_id == "self" else device_id),
    )
    return {"ok": True}


@api.patch("/devices/self")
def consent(enabled: bool, ctx=device):
    db, c = ctx
    db.execute(
        "UPDATE credentials SET monitoring=? WHERE id=?", (int(enabled), c["id"])
    )
    return {"enabled": enabled}


@api.get("/devices/self")
def status(ctx=device):
    db, c = ctx
    return dict(
        db.execute(
            "SELECT days,monitoring FROM users JOIN credentials ON users.id=credentials.owner WHERE credentials.id=?",
            (c["id"],),
        ).fetchone()
    )


class Event(BaseModel):
    id: UUID
    url: str = Field(max_length=4096)
    kind: Literal["navigation", "redirect"]
    observed: AwareDatetime
    origin: str | None = None


class Batch(BaseModel):
    events: list[dict] = Field(min_length=1, max_length=50)


@api.post("/events/batch")
def batch(data: Batch, ctx=device):
    db, c = ctx
    if not c["monitoring"]:
        raise HTTPException(403, "Monitoring disabled")
    accepted, duplicates, errors = [], [], []
    for index, raw in enumerate(data.events):
        try:
            event = Event.model_validate(raw)
            if not -60 <= time.time() - event.observed.timestamp() <= DAY:
                raise ValueError()
            origin = analyze(event.origin)[0] if event.origin else None
            target = analyze(event.url)[0]
            eid = str(event.id)
            if db.execute(
                "SELECT 1 FROM records WHERE owner=? AND device=? AND event=?",
                (c["owner"], c["id"], eid),
            ).fetchone():
                duplicates.append(eid)
                continue
            add(
                db,
                c["owner"],
                target,
                event.kind,
                c["id"],
                eid,
                event.observed.astimezone(timezone.utc).isoformat(),
                origin,
            )
            accepted.append(eid)
        except (ValidationError, ValueError, UnicodeError):
            errors.append(index)
    db.commit()
    return dict(accepted=accepted, duplicates=duplicates, errors=errors)


class Scan(BaseModel):
    url: str = Field(max_length=4096)
    sources: list[Literal["dns", "tls", "rdap", "reputation", "phishing"]] = Field(
        default_factory=list, max_length=5
    )


@api.post("/assessments", status_code=202)
def scan(data: Scan, ctx=either):
    db, c = ctx
    user = c["owner"]
    if data.sources:
        if (
            c["kind"] != "session"
            or not db.execute(
                "SELECT network FROM users WHERE id=?", (user,)
            ).fetchone()[0]
        ):
            raise HTTPException(403, "Enable external checks in Settings")
        if (
            db.execute(
                "SELECT count(*) FROM records WHERE owner=? AND received>? AND facts!='{}'",
                (user, time.time() - 60),
            ).fetchone()[0]
            >= 10
        ):
            raise HTTPException(429, "Network lookup quota reached")
    try:
        return detail(db, user, add(db, user, data.url, sources=data.sources))
    except (ValueError, UnicodeError):
        raise HTTPException(422, "Enter a valid HTTP or HTTPS URL")


@api.get("/assessments/{rid}")
def assessment(rid: str, ctx=account):
    return detail(ctx[0], ctx[1]["owner"], rid)


class Feedback(BaseModel):
    rating: Literal["too_high", "reasonable", "too_low"] | None
    score: int = Field(ge=0, le=100)


@api.put("/assessments/{rid}/feedback")
def rate_assessment(rid: str, data: Feedback, ctx=account):
    db, c = ctx
    if not db.execute(
        "UPDATE records SET feedback=? WHERE owner=? AND id=? AND score=?",
        (data.rating, c["owner"], rid, data.score),
    ).rowcount:
        detail(db, c["owner"], rid)
        raise HTTPException(
            409, "The score changed. Review the updated evidence first."
        )
    publish(db, c["owner"], "assessment_updated", rid)
    return detail(db, c["owner"], rid)


@api.get("/events")
@api.get("/assessments")
@api.get("/alerts")
def history(request: Request, before: int = 2**63 - 1, q: str = "", ctx=account):
    db, c = ctx
    key = request.url.path.split("/")[-1]
    where = {
        "events": "kind!='scan'",
        "alerts": "alert IS NOT NULL",
        "assessments": "TRUE",
    }[key]
    search = "strpos(target,lower(?))" if storage.POSTGRES else "instr(target,lower(?))"
    rows = db.execute(
        f"SELECT * FROM records WHERE owner=? AND seq<? AND {search}>0 AND {where} ORDER BY seq DESC LIMIT 50",
        (c["owner"], min(max(0, before), 2**63 - 1), q),
    )
    return [present(r) for r in rows]


@api.patch("/alerts/{rid}")
def disposition(rid: str, state: Literal["read", "dismissed"], ctx=account):
    db, c = ctx
    if not db.execute(
        "UPDATE records SET alert=? WHERE owner=? AND id=? AND alert IS NOT NULL",
        (state, c["owner"], rid),
    ).rowcount:
        raise HTTPException(404)
    publish(db, c["owner"], "assessment_updated", rid)
    return {"ok": True}


@api.get("/dashboard")
def overview(ctx=account):
    db, c = ctx
    user = c["owner"]
    rows = db.execute(
        "SELECT count(*) total,count(CASE WHEN kind!='scan' THEN 1 END) events,count(CASE WHEN alert='unread' THEN 1 END) alerts,count(CASE WHEN score>=50 THEN 1 END) high FROM records WHERE owner=?",
        (user,),
    ).fetchone()
    day = (
        "to_char(to_timestamp(received) AT TIME ZONE 'UTC','YYYY-MM-DD')"
        if storage.POSTGRES
        else "date(received,'unixepoch')"
    )
    trend = db.execute(
        f"SELECT {day} AS day,count(*) total,sum(CASE WHEN score>=50 THEN 1 ELSE 0 END) high FROM records WHERE owner=? AND received>=? GROUP BY 1 ORDER BY 1",
        (user, (int(time.time()) // DAY - 6) * DAY),
    ).fetchall()
    return {
        **dict(rows),
        "trend": [dict(x) for x in trend],
        "cursor": db.execute(
            "SELECT coalesce(max(seq),0) FROM stream WHERE owner=?", (user,)
        ).fetchone()[0],
    }


class Preferences(BaseModel):
    days: int = Field(ge=1, le=30)
    network: bool
    muted: bool


@api.get("/preferences")
def settings(ctx=account):
    return dict(
        ctx[0]
        .execute(
            "SELECT days,network,muted,email FROM users WHERE id=?", (ctx[1]["owner"],)
        )
        .fetchone()
    )


@api.patch("/preferences")
def preferences(data: Preferences, ctx=account):
    db, c = ctx
    user = c["owner"]
    db.execute(
        "UPDATE users SET days=?,muted=?,network=? WHERE id=?",
        (data.days, int(data.muted), int(data.network), user),
    )
    if not data.network:
        db.execute(
            """UPDATE records SET facts=replace(facts,'"pending"','"disabled"') WHERE owner=?""",
            (user,),
        )
    cleanup(db)
    publish(db, user, "resync_required")
    return settings(ctx)


@api.post("/exports")
def export(ctx=account):
    return [
        present(r)
        for r in ctx[0].execute(
            "SELECT * FROM records WHERE owner=? ORDER BY seq", (ctx[1]["owner"],)
        )
    ]


@api.delete("/me/history")
def clear_history(ctx=account):
    """Keep the caller and preferences. Reject late uploads from revoked devices."""
    db, c = ctx
    owner = c["owner"]
    removed = db.execute("DELETE FROM records WHERE owner=?", (owner,)).rowcount
    db.execute("DELETE FROM stream WHERE owner=?", (owner,))
    db.execute("DELETE FROM credentials WHERE owner=? AND id<>?", (owner, c["id"]))
    publish(db, owner, "history_cleared")
    return {"removed": removed}


@api.delete("/me/data")
def delete(ctx=account):
    db, c = ctx
    for table in ("records", "stream", "credentials"):
        db.execute(f"DELETE FROM {table} WHERE owner=?", (c["owner"],))
    db.execute("DELETE FROM users WHERE id=?", (c["owner"],))
    return {"ok": True}


def research_metrics():
    # The live API reads aggregate results only. No weights or training dependencies.
    try:
        report = json.loads((HERE.parents[1] / "ml" / "results.json").read_text())
        external = report["external"]
        return {
            "external_test": f"{external['rows']:,} URLs · {external['overlap']} shared domains",
            "precision_target": "90% on both tests",
            **{
                f"{key}_precision": f"{report[key]['precision']:.2%} internal · {external[key]['precision']:.2%} external"
                for key in ("logistic", "forest", "host_only", "lexical")
            },
            "external_false_positives": f"{external['logistic']['false_positive_rate']:.2%} logistic · {external['forest']['false_positive_rate']:.2%} forest",
        }
    except (OSError, KeyError, TypeError, ValueError):
        return {"external_test": "Report unavailable"}


@api.get("/diagnostics")
def diagnostics(ctx=account):
    db, c = ctx
    pending = db.execute(
        """SELECT count(*) FROM records WHERE owner=? AND facts LIKE '%"pending"%'""",
        (c["owner"],),
    ).fetchone()[0]
    return dict(
        database="Connected",
        ratings=db.execute(
            "SELECT count(*) FROM records WHERE owner=? AND feedback IS NOT NULL",
            (c["owner"],),
        ).fetchone()[0],
        worker="Stopped" if app.state.worker.done() else "Running",
        pending=pending,
        api_p95_ms=round(sorted(latency)[int(len(latency) * 0.95)], 1)
        if latency
        else None,
        reputation=feed.status(),
        ml="Disabled · Research only",
        **research_metrics(),
        external_ai="Opt-in" if assistant.configured() else "Disabled",
    )


class Query(BaseModel):
    ids: list[str] = Field(default_factory=list, max_length=2)
    question: str = Field(min_length=1, max_length=500)
    external: bool = False
    consent: bool = False


@api.get("/copilot/options")
def options(ctx=account):
    return {"external": assistant.configured()}


@api.post("/copilot/query")
def copilot(data: Query, ctx=account):
    db, c = ctx
    question = data.question.lower()
    ids = list(dict.fromkeys(data.ids))
    total = None
    if not ids:
        if data.external:
            raise HTTPException(403, "External mode requires selected assessments")
        if not re.search(
            r"\b(history|events?|visits?|redirects?|alerts?|scans?|activity|navigation)\b",
            question,
        ):
            return dict(
                answer=assistant.UNSUPPORTED
                + " Select a record or ask about recent activity.",
                citations=[],
                mode="local",
            )
        ids, total = assistant.history(db, c["owner"], question)
    items = [detail(db, c["owner"], rid) for rid in ids]
    if data.external and (not data.consent or not assistant.configured()):
        raise HTTPException(403, "External processing unavailable or missing consent")
    if total is None and not re.search(
        r"\b(risk|riskier|compare|why|explain|checked|checks|evidence|safe|safer|next steps?|signals?|coverage|dns|tls|certificate|domain age|how old|registered|registration|rdap|reputation|redirects?|alerts?|score|phishing)\b",
        question,
    ):
        return dict(answer=assistant.UNSUPPORTED, citations=[], mode="local")
    db.commit()
    return assistant.answer(items, question, total, data.external)


def stream_start(token, after):
    # A dashboard can rebuild from HTTP snapshots instead of replaying days of IDs.
    if after != "latest" and (type(after) is not int or after < 0 or after > 2**63 - 1):
        raise ValueError("Invalid cursor")
    with database(read=True) as db:
        user = identity(db, token, ["session"])["owner"]
        bounds = db.execute(
            "SELECT min(seq) lo,max(seq) hi FROM stream WHERE owner=?", (user,)
        ).fetchone()
        newest = bounds["hi"] or 0
        if after == "latest":
            return user, newest, "snapshot"
        if after and (after > newest or after < bounds["lo"]):
            return user, newest, "resync_required"
        return user, after, None


def stream_page(token, user, cursor):
    with database(read=True) as db:
        if identity(db, token, ["session"])["owner"] != user:
            raise HTTPException(401)
        return db.execute(
            "SELECT seq,kind,record FROM stream WHERE owner=? AND seq>? ORDER BY seq LIMIT 100",
            (user, cursor),
        ).fetchall()


@api.websocket("/stream")
async def stream(ws: WebSocket):
    if not browser_origin_allowed(ws.headers, socket=True):
        await ws.close(code=1008)
        return
    await ws.accept()
    try:
        data = await asyncio.wait_for(ws.receive_json(), 5)
        token = data["token"]
        if not isinstance(token, str) or len(token) > 128:
            raise ValueError("Invalid token")
        user, cursor, status = await asyncio.to_thread(
            stream_start, token, data["after"]
        )
        if status:
            await ws.send_json({"kind": status, "seq": cursor})
        while True:
            rows = await asyncio.to_thread(stream_page, token, user, cursor)
            for row in rows:
                await ws.send_json(dict(row))
                cursor = row["seq"]
            await ws.send_json({"kind": "heartbeat", "seq": cursor})
            if len(rows) == 100:
                continue
            await asyncio.sleep(0.7)
            try:
                await asyncio.wait_for(ws.receive_text(), 0.1)
            except asyncio.TimeoutError:
                pass
    except WebSocketDisconnect:
        pass
    except (
        HTTPException,
        ValueError,
        OverflowError,
        KeyError,
        TypeError,
        TimeoutError,
    ):
        await ws.close(1008)


app.include_router(api)
app.mount(
    "/",
    StaticFiles(directory=HERE.parent / "dashboard/dist", html=True, check_dir=False),
)
