from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import smtplib
import sqlite3
import sys
import time
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from getpass import getpass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Depends, FastAPI, HTTPException, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DB_PATH = Path(os.getenv("SSC_DATABASE", str(BASE_DIR / "secure_shell_chat.db"))).resolve()
APP_ENV = os.getenv("APP_ENV", "development").lower()
COOKIE_SECURE = os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true"
SESSION_HOURS = int(os.getenv("SESSION_HOURS", "12"))
INVITE_HOURS = int(os.getenv("INVITE_HOURS", "72"))
MAX_MESSAGE_CHARS = 4000
password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

# A lightweight per-process limiter for the academic prototype. For a multi-worker
# or internet-facing deployment, replace this with a shared Redis-backed limiter.
_login_attempts: dict[str, list[float]] = {}
_password_reset_attempts: dict[str, list[float]] = {}

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS organizations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'member')),
    public_key_json TEXT,
    is_active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS invites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role = 'member'),
    created_by INTEGER NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_password_reset_user ON password_reset_tokens(user_id, created_at);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    sender_id INTEGER NOT NULL REFERENCES users(id),
    recipient_id INTEGER NOT NULL REFERENCES users(id),
    ciphertext TEXT NOT NULL,
    iv TEXT NOT NULL,
    wraps_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(org_id, sender_id, recipient_id, id);
CREATE TABLE IF NOT EXISTS message_reactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ciphertext TEXT NOT NULL,
    iv TEXT NOT NULL,
    wraps_json TEXT NOT NULL,
   created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_message_reactions_message
    ON message_reactions(message_id, id);
CREATE TABLE IF NOT EXISTS calls (
    id TEXT PRIMARY KEY,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    created_by INTEGER NOT NULL REFERENCES users(id),
    title TEXT NOT NULL,
    call_type TEXT NOT NULL CHECK (call_type IN ('direct', 'meeting')),
    video_enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN ('ringing', 'active', 'ended')),
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ended_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_calls_org_status ON calls(org_id, status, created_at);
CREATE TABLE IF NOT EXISTS call_participants (
    call_id TEXT NOT NULL REFERENCES calls(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK (status IN ('invited', 'accepted', 'declined', 'left')),
    joined_at TEXT,
    PRIMARY KEY (call_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_call_participants_user ON call_participants(user_id, status);
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    UNIQUE(org_id, name)
);
CREATE TABLE IF NOT EXISTS project_members (
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    added_at TEXT NOT NULL,
    PRIMARY KEY(project_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_project_members_user ON project_members(user_id, project_id);
CREATE TABLE IF NOT EXISTS project_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    author_id INTEGER NOT NULL REFERENCES users(id),
    item_type TEXT NOT NULL CHECK(item_type IN ('note','task','decision')),
    ciphertext TEXT NOT NULL,
    iv TEXT NOT NULL,
    wraps_json TEXT NOT NULL,
    assignee_id INTEGER REFERENCES users(id),
    due_date TEXT,
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','completed')),
    integrity_hash TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_project_items_project ON project_items(project_id, created_at);
CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    author_id INTEGER NOT NULL REFERENCES users(id),
    assignee_id INTEGER NOT NULL REFERENCES users(id),
    ciphertext TEXT NOT NULL,
    iv TEXT NOT NULL,
    wraps_json TEXT NOT NULL,
    due_date TEXT,
    status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','completed')),
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tasks_people ON tasks(org_id, author_id, assignee_id, created_at);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    author_id INTEGER NOT NULL REFERENCES users(id),
    recipient_id INTEGER NOT NULL REFERENCES users(id),
    ciphertext TEXT NOT NULL,
    iv TEXT NOT NULL,
    wraps_json TEXT NOT NULL,
    integrity_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_decisions_people ON decisions(org_id, author_id, recipient_id, created_at);
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    actor_id INTEGER REFERENCES users(id),
    target_user_id INTEGER REFERENCES users(id),
    event_type TEXT NOT NULL,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_security_events_org ON security_events(org_id, created_at DESC);
"""


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or utc_now()).isoformat(timespec="seconds")


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


@contextmanager
def db_conn():
    conn = sqlite3.connect(DB_PATH, timeout=10, isolation_level="DEFERRED")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with db_conn() as conn:
        conn.executescript(SCHEMA)


def normalized_email(email: str) -> str:
    return email.strip().lower()


def valid_email(email: str) -> bool:
    # Intentionally pragmatic validation; email ownership verification is a production upgrade.
    return len(email) <= 254 and re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email) is not None


def check_password(password: str) -> None:
    if len(password) < 12:
        raise HTTPException(status_code=400, detail="Use a password with at least 12 characters.")
    if len(password) > 1024:
        raise HTTPException(status_code=400, detail="Password is too long.")


def get_user_by_session(raw_token: str | None) -> sqlite3.Row | None:
    if not raw_token:
        return None
    digest = token_hash(raw_token)
    with db_conn() as conn:
        row = conn.execute(
            """SELECT u.id, u.org_id, u.email, u.role, u.public_key_json, u.is_active,
                      o.name AS org_name, s.expires_at
               FROM sessions s
               JOIN users u ON u.id = s.user_id
               JOIN organizations o ON o.id = u.org_id
               WHERE s.token_hash = ?""",
            (digest,),
        ).fetchone()
        if not row:
            return None
        if not row["is_active"] or row["expires_at"] <= iso():
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (digest,))
            return None
        return row


def current_user(request: Request) -> sqlite3.Row:
    row = get_user_by_session(request.cookies.get("ssc_session"))
    if not row:
        raise HTTPException(status_code=401, detail="Please log in.")
    return row


def require_admin(user: sqlite3.Row = Depends(current_user)) -> sqlite3.Row:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Organization administrator permission required.")
    return user


def rate_limit_login(request: Request, email: str) -> None:
    address = request.client.host if request.client else "unknown"
    key = f"{address}:{normalized_email(email)}"
    now = time.time()
    recent = [stamp for stamp in _login_attempts.get(key, []) if now - stamp < 900]
    if len(recent) >= 8:
        raise HTTPException(status_code=429, detail="Too many login attempts. Wait 15 minutes and try again.")
    recent.append(now)
    _login_attempts[key] = recent


def check_same_origin(request: Request) -> None:
    origin = request.headers.get("origin")
    if not origin:
        return
    host = request.headers.get("host", "")
    expected = f"{'https' if request.url.scheme == 'https' else 'http'}://{host}"
    if origin.rstrip("/") != expected.rstrip("/"):
        raise HTTPException(status_code=403, detail="Cross-origin request blocked.")


def validate_public_jwk(jwk: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(jwk, dict):
        raise HTTPException(status_code=400, detail="Invalid public key.")
    if jwk.get("kty") != "RSA" or not isinstance(jwk.get("n"), str) or not isinstance(jwk.get("e"), str):
        raise HTTPException(status_code=400, detail="A WebCrypto RSA public key is required.")
    # Decode and validate the actual RSA public numbers instead of trusting string length.
    if not re.fullmatch(r"[A-Za-z0-9_-]+", jwk["n"]) or not re.fullmatch(r"[A-Za-z0-9_-]+", jwk["e"]):
        raise HTTPException(status_code=400, detail="Invalid public-key encoding.")
    if any(field in jwk for field in ("d", "p", "q", "dp", "dq", "qi", "oth")):
        raise HTTPException(status_code=400, detail="Never upload a private key.")
    try:
        n_raw = base64.urlsafe_b64decode(jwk["n"] + "=" * ((4 - len(jwk["n"]) % 4) % 4))
        e_raw = base64.urlsafe_b64decode(jwk["e"] + "=" * ((4 - len(jwk["e"]) % 4) % 4))
        n_int = int.from_bytes(n_raw, "big")
        e_int = int.from_bytes(e_raw, "big")
        checked_key = rsa.RSAPublicNumbers(e_int, n_int).public_key()
        if checked_key.key_size < 3072 or checked_key.key_size > 4096:
            raise ValueError("unsupported RSA key size")
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail="Use a valid RSA public key of at least 3072 bits.") from exc
    return {"kty": "RSA", "n": jwk["n"], "e": jwk["e"], "alg": "RSA-OAEP-256", "ext": True, "key_ops": ["encrypt"]}


def decode_b64_size(value: Any, field_name: str, min_len: int, max_len: int) -> bytes:
    if not isinstance(value, str) or not value or len(value) > max_len * 2:
        raise HTTPException(status_code=400, detail=f"Invalid {field_name}.")
    try:
        raw = base64.b64decode(value, validate=True)
    except Exception:
        raise HTTPException(status_code=400, detail=f"Invalid {field_name} encoding.")
    if not min_len <= len(raw) <= max_len:
        raise HTTPException(status_code=400, detail=f"Invalid {field_name} length.")
    return raw


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=1024)
    invite_token: str = Field(min_length=32, max_length=128)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=1024)


class PasswordResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)


class PasswordResetConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    code: str = Field(min_length=20, max_length=128)
    new_password: str = Field(min_length=12, max_length=1024)


def _allow_password_reset_request(request: Request, email: str) -> None:
    """Small in-memory throttle suitable only for this single-process prototype."""
    address = request.client.host if request.client else "unknown"
    now = time.time()
    keys = [f"ip:{address}", f"email:{address}:{email}"]
    for key in keys:
        recent = [stamp for stamp in _password_reset_attempts.get(key, []) if now - stamp < 900]
        if len(recent) >= (6 if key.startswith("ip:") else 3):
            raise HTTPException(status_code=429, detail="Too many reset requests. Wait 15 minutes and try again.")
        recent.append(now)
        _password_reset_attempts[key] = recent


def _send_password_reset_code(email: str, code: str) -> bool:
    """Send through SMTP when configured; otherwise print to the local dev server console.

    Console delivery is a demonstration-only fallback. It must not be enabled for production.
    """
    smtp_host = os.getenv("SSC_SMTP_HOST", "").strip()
    if smtp_host:
        smtp_port = int(os.getenv("SSC_SMTP_PORT", "587"))
        smtp_user = os.getenv("SSC_SMTP_USERNAME", "")
        smtp_password = os.getenv("SSC_SMTP_PASSWORD", "")
        sender = os.getenv("SSC_SMTP_FROM", smtp_user).strip()
        if not sender:
            raise RuntimeError("SSC_SMTP_FROM or SSC_SMTP_USERNAME must be configured for email delivery.")
        message = EmailMessage()
        message["Subject"] = "Secure Shell password reset code"
        message["From"] = sender
        message["To"] = email
        message.set_content(
            "A password reset was requested for your Secure Shell account.\n\n"
            f"Your one-time reset code is: {code}\n\n"
            "The code expires in 10 minutes and can be used only once. "
            "If you did not request this, you can ignore this email.\n"
        )
        use_ssl = os.getenv("SSC_SMTP_USE_SSL", "false").lower() == "true"
        if use_ssl:
            with smtplib.SMTP_SSL(smtp_host, smtp_port, timeout=10) as server:
                if smtp_user:
                    server.login(smtp_user, smtp_password)
                server.send_message(message)
        else:
            with smtplib.SMTP(smtp_host, smtp_port, timeout=10) as server:
                server.ehlo()
                if os.getenv("SSC_SMTP_STARTTLS", "true").lower() == "true":
                    server.starttls()
                    server.ehlo()
                if smtp_user:
                    server.login(smtp_user, smtp_password)
                server.send_message(message)
        return True

    console_enabled = os.getenv("SSC_PASSWORD_RESET_CONSOLE", "true").lower() == "true"
    if APP_ENV != "production" and console_enabled:
        print("\n[DEVELOPMENT PASSWORD RESET] One-time code for " + email + ": " + code + "\n", flush=True)
        return True
    return False


class KeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    public_key: dict[str, Any]


class InviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expires_hours: int = Field(default=INVITE_HOURS, ge=1, le=168)


class MessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recipient_id: int = Field(gt=0)
    ciphertext: str = Field(min_length=20, max_length=50000)
    iv: str = Field(min_length=16, max_length=32)
    wraps: dict[str, str]


class EncryptedReactionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ciphertext: str = Field(min_length=20, max_length=50000)
    iv: str = Field(min_length=16, max_length=32)
    wraps: dict[str, str]


class CallCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    call_type: Literal["direct", "meeting"]
    participant_ids: list[int] = Field(min_length=1, max_length=3)
    title: str = Field(default="Secure Shell call", min_length=1, max_length=120)
    video_enabled: bool = True


class ProjectCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    member_ids: list[int] = Field(default_factory=list, max_length=30)


class ProjectItemCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    item_type: Literal["note", "task", "decision"]
    ciphertext: str = Field(min_length=20, max_length=50000)
    iv: str = Field(min_length=16, max_length=32)
    wraps: dict[str, str]
    assignee_id: int | None = Field(default=None, gt=0)
    due_date: str | None = None


class EncryptedTaskRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recipient_id: int = Field(gt=0)
    ciphertext: str = Field(min_length=20, max_length=50000)
    iv: str = Field(min_length=16, max_length=32)
    wraps: dict[str, str]
    due_date: str | None = None


class EncryptedDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    recipient_id: int = Field(gt=0)
    ciphertext: str = Field(min_length=20, max_length=50000)
    iv: str = Field(min_length=16, max_length=32)
    wraps: dict[str, str]
    due_date: str | None = None


def _validate_due_date(value: str | None) -> str | None:
    if value in (None, ""):
        return None
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Due date must use YYYY-MM-DD format.") from exc
    return value


def _validate_encrypted_envelope(ciphertext: str, iv: str, wraps: dict[str, str], expected_user_ids: set[int]) -> None:
    decode_b64_size(iv, "IV", 12, 12)
    decode_b64_size(ciphertext, "ciphertext", 17, 20000)
    expected = {str(user_id) for user_id in expected_user_ids}
    if set(wraps) != expected:
        raise HTTPException(status_code=400, detail="The encrypted key must be wrapped for every authorized participant and no others.")
    for wrapped in wraps.values():
        decode_b64_size(wrapped, "wrapped key", 384, 512)


def _integrity_hash(ciphertext: str, iv: str, wraps: dict[str, str]) -> str:
    canonical = json.dumps(wraps, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((ciphertext + "." + iv + "." + canonical).encode("utf-8")).hexdigest()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if APP_ENV == "production" and not COOKIE_SECURE:
        raise RuntimeError("APP_ENV=production requires SESSION_COOKIE_SECURE=true and a verified HTTPS deployment.")
    init_db()
    yield


app = FastAPI(title="Secure Shell Business Chat", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


class CallHub:
    """In-process WebRTC signalling hub for the single-worker academic prototype."""
    def __init__(self) -> None:
        self.rooms: dict[str, dict[int, WebSocket]] = {}
        self.lock = asyncio.Lock()

    async def join(self, call_id: str, user_id: int, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self.lock:
            room = self.rooms.setdefault(call_id, {})
            existing_ids = list(room.keys())
            room[user_id] = websocket
        await websocket.send_json({"type": "room-state", "participants": existing_ids})
        await self.broadcast(call_id, {"type": "peer-joined", "user_id": user_id}, exclude=user_id)

    async def broadcast(self, call_id: str, payload: dict[str, Any], exclude: int | None = None) -> None:
        async with self.lock:
            peers = list(self.rooms.get(call_id, {}).items())
        for peer_id, socket in peers:
            if peer_id == exclude:
                continue
            try:
                await socket.send_json(payload)
            except Exception:
                pass

    async def relay(self, call_id: str, sender_id: int, target_id: int, payload: dict[str, Any]) -> bool:
        async with self.lock:
            socket = self.rooms.get(call_id, {}).get(target_id)
        if not socket:
            return False
        await socket.send_json({**payload, "from": sender_id})
        return True

    async def disconnect(self, call_id: str, user_id: int) -> None:
        async with self.lock:
            room = self.rooms.get(call_id, {})
            room.pop(user_id, None)
            if not room:
                self.rooms.pop(call_id, None)
        await self.broadcast(call_id, {"type": "peer-left", "user_id": user_id})

    async def end_room(self, call_id: str) -> None:
        await self.broadcast(call_id, {"type": "call-ended"})
        async with self.lock:
            peers = list(self.rooms.pop(call_id, {}).values())
        for socket in peers:
            try:
                await socket.close(code=1000, reason="Call ended")
            except Exception:
                pass


call_hub = CallHub()


@app.middleware("http")
async def security_headers(request: Request, call_next):
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        check_same_origin(request)
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(self), microphone=(self), display-capture=(self), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self' wss:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
    )
    response.headers["Cache-Control"] = "no-store"
    if APP_ENV == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.get("/")
def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/static/{filename}")
def static_file(filename: str):
    # Only known static files are served; no arbitrary paths are accepted.
    allowed = {"app.js", "styles.css", "features.js"}
    if filename not in allowed:
        raise HTTPException(status_code=404, detail="Not found.")
    return FileResponse(STATIC_DIR / filename)


@app.get("/api/healthz")
def healthz():
    return {"status": "ok", "service": "secure-shell-business-chat"}


@app.post("/api/register")
def register(body: RegisterRequest, request: Request):
    check_same_origin(request)
    email = normalized_email(body.email)
    if not valid_email(email):
        raise HTTPException(status_code=400, detail="Enter a valid work email address.")
    check_password(body.password)
    now = iso()
    with db_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        invite = conn.execute(
            "SELECT * FROM invites WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?",
            (token_hash(body.invite_token.strip()), now),
        ).fetchone()
        if not invite:
            raise HTTPException(status_code=400, detail="Invitation is invalid, expired, or already used.")
        existing = conn.execute(
            "SELECT id FROM users WHERE org_id = ? AND email = ?", (invite["org_id"], email)
        ).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="An account with this email already exists in the organization.")
        password_hash = password_hasher.hash(body.password)
        cursor = conn.execute(
            """INSERT INTO users(org_id, email, password_hash, role, created_at)
               VALUES (?, ?, ?, 'member', ?)""",
            (invite["org_id"], email, password_hash, now),
        )
        conn.execute("UPDATE invites SET used_at = ? WHERE id = ? AND used_at IS NULL", (now, invite["id"]))
        user_id = cursor.lastrowid
    return {"ok": True, "message": "Account created. Log in to initialize your encryption key on this browser.", "user_id": user_id}


@app.post("/api/login")
def login(body: LoginRequest, request: Request, response: Response):
    check_same_origin(request)
    rate_limit_login(request, body.email)
    email = normalized_email(body.email)
    with db_conn() as conn:
        user = conn.execute(
            "SELECT * FROM users WHERE email = ? AND is_active = 1 ORDER BY id LIMIT 1", (email,)
        ).fetchone()
        # The generic response avoids revealing whether an account exists.
        if not user:
            raise HTTPException(status_code=401, detail="Email or password is incorrect.")
        try:
            password_hasher.verify(user["password_hash"], body.password)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            raise HTTPException(status_code=401, detail="Email or password is incorrect.")
        if password_hasher.check_needs_rehash(user["password_hash"]):
            conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hasher.hash(body.password), user["id"]))
        raw = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO sessions(token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
            (token_hash(raw), user["id"], iso(utc_now() + timedelta(hours=SESSION_HOURS)), iso()),
        )
    response.set_cookie(
        "ssc_session", raw, max_age=SESSION_HOURS * 3600, httponly=True, secure=COOKIE_SECURE,
        samesite="strict", path="/"
    )
    return {"ok": True}


@app.post("/api/password-reset/request")
def request_password_reset(body: PasswordResetRequest, request: Request):
    """Request a one-time password reset code without revealing account existence."""
    check_same_origin(request)
    email = normalized_email(body.email)
    if not valid_email(email):
        raise HTTPException(status_code=400, detail="Enter a valid email address.")
    _allow_password_reset_request(request, email)
    generic_message = "If an active account uses that email, a reset code will be sent. In local demo mode without SMTP email settings, check the application server terminal."

    with db_conn() as conn:
        user = conn.execute(
            "SELECT id, email FROM users WHERE email = ? AND is_active = 1 ORDER BY id LIMIT 1",
            (email,),
        ).fetchone()
    if not user:
        return {"ok": True, "message": generic_message}

    code = secrets.token_urlsafe(24)
    try:
        delivered = _send_password_reset_code(email, code)
    except Exception as exc:
        # Do not leak SMTP internals or whether the account exists to the caller.
        print(f"[PASSWORD RESET] Delivery failed: {type(exc).__name__}", file=sys.stderr, flush=True)
        return {"ok": True, "message": generic_message}
    if not delivered:
        return {"ok": True, "message": generic_message}

    now = iso()
    with db_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL",
            (now, user["id"]),
        )
        conn.execute(
            """INSERT INTO password_reset_tokens(user_id, token_hash, expires_at, created_at)
               VALUES (?, ?, ?, ?)""",
            (user["id"], token_hash(code), iso(utc_now() + timedelta(minutes=10)), now),
        )
    return {"ok": True, "message": generic_message}


@app.post("/api/password-reset/confirm")
def confirm_password_reset(body: PasswordResetConfirmRequest, request: Request):
    """Consume a valid one-time reset code and update only the login password.

    The existing public encryption key is intentionally left unchanged. This route does
    not recover or transfer a browser's private encryption key.
    """
    check_same_origin(request)
    email = normalized_email(body.email)
    if not valid_email(email):
        raise HTTPException(status_code=400, detail="Invalid email or reset code.")
    check_password(body.new_password)
    address = request.client.host if request.client else "unknown"
    now = iso()

    with db_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        user = conn.execute(
            "SELECT id FROM users WHERE email = ? AND is_active = 1 ORDER BY id LIMIT 1",
            (email,),
        ).fetchone()
        if not user:
            raise HTTPException(status_code=400, detail="Invalid or expired reset code. Request a new code and try again.")
        reset_row = conn.execute(
            """SELECT id, token_hash, expires_at, attempts FROM password_reset_tokens
               WHERE user_id = ? AND used_at IS NULL ORDER BY id DESC LIMIT 1""",
            (user["id"],),
        ).fetchone()
        if not reset_row or reset_row["expires_at"] <= now or reset_row["attempts"] >= 5:
            if reset_row:
                conn.execute("UPDATE password_reset_tokens SET used_at = ? WHERE id = ?", (now, reset_row["id"]))
            raise HTTPException(status_code=400, detail="Invalid or expired reset code. Request a new code and try again.")
        if not secrets.compare_digest(reset_row["token_hash"], token_hash(body.code.strip())):
            attempts = reset_row["attempts"] + 1
            conn.execute(
                "UPDATE password_reset_tokens SET attempts = ?, used_at = ? WHERE id = ?",
                (attempts, now if attempts >= 5 else None, reset_row["id"]),
            )
            raise HTTPException(status_code=400, detail="Invalid or expired reset code. Request a new code and try again.")

        new_hash = password_hasher.hash(body.new_password)
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, user["id"]))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))
        conn.execute("UPDATE password_reset_tokens SET used_at = ? WHERE user_id = ? AND used_at IS NULL", (now, user["id"]))

    return {
        "ok": True,
        "message": "Password updated. Please sign in again. Your existing encryption key was not changed.",
    }


@app.post("/api/logout")
def logout(request: Request, response: Response):
    check_same_origin(request)
    raw = request.cookies.get("ssc_session")
    if raw:
        with db_conn() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash(raw),))
    response.delete_cookie("ssc_session", path="/", httponly=True, secure=COOKIE_SECURE, samesite="strict")
    return {"ok": True}


@app.get("/api/me")
def me(user: sqlite3.Row = Depends(current_user)):
    return {
        "id": user["id"], "email": user["email"], "role": user["role"],
        "organization": user["org_name"], "public_key": json.loads(user["public_key_json"]) if user["public_key_json"] else None,
    }


@app.post("/api/keys")
def register_public_key(body: KeyRequest, user: sqlite3.Row = Depends(current_user)):
    public_key = validate_public_jwk(body.public_key)
    serialized = json.dumps(public_key, separators=(",", ":"), sort_keys=True)
    with db_conn() as conn:
        conn.execute("BEGIN IMMEDIATE")
        existing = conn.execute("SELECT public_key_json FROM users WHERE id = ?", (user["id"],)).fetchone()
        if existing["public_key_json"]:
            if existing["public_key_json"] != serialized:
                raise HTTPException(status_code=409, detail="An encryption key is already registered. Key replacement is disabled to protect access to existing messages.")
            return {"ok": True, "already_registered": True}
        conn.execute("UPDATE users SET public_key_json = ? WHERE id = ? AND public_key_json IS NULL", (serialized, user["id"]))
    return {"ok": True, "already_registered": False}


@app.get("/api/users")
def list_users(user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT id, email, role, public_key_json FROM users WHERE org_id = ? AND is_active = 1 ORDER BY email",
            (user["org_id"],),
        ).fetchall()
    return {
        "users": [
            {"id": r["id"], "email": r["email"], "role": r["role"],
             "has_key": bool(r["public_key_json"]),
             "public_key": json.loads(r["public_key_json"]) if r["public_key_json"] else None}
            for r in rows if r["id"] != user["id"]
        ]
    }


@app.get("/api/messages")
def get_messages(with_user: int, user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        peer = conn.execute(
            "SELECT id FROM users WHERE id = ? AND org_id = ? AND is_active = 1",
            (with_user, user["org_id"]),
        ).fetchone()
        if not peer:
            raise HTTPException(status_code=404, detail="Conversation not found.")

        rows = conn.execute(
            """SELECT id, sender_id, recipient_id, ciphertext, iv, wraps_json, created_at
               FROM messages WHERE org_id = ? AND
               ((sender_id = ? AND recipient_id = ?) OR
                (sender_id = ? AND recipient_id = ?))
               ORDER BY id DESC LIMIT 300""",
            (user["org_id"], user["id"], with_user, with_user, user["id"]),
        ).fetchall()

        rows.reverse()
        message_ids = [row["id"] for row in rows]
        reactions_by_message = {message_id: [] for message_id in message_ids}

        if message_ids:
            placeholders = ",".join("?" for _ in message_ids)
            reaction_rows = conn.execute(
                f"""SELECT id, message_id, user_id, ciphertext, iv,
                           wraps_json, created_at
                    FROM message_reactions
                    WHERE message_id IN ({placeholders})
                    ORDER BY id""",
                tuple(message_ids),
            ).fetchall()

            for reaction in reaction_rows:
                wraps = json.loads(reaction["wraps_json"])
                reactions_by_message[reaction["message_id"]].append({
                    "id": reaction["id"],
                    "user_id": reaction["user_id"],
                    "ciphertext": reaction["ciphertext"],
                    "iv": reaction["iv"],
                    "wrapped_key": wraps.get(str(user["id"])),
                    "created_at": reaction["created_at"],
                })

    result = []
    for row in rows:
        wraps = json.loads(row["wraps_json"])
        result.append({
            "id": row["id"],
            "sender_id": row["sender_id"],
            "recipient_id": row["recipient_id"],
            "ciphertext": row["ciphertext"],
            "iv": row["iv"],
            "wrapped_key": wraps.get(str(user["id"])),
            "created_at": row["created_at"],
            "reactions": reactions_by_message.get(row["id"], []),
        })

    return {"messages": result}


@app.post("/api/messages")
def send_message(body: MessageRequest, user: sqlite3.Row = Depends(current_user)):
    if body.recipient_id == user["id"]:
        raise HTTPException(status_code=400, detail="Choose another organization member.")
    with db_conn() as conn:
        recipient = conn.execute(
            "SELECT id, public_key_json FROM users WHERE id = ? AND org_id = ? AND is_active = 1",
            (body.recipient_id, user["org_id"]),
        ).fetchone()
        if not recipient:
            raise HTTPException(status_code=404, detail="Recipient not found in your organization.")
        if not user["public_key_json"] or not recipient["public_key_json"]:
            raise HTTPException(status_code=409, detail="Both people must initialize their encryption keys before chatting.")
        if set(body.wraps.keys()) != {str(user["id"]), str(recipient["id"])}:
            raise HTTPException(status_code=400, detail="A message key must be wrapped for both conversation participants.")
        # AES-GCM uses a 12-byte nonce; RSA-OAEP-3072 wrapped AES-256 keys are 384 bytes.
        decode_b64_size(body.iv, "IV", 12, 12)
        decode_b64_size(body.ciphertext, "ciphertext", 17, 20000)
        for key in body.wraps.values():
            decode_b64_size(key, "wrapped key", 384, 512)
        cursor = conn.execute(
            """INSERT INTO messages(org_id, sender_id, recipient_id, ciphertext, iv, wraps_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (user["org_id"], user["id"], recipient["id"], body.ciphertext, body.iv,
             json.dumps(body.wraps, separators=(",", ":")), iso()),
        )
        message_id = cursor.lastrowid
    return {"ok": True, "message_id": message_id}


@app.post("/api/messages/{message_id}/reactions")
def create_message_reaction(
    message_id: int,
    body: EncryptedReactionRequest,
    user: sqlite3.Row = Depends(current_user),
):
    with db_conn() as conn:
        message = conn.execute(
            """SELECT id, org_id, sender_id, recipient_id
               FROM messages
               WHERE id = ? AND org_id = ?
                 AND (sender_id = ? OR recipient_id = ?)""",
            (message_id, user["org_id"], user["id"], user["id"]),
        ).fetchone()

        if not message:
            raise HTTPException(status_code=404, detail="Message not found.")

        participants = (message["sender_id"], message["recipient_id"])
        other_id = (
            message["recipient_id"]
            if message["sender_id"] == user["id"]
            else message["sender_id"]
        )

        member_rows = conn.execute(
            """SELECT id, public_key_json FROM users
               WHERE org_id = ? AND is_active = 1 AND id IN (?, ?)""",
            (user["org_id"], *participants),
        ).fetchall()

        public_keys = {row["id"]: row["public_key_json"] for row in member_rows}

        if any(not public_keys.get(member_id) for member_id in participants):
            raise HTTPException(
                status_code=409,
                detail="Both participants must have initialized encryption keys.",
            )

        expected_wraps = {str(user["id"]), str(other_id)}
        if set(body.wraps.keys()) != expected_wraps:
            raise HTTPException(
                status_code=400,
                detail="Reaction encryption must include both participants.",
            )

        decode_b64_size(body.iv, "IV", 12, 12)
        decode_b64_size(body.ciphertext, "ciphertext", 17, 20000)

        for wrapped_key in body.wraps.values():
            decode_b64_size(wrapped_key, "wrapped key", 384, 512)

        existing = conn.execute(
            "SELECT COUNT(*) FROM message_reactions WHERE message_id = ? AND user_id = ?",
            (message_id, user["id"]),
        ).fetchone()[0]

        if existing >= 30:
            raise HTTPException(
                status_code=429,
                detail="Reaction limit reached for this message."
            )

        conn.execute(
            """INSERT INTO message_reactions
               (message_id, user_id, ciphertext, iv, wraps_json, created_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (
                message_id,
                user["id"],
                body.ciphertext,
                body.iv,
                json.dumps(body.wraps, separators=(",", ":"), sort_keys=True),
                iso(),
            ),
        )

    return {"ok": True, "message_id": message_id}


@app.post("/api/invites")
def create_invite(body: InviteRequest, user: sqlite3.Row = Depends(require_admin)):
    raw = secrets.token_urlsafe(32)
    created = utc_now()
    with db_conn() as conn:
        conn.execute(
            """INSERT INTO invites(org_id, token_hash, role, created_by, expires_at, created_at)
               VALUES (?, ?, 'member', ?, ?, ?)""",
            (user["org_id"], token_hash(raw), user["id"], iso(created + timedelta(hours=body.expires_hours)), iso(created)),
        )
    # Raw invitation is returned exactly once; only its hash is stored server-side.
    return {"ok": True, "invite_token": raw, "expires_at": iso(created + timedelta(hours=body.expires_hours))}


@app.get("/api/admin/summary")
def admin_summary(user: sqlite3.Row = Depends(require_admin)):
    with db_conn() as conn:
        members = conn.execute("SELECT COUNT(*) AS n FROM users WHERE org_id = ? AND is_active = 1", (user["org_id"],)).fetchone()["n"]
        invitations = conn.execute("SELECT COUNT(*) AS n FROM invites WHERE org_id = ? AND used_at IS NULL AND expires_at > ?", (user["org_id"], iso())).fetchone()["n"]
    return {"members": members, "active_invitations": invitations}



# Work Hub routes. Record contents are encrypted in the browser; the server stores
# ciphertext, IVs, participant key wraps, and routing/status metadata only.
@app.get("/api/projects")
def list_projects(user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute(
            """SELECT p.id, p.name, p.created_at, COUNT(pm_all.user_id) AS member_count
               FROM projects p
               JOIN project_members pm_me ON pm_me.project_id = p.id AND pm_me.user_id = ?
               LEFT JOIN project_members pm_all ON pm_all.project_id = p.id
               WHERE p.org_id = ?
               GROUP BY p.id ORDER BY p.created_at DESC""",
            (user["id"], user["org_id"]),
        ).fetchall()
    return {"projects": [dict(row) for row in rows]}


@app.post("/api/projects")
def create_project(body: ProjectCreateRequest, user: sqlite3.Row = Depends(current_user)):
    name = body.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Enter a project name.")
    member_ids = list(dict.fromkeys(body.member_ids))
    if user["id"] in member_ids:
        member_ids.remove(user["id"])
    if len(member_ids) > 30:
        raise HTTPException(status_code=400, detail="A project can have at most 30 invited teammates in this prototype.")
    with db_conn() as conn:
        all_ids = [user["id"], *member_ids]
        placeholders = ",".join("?" for _ in all_ids)
        rows = conn.execute(
            f"SELECT id, public_key_json FROM users WHERE org_id = ? AND is_active = 1 AND id IN ({placeholders})",
            (user["org_id"], *all_ids),
        ).fetchall()
        if {row["id"] for row in rows} != set(all_ids):
            raise HTTPException(status_code=400, detail="Every project member must be an active member of your organization.")
        if any(not row["public_key_json"] for row in rows):
            raise HTTPException(status_code=409, detail="Every project member must initialize an encryption key first.")
        now = iso()
        try:
            cursor = conn.execute(
                "INSERT INTO projects(org_id, name, created_by, created_at) VALUES (?, ?, ?, ?)",
                (user["org_id"], name, user["id"], now),
            )
        except sqlite3.IntegrityError as exc:
            raise HTTPException(status_code=409, detail="A project with this name already exists in your organization.") from exc
        project_id = cursor.lastrowid
        conn.executemany(
            "INSERT INTO project_members(project_id, user_id, added_at) VALUES (?, ?, ?)",
            [(project_id, member_id, now) for member_id in all_ids],
        )
    return {"ok": True, "project_id": project_id}


@app.get("/api/projects/{project_id}/members")
def list_project_members(project_id: int, user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        is_member = conn.execute(
            """SELECT 1 FROM project_members pm JOIN projects p ON p.id = pm.project_id
               WHERE pm.project_id = ? AND pm.user_id = ? AND p.org_id = ?""",
            (project_id, user["id"], user["org_id"]),
        ).fetchone()
        if not is_member:
            raise HTTPException(status_code=404, detail="Project not found.")
        rows = conn.execute(
            """SELECT u.id, u.email, u.role, u.public_key_json
               FROM project_members pm JOIN users u ON u.id = pm.user_id
               WHERE pm.project_id = ? AND u.is_active = 1 ORDER BY u.email""",
            (project_id,),
        ).fetchall()
    return {"members": [{"id": row["id"], "email": row["email"], "role": row["role"],
                          "public_key": json.loads(row["public_key_json"]) if row["public_key_json"] else None}
                         for row in rows]}


@app.get("/api/projects/{project_id}/items")
def list_project_items(project_id: int, user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        is_member = conn.execute(
            """SELECT 1 FROM project_members pm JOIN projects p ON p.id = pm.project_id
               WHERE pm.project_id = ? AND pm.user_id = ? AND p.org_id = ?""",
            (project_id, user["id"], user["org_id"]),
        ).fetchone()
        if not is_member:
            raise HTTPException(status_code=404, detail="Project not found.")
        rows = conn.execute(
            """SELECT id, author_id, item_type, ciphertext, iv, wraps_json, assignee_id,
                      due_date, status, integrity_hash, created_at
               FROM project_items WHERE project_id = ? ORDER BY id DESC""",
            (project_id,),
        ).fetchall()
    items = []
    for row in rows:
        wraps = json.loads(row["wraps_json"])
        items.append({"id": row["id"], "author_id": row["author_id"], "item_type": row["item_type"],
                      "ciphertext": row["ciphertext"], "iv": row["iv"], "wrapped_key": wraps.get(str(user["id"])),
                      "assignee_id": row["assignee_id"], "due_date": row["due_date"], "status": row["status"],
                      "integrity_hash": row["integrity_hash"], "created_at": row["created_at"]})
    return {"items": items}


@app.post("/api/projects/{project_id}/items")
def create_project_item(project_id: int, body: ProjectItemCreateRequest, user: sqlite3.Row = Depends(current_user)):
    due_date = _validate_due_date(body.due_date)
    with db_conn() as conn:
        project = conn.execute("SELECT id FROM projects WHERE id = ? AND org_id = ?", (project_id, user["org_id"])).fetchone()
        if not project:
            raise HTTPException(status_code=404, detail="Project not found.")
        members = conn.execute(
            """SELECT u.id FROM project_members pm JOIN users u ON u.id = pm.user_id
               WHERE pm.project_id = ? AND u.is_active = 1""", (project_id,)
        ).fetchall()
        member_ids = {row["id"] for row in members}
        if user["id"] not in member_ids:
            raise HTTPException(status_code=403, detail="You are not a member of this project.")
        if body.item_type == "task" and (body.assignee_id is None or body.assignee_id not in member_ids):
            raise HTTPException(status_code=400, detail="Choose a task assignee from this project.")
        if body.item_type != "task" and body.assignee_id is not None:
            raise HTTPException(status_code=400, detail="Only project tasks can have an assignee.")
        _validate_encrypted_envelope(body.ciphertext, body.iv, body.wraps, member_ids)
        integrity = _integrity_hash(body.ciphertext, body.iv, body.wraps) if body.item_type == "decision" else None
        cursor = conn.execute(
            """INSERT INTO project_items(project_id, author_id, item_type, ciphertext, iv, wraps_json,
                       assignee_id, due_date, status, integrity_hash, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)""",
            (project_id, user["id"], body.item_type, body.ciphertext, body.iv,
             json.dumps(body.wraps, separators=(",", ":"), sort_keys=True), body.assignee_id if body.item_type == "task" else None,
             due_date if body.item_type == "task" else None, integrity, iso()),
        )
    return {"ok": True, "item_id": cursor.lastrowid, "integrity_hash": integrity}


@app.post("/api/projects/{project_id}/items/{item_id}/complete")
def complete_project_item(project_id: int, item_id: int, user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        row = conn.execute(
            """SELECT pi.id, pi.status, pi.author_id, pi.assignee_id, pi.item_type
               FROM project_items pi JOIN project_members pm ON pm.project_id = pi.project_id
               JOIN projects p ON p.id = pi.project_id
               WHERE pi.id = ? AND pi.project_id = ? AND pm.user_id = ? AND p.org_id = ?""",
            (item_id, project_id, user["id"], user["org_id"]),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Project item not found.")
        if row["item_type"] != "task":
            raise HTTPException(status_code=400, detail="Only project tasks can be completed here.")
        if row["author_id"] != user["id"] and row["assignee_id"] != user["id"]:
            raise HTTPException(status_code=403, detail="Only the author or assignee can update this task.")
        new_status = "open" if row["status"] == "completed" else "completed"
        conn.execute("UPDATE project_items SET status = ? WHERE id = ?", (new_status, item_id))
    return {"ok": True, "status": new_status}


@app.get("/api/tasks")
def list_tasks(user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute(
            """SELECT id, author_id, assignee_id, ciphertext, iv, wraps_json, due_date, status, created_at
               FROM tasks WHERE org_id = ? AND (author_id = ? OR assignee_id = ?) ORDER BY id DESC""",
            (user["org_id"], user["id"], user["id"]),
        ).fetchall()
    tasks = []
    for row in rows:
        wraps = json.loads(row["wraps_json"])
        tasks.append({"id": row["id"], "author_id": row["author_id"], "assignee_id": row["assignee_id"],
                      "ciphertext": row["ciphertext"], "iv": row["iv"], "wrapped_key": wraps.get(str(user["id"])),
                      "due_date": row["due_date"], "status": row["status"], "created_at": row["created_at"]})
    return {"tasks": tasks}


@app.post("/api/tasks")
def create_task(body: EncryptedTaskRequest, user: sqlite3.Row = Depends(current_user)):
    due_date = _validate_due_date(body.due_date)
    if body.recipient_id == user["id"]:
        raise HTTPException(status_code=400, detail="Choose a teammate to assign the task to.")
    with db_conn() as conn:
        recipient = conn.execute(
            "SELECT id, public_key_json FROM users WHERE id = ? AND org_id = ? AND is_active = 1",
            (body.recipient_id, user["org_id"]),
        ).fetchone()
        if not recipient:
            raise HTTPException(status_code=404, detail="Task assignee was not found in your organization.")
        if not user["public_key_json"] or not recipient["public_key_json"]:
            raise HTTPException(status_code=409, detail="Both people must initialize encryption before creating a task.")
        _validate_encrypted_envelope(body.ciphertext, body.iv, body.wraps, {user["id"], body.recipient_id})
        cursor = conn.execute(
            """INSERT INTO tasks(org_id, author_id, assignee_id, ciphertext, iv, wraps_json, due_date, status, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?)""",
            (user["org_id"], user["id"], body.recipient_id, body.ciphertext, body.iv,
             json.dumps(body.wraps, separators=(",", ":"), sort_keys=True), due_date, iso()),
        )
    return {"ok": True, "task_id": cursor.lastrowid}


@app.post("/api/tasks/{task_id}/complete")
def complete_task(task_id: int, user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        row = conn.execute(
            "SELECT id, author_id, assignee_id, status FROM tasks WHERE id = ? AND org_id = ?",
            (task_id, user["org_id"]),
        ).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Task not found.")
        if user["id"] not in {row["author_id"], row["assignee_id"]}:
            raise HTTPException(status_code=403, detail="Only the task author or assignee can update it.")
        new_status = "open" if row["status"] == "completed" else "completed"
        conn.execute("UPDATE tasks SET status = ? WHERE id = ?", (new_status, task_id))
    return {"ok": True, "status": new_status}


@app.get("/api/decisions")
def list_decisions(user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        direct = conn.execute(
            """SELECT id, author_id, ciphertext, iv, wraps_json, integrity_hash, created_at
               FROM decisions WHERE org_id = ? AND (author_id = ? OR recipient_id = ?) ORDER BY id DESC""",
            (user["org_id"], user["id"], user["id"]),
        ).fetchall()
        project = conn.execute(
            """SELECT pi.id, pi.author_id, pi.ciphertext, pi.iv, pi.wraps_json, pi.integrity_hash, pi.created_at
               FROM project_items pi JOIN projects p ON p.id = pi.project_id
               JOIN project_members pm ON pm.project_id = p.id
               WHERE p.org_id = ? AND pm.user_id = ? AND pi.item_type = 'decision' ORDER BY pi.id DESC""",
            (user["org_id"], user["id"]),
        ).fetchall()
    results = []
    for row in [*direct, *project]:
        wraps = json.loads(row["wraps_json"])
        results.append({"id": row["id"], "author_id": row["author_id"], "ciphertext": row["ciphertext"],
                        "iv": row["iv"], "wrapped_key": wraps.get(str(user["id"])),
                        "integrity_hash": row["integrity_hash"], "created_at": row["created_at"]})
    results.sort(key=lambda item: item["created_at"], reverse=True)
    return {"decisions": results}


@app.post("/api/decisions")
def create_decision(body: EncryptedDecisionRequest, user: sqlite3.Row = Depends(current_user)):
    if body.recipient_id == user["id"]:
        raise HTTPException(status_code=400, detail="Choose a teammate for this decision receipt.")
    with db_conn() as conn:
        recipient = conn.execute(
            "SELECT id, public_key_json FROM users WHERE id = ? AND org_id = ? AND is_active = 1",
            (body.recipient_id, user["org_id"]),
        ).fetchone()
        if not recipient:
            raise HTTPException(status_code=404, detail="Decision recipient was not found in your organization.")
        if not user["public_key_json"] or not recipient["public_key_json"]:
            raise HTTPException(status_code=409, detail="Both people must initialize encryption before recording a decision.")
        _validate_encrypted_envelope(body.ciphertext, body.iv, body.wraps, {user["id"], body.recipient_id})
        integrity = _integrity_hash(body.ciphertext, body.iv, body.wraps)
        conn.execute(
            """INSERT INTO decisions(org_id, author_id, recipient_id, ciphertext, iv, wraps_json, integrity_hash, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (user["org_id"], user["id"], body.recipient_id, body.ciphertext, body.iv,
             json.dumps(body.wraps, separators=(",", ":"), sort_keys=True), integrity, iso()),
        )
    return {"ok": True, "integrity_hash": integrity}


@app.get("/api/devices")
def list_devices(user: sqlite3.Row = Depends(current_user)):
    # Device attestation/enrollment is intentionally not claimed by this build.
    return {"devices": [], "available": False}


@app.get("/api/admin/devices")
def admin_list_devices(user: sqlite3.Row = Depends(require_admin)):
    return {"devices": [], "available": False}


@app.get("/api/admin/members")
def admin_members(user: sqlite3.Row = Depends(require_admin)):
    with db_conn() as conn:
        rows = conn.execute(
            "SELECT id, email, role, is_active, created_at FROM users WHERE org_id = ? ORDER BY email",
            (user["org_id"],),
        ).fetchall()
    return {"members": [dict(row) for row in rows]}


@app.get("/api/admin/security")
def admin_security(user: sqlite3.Row = Depends(require_admin)):
    with db_conn() as conn:
        members = conn.execute("SELECT COUNT(*) AS n FROM users WHERE org_id = ? AND is_active = 1", (user["org_id"],)).fetchone()["n"]
        sessions = conn.execute(
            "SELECT COUNT(*) AS n FROM sessions s JOIN users u ON u.id = s.user_id WHERE u.org_id = ? AND u.is_active = 1 AND s.expires_at > ?",
            (user["org_id"], iso()),
        ).fetchone()["n"]
        events = conn.execute(
            """SELECT e.event_type, e.details_json, e.created_at, actor.email AS actor_email, target.email AS target_email
               FROM security_events e LEFT JOIN users actor ON actor.id = e.actor_id
               LEFT JOIN users target ON target.id = e.target_user_id
               WHERE e.org_id = ? ORDER BY e.id DESC LIMIT 50""",
            (user["org_id"],),
        ).fetchall()
    return {"counts": {"active_members": members, "active_sessions": sessions, "pending_devices": 0, "revoked_devices": 0},
            "events": [{"event_type": row["event_type"], "details": json.loads(row["details_json"]),
                        "created_at": row["created_at"], "actor_email": row["actor_email"],
                        "target_email": row["target_email"]} for row in events]}


@app.post("/api/admin/users/{member_id}/deactivate")
def deactivate_member(member_id: int, user: sqlite3.Row = Depends(require_admin)):
    if member_id == user["id"]:
        raise HTTPException(status_code=400, detail="You cannot deactivate your own administrator account here.")
    with db_conn() as conn:
        member = conn.execute(
            "SELECT id, email, role FROM users WHERE id = ? AND org_id = ? AND is_active = 1",
            (member_id, user["org_id"]),
        ).fetchone()
        if not member:
            raise HTTPException(status_code=404, detail="Active organization member not found.")
        if member["role"] == "admin":
            raise HTTPException(status_code=403, detail="This action cannot deactivate another administrator.")
        conn.execute("UPDATE users SET is_active = 0 WHERE id = ?", (member_id,))
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (member_id,))
        conn.execute(
            "INSERT INTO security_events(org_id, actor_id, target_user_id, event_type, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (user["org_id"], user["id"], member_id, "member_deactivated", json.dumps({"email": member["email"]}), iso()),
        )
    return {"ok": True}



@app.post("/api/calls")
def create_call(body: CallCreateRequest, user: sqlite3.Row = Depends(current_user)):
    participant_ids = list(dict.fromkeys(body.participant_ids))
    if user["id"] in participant_ids:
        raise HTTPException(status_code=400, detail="You are already included in this call.")
    title = body.title.strip()
    if not title:
        raise HTTPException(status_code=400, detail="Enter a call or meeting name.")
    if body.call_type == "direct" and len(participant_ids) != 1:
        raise HTTPException(status_code=400, detail="A direct call must have exactly one other participant.")
    if body.call_type == "meeting" and not 1 <= len(participant_ids) <= 3:
        raise HTTPException(status_code=400, detail="This prototype supports up to four people in a meeting.")
    placeholders = ",".join("?" for _ in participant_ids)
    with db_conn() as conn:
        members = conn.execute(
            f"SELECT id FROM users WHERE org_id = ? AND is_active = 1 AND id IN ({placeholders})",
            (user["org_id"], *participant_ids),
        ).fetchall()
        if {r["id"] for r in members} != set(participant_ids):
            raise HTTPException(status_code=404, detail="One or more participants are not active members of your organization.")
        call_id = secrets.token_urlsafe(18)
        now = utc_now()
        status = "ringing" if body.call_type == "direct" else "active"
        ttl = timedelta(seconds=90) if body.call_type == "direct" else timedelta(minutes=15)
        conn.execute(
            """INSERT INTO calls(id, org_id, created_by, title, call_type, video_enabled, status, created_at, expires_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (call_id, user["org_id"], user["id"], title, body.call_type,
             1 if body.video_enabled else 0, status, iso(now), iso(now + ttl)),
        )
        conn.execute(
            "INSERT INTO call_participants(call_id, user_id, status, joined_at) VALUES (?, ?, 'accepted', ?)",
            (call_id, user["id"], iso(now)),
        )
        for participant_id in participant_ids:
            conn.execute(
                "INSERT INTO call_participants(call_id, user_id, status) VALUES (?, ?, 'invited')",
                (call_id, participant_id),
            )
    return {"call_id": call_id, "title": title, "call_type": body.call_type,
            "video_enabled": body.video_enabled, "created_by": user["id"],
            "participants": [user["id"], *participant_ids], "status": status}


@app.get("/api/calls/incoming")
def incoming_calls(user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        rows = conn.execute(
            """SELECT c.id, c.title, c.call_type, c.video_enabled, c.created_by, c.created_at,
                      creator.email AS caller_email
               FROM call_participants p
               JOIN calls c ON c.id = p.call_id
               JOIN users creator ON creator.id = c.created_by
               WHERE p.user_id = ? AND p.status = 'invited'
                 AND c.org_id = ? AND c.status IN ('ringing', 'active') AND c.expires_at > ?
               ORDER BY c.created_at DESC LIMIT 10""",
            (user["id"], user["org_id"], iso()),
        ).fetchall()
    return {"calls": [{"call_id": r["id"], "title": r["title"], "call_type": r["call_type"],
                       "video_enabled": bool(r["video_enabled"]), "created_by": r["created_by"],
                       "created_at": r["created_at"], "caller_email": r["caller_email"]} for r in rows]}


@app.post("/api/calls/{call_id}/accept")
def accept_call(call_id: str, user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        call = conn.execute("SELECT * FROM calls WHERE id = ? AND org_id = ?", (call_id, user["org_id"])).fetchone()
        participant = conn.execute("SELECT status FROM call_participants WHERE call_id = ? AND user_id = ?", (call_id, user["id"])).fetchone()
        if not call or not participant or participant["status"] != "invited":
            raise HTTPException(status_code=404, detail="Call invitation not found.")
        if call["status"] == "ended" or call["expires_at"] <= iso():
            raise HTTPException(status_code=410, detail="This call invitation has expired or ended.")
        now = utc_now()
        conn.execute("UPDATE call_participants SET status = 'accepted', joined_at = ? WHERE call_id = ? AND user_id = ?", (iso(now), call_id, user["id"]))
        conn.execute("UPDATE calls SET status = 'active', expires_at = ? WHERE id = ?", (iso(now + timedelta(hours=12)), call_id))
    return {"ok": True, "call_id": call_id, "title": call["title"], "call_type": call["call_type"],
            "video_enabled": bool(call["video_enabled"]), "created_by": call["created_by"]}


@app.post("/api/calls/{call_id}/decline")
async def decline_call(call_id: str, user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        call = conn.execute("SELECT * FROM calls WHERE id = ? AND org_id = ?", (call_id, user["org_id"])).fetchone()
        participant = conn.execute("SELECT status FROM call_participants WHERE call_id = ? AND user_id = ?", (call_id, user["id"])).fetchone()
        if not call or not participant or participant["status"] != "invited":
            raise HTTPException(status_code=404, detail="Call invitation not found.")
        conn.execute("UPDATE call_participants SET status = 'declined' WHERE call_id = ? AND user_id = ?", (call_id, user["id"]))
        if call["call_type"] == "direct":
            conn.execute("UPDATE calls SET status = 'ended', ended_at = ? WHERE id = ?", (iso(), call_id))
    if call["call_type"] == "direct":
        await call_hub.end_room(call_id)
    return {"ok": True}


@app.post("/api/calls/{call_id}/end")
async def end_call(call_id: str, user: sqlite3.Row = Depends(current_user)):
    with db_conn() as conn:
        call = conn.execute("SELECT * FROM calls WHERE id = ? AND org_id = ?", (call_id, user["org_id"])).fetchone()
        participant = conn.execute("SELECT status FROM call_participants WHERE call_id = ? AND user_id = ?", (call_id, user["id"])).fetchone()
        if not call or not participant or participant["status"] not in {"accepted", "left"}:
            raise HTTPException(status_code=404, detail="Active call not found.")
        conn.execute("UPDATE calls SET status = 'ended', ended_at = ? WHERE id = ?", (iso(), call_id))
        conn.execute("UPDATE call_participants SET status = 'left' WHERE call_id = ? AND status = 'accepted'", (call_id,))
    await call_hub.end_room(call_id)
    return {"ok": True}


@app.get("/api/calls/config")
def call_config(user: sqlite3.Row = Depends(current_user)):
    ice_servers: list[dict[str, Any]] = [{"urls": ["stun:stun.l.google.com:19302"]}]
    turn_urls = [item.strip() for item in os.getenv("SSC_TURN_URLS", "").split(",") if item.strip()]
    turn_username = os.getenv("SSC_TURN_USERNAME", "")
    turn_credential = os.getenv("SSC_TURN_CREDENTIAL", "")
    relay_configured = bool(turn_urls and turn_username and turn_credential)
    if relay_configured:
        ice_servers.append({"urls": turn_urls, "username": turn_username, "credential": turn_credential})
    transport_policy = os.getenv("SSC_ICE_TRANSPORT_POLICY", "all").strip().lower()
    if transport_policy not in {"all", "relay"}:
        transport_policy = "all"
    if transport_policy == "relay" and not relay_configured:
        raise HTTPException(status_code=503, detail="Relay-only calling is enabled but TURN credentials are not configured.")
    return {"iceServers": ice_servers, "iceTransportPolicy": transport_policy,
            "maxParticipants": 4, "relayConfigured": relay_configured}


@app.websocket("/ws/calls/{call_id}")
async def call_signalling(websocket: WebSocket, call_id: str):
    origin = websocket.headers.get("origin", "")
    host_values = [websocket.headers.get("host", ""), websocket.headers.get("x-forwarded-host", "")]
    parsed_origin = urlsplit(origin)
    def normalized_authority(value: str, scheme: str) -> tuple[str, int] | None:
        if not value:
            return None
        parsed = urlsplit(f"{scheme}://{value}")
        if not parsed.hostname:
            return None
        default_port = 443 if scheme == "https" else 80
        return parsed.hostname.lower(), parsed.port or default_port
    origin_authority = normalized_authority(parsed_origin.netloc, parsed_origin.scheme)
    valid_authorities = {normalized_authority(value, parsed_origin.scheme) for value in host_values if value}
    if (not origin or parsed_origin.scheme not in {"https", "http"} or origin_authority not in valid_authorities):
        await websocket.close(code=4403, reason="Invalid origin")
        return
    user = get_user_by_session(websocket.cookies.get("ssc_session"))
    if not user:
        await websocket.close(code=4401, reason="Authentication required")
        return
    with db_conn() as conn:
        call = conn.execute("SELECT status, expires_at, org_id FROM calls WHERE id = ?", (call_id,)).fetchone()
        participant = conn.execute("SELECT status FROM call_participants WHERE call_id = ? AND user_id = ?", (call_id, user["id"])).fetchone()
    if (not call or call["org_id"] != user["org_id"] or call["status"] not in {"ringing", "active"}
            or call["expires_at"] <= iso() or not participant or participant["status"] != "accepted"):
        await websocket.close(code=4403, reason="Not an accepted call participant")
        return
    await call_hub.join(call_id, user["id"], websocket)
    try:
        while True:
            raw = await websocket.receive_text()
            if len(raw) > 160_000:
                await websocket.close(code=1009, reason="Signalling message too large")
                break
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                await websocket.send_json({"type": "error", "message": "Invalid signalling payload."})
                continue
            signal_type = data.get("type") if isinstance(data, dict) else None
            target_id = data.get("to") if isinstance(data, dict) else None
            if signal_type not in {"offer", "answer", "ice"} or type(target_id) is not int or target_id == user["id"]:
                await websocket.send_json({"type": "error", "message": "Unsupported signalling message."})
                continue
            with db_conn() as conn:
                target = conn.execute(
                    """SELECT 1 FROM call_participants p JOIN calls c ON c.id = p.call_id
                       WHERE p.call_id = ? AND p.user_id = ? AND p.status = 'accepted'
                         AND c.org_id = ? AND c.status IN ('ringing', 'active')""",
                    (call_id, target_id, user["org_id"]),
                ).fetchone()
            if not target:
                await websocket.send_json({"type": "error", "message": "That user is not an accepted participant."})
                continue
            payload = data.get("payload")
            if not isinstance(payload, dict):
                await websocket.send_json({"type": "error", "message": "Invalid signalling payload."})
                continue
            if signal_type in {"offer", "answer"} and len(json.dumps(payload)) > 120_000:
                await websocket.send_json({"type": "error", "message": "Session description is too large."})
                continue
            delivered = await call_hub.relay(call_id, user["id"], target_id, {"type": signal_type, "payload": payload})
            if not delivered:
                await websocket.send_json({"type": "peer-unavailable", "user_id": target_id})
    except WebSocketDisconnect:
        pass
    finally:
        await call_hub.disconnect(call_id, user["id"])

def bootstrap_org(org_name: str, admin_email: str) -> None:
    init_db()
    admin_email = normalized_email(admin_email)
    if not valid_email(admin_email):
        raise SystemExit("A valid admin email is required.")
    password = getpass("Set administrator password (12+ characters): ")
    confirm = getpass("Confirm password: ")
    if password != confirm:
        raise SystemExit("Passwords do not match.")
    if len(password) < 12:
        raise SystemExit("Password must contain at least 12 characters.")
    with db_conn() as conn:
        org = conn.execute("SELECT id FROM organizations WHERE name = ?", (org_name.strip(),)).fetchone()
        if org:
            raise SystemExit("That organization already exists in this database.")
        existing = conn.execute("SELECT id FROM users WHERE email = ?", (admin_email,)).fetchone()
        if existing:
            raise SystemExit("An account with that email already exists.")
        now = iso()
        cur = conn.execute("INSERT INTO organizations(name, created_at) VALUES (?, ?)", (org_name.strip(), now))
        org_id = cur.lastrowid
        conn.execute(
            "INSERT INTO users(org_id, email, password_hash, role, created_at) VALUES (?, ?, ?, 'admin', ?)",
            (org_id, admin_email, password_hasher.hash(password), now),
        )
    print(f"Organization created: {org_name.strip()}")
    print(f"Administrator created: {admin_email}")
    print("Start the app with: python app.py run")


def main() -> None:
    parser = argparse.ArgumentParser(description="Secure Shell Business Chat")
    subparsers = parser.add_subparsers(dest="command", required=True)
    bootstrap = subparsers.add_parser("bootstrap", help="Create an organization and its first administrator")
    bootstrap.add_argument("--org", required=True, help="Organization name")
    bootstrap.add_argument("--admin", required=True, help="Administrator email")
    run_parser = subparsers.add_parser("run", help="Start the development server")
    run_parser.add_argument("--host", default="127.0.0.1")
    run_parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if args.command == "bootstrap":
        bootstrap_org(args.org, args.admin)
    elif args.command == "run":
        import uvicorn
        uvicorn.run("app:app", host=args.host, port=args.port, reload=(APP_ENV != "production"))


if __name__ == "__main__":
    main()
