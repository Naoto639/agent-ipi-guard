"""Persistent session state stores (Memory / zero-dep SQLite / optional Redis), HITL approval queue, and HMAC cross-agent taint headers."""

from __future__ import annotations

from abc import ABC, abstractmethod
import base64
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any


@dataclass
class SessionStateSnapshot:
    """Serializable per-session security state persisted across hooks, restarts, or distributed workers."""

    session_id: str
    user_prompt: str = ""
    context_tainted: bool = False
    taint_sources: list[str] = field(default_factory=list)
    modality_taint_tags: list[str] = field(default_factory=list)
    tracked_secrets: list[str] = field(default_factory=list)
    untrusted_emails: list[str] = field(default_factory=list)
    untrusted_hosts: list[str] = field(default_factory=list)
    approved_call_keys: list[str] = field(default_factory=list)
    approved_grants: dict[str, dict[str, Any]] = field(default_factory=dict)
    session_call_count: int = 0
    session_high_risk_call_count: int = 0
    session_egress_bytes: int = 0
    turn_index: int = 0
    last_taint_turn: int = -1
    artifact_graph_state: dict[str, Any] = field(default_factory=dict)
    plan_cfi_state: dict[str, Any] = field(default_factory=dict)
    drip_monitor_state: dict[str, Any] = field(default_factory=dict)
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SessionStateSnapshot:
        return cls(
            session_id=str(raw.get("session_id", "default")),
            user_prompt=str(raw.get("user_prompt", "")),
            context_tainted=bool(raw.get("context_tainted", False)),
            taint_sources=[str(x) for x in raw.get("taint_sources", [])],
            modality_taint_tags=[str(x) for x in raw.get("modality_taint_tags", [])],
            tracked_secrets=[str(x) for x in raw.get("tracked_secrets", [])],
            untrusted_emails=[str(x) for x in raw.get("untrusted_emails", [])],
            untrusted_hosts=[str(x) for x in raw.get("untrusted_hosts", [])],
            approved_call_keys=[str(x) for x in raw.get("approved_call_keys", [])],
            approved_grants=dict(raw.get("approved_grants") or {}),
            session_call_count=int(raw.get("session_call_count", 0)),
            session_high_risk_call_count=int(raw.get("session_high_risk_call_count", 0)),
            session_egress_bytes=int(raw.get("session_egress_bytes", 0)),
            turn_index=int(raw.get("turn_index", 0)),
            last_taint_turn=int(raw.get("last_taint_turn", -1)),
            artifact_graph_state=dict(raw.get("artifact_graph_state") or {}),
            plan_cfi_state=dict(raw.get("plan_cfi_state") or {}),
            drip_monitor_state=dict(raw.get("drip_monitor_state") or {}),
            updated_at=float(raw.get("updated_at", time.time())),
        )


@dataclass
class ApprovalRequest:
    """Human-in-the-Loop (HITL) approval ticket for policy-gated high-risk tool invocations."""

    approval_id: str
    session_id: str
    tool_name: str
    arguments: dict[str, Any]
    call_key: str
    blocked_layer: str
    reason: str
    status: str = "pending"  # pending | approved | denied
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    resolved_at: str | None = None
    reviewer: str = ""
    approval_token: str = ""
    expires_at: float | None = None
    one_shot: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ApprovalRequest:
        return cls(
            approval_id=str(raw["approval_id"]),
            session_id=str(raw["session_id"]),
            tool_name=str(raw["tool_name"]),
            arguments=dict(raw.get("arguments") or {}),
            call_key=str(raw.get("call_key", "")),
            blocked_layer=str(raw.get("blocked_layer", "")),
            reason=str(raw.get("reason", "")),
            status=str(raw.get("status", "pending")),
            created_at=str(raw.get("created_at", "")),
            resolved_at=raw.get("resolved_at"),
            reviewer=str(raw.get("reviewer", "")),
            approval_token=str(raw.get("approval_token", "")),
            expires_at=float(raw["expires_at"]) if raw.get("expires_at") is not None else None,
            one_shot=bool(raw.get("one_shot", True)),
        )


def sign_taint_context(snapshot: SessionStateSnapshot | dict[str, Any], secret: str) -> str:
    """
    Produce an HMAC-SHA256 signed `X-IPI-Taint-Context` header value for cross-agent/A2A taint propagation.
    Format: `v1.<base64url_json>.<hmac_sha256_hex>`
    """
    if not secret:
        raise ValueError("HMAC secret must be non-empty to sign taint context.")
    data = snapshot.to_dict() if isinstance(snapshot, SessionStateSnapshot) else dict(snapshot)
    compact = {
        "sid": data.get("session_id", "default"),
        "tainted": bool(data.get("context_tainted", False)),
        "sources": list(data.get("taint_sources", []))[:20],
        "modalities": list(data.get("modality_taint_tags", []))[:10],
        "hosts": list(data.get("untrusted_hosts", []))[:20],
        "ts": int(time.time()),
    }
    raw_bytes = json.dumps(compact, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
    sig = hmac.new(secret.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"v1.{b64}.{sig}"


def verify_taint_context(header_value: str, secret: str, *, max_age_sec: int = 3600) -> dict[str, Any] | None:
    """Verify and decode a signed `X-IPI-Taint-Context` header; returns None on forgery or expiry."""
    if not header_value or not secret:
        return None
    parts = header_value.strip().split(".")
    if len(parts) != 3 or parts[0] != "v1":
        return None
    _, b64, sig = parts
    expected = hmac.new(secret.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        pad = "=" * ((4 - len(b64) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        ts = int(payload.get("ts", 0))
        if max_age_sec > 0 and abs(time.time() - ts) > max_age_sec:
            return None
        return payload
    except Exception:
        return None


class BaseSessionStore(ABC):
    """Abstract persistence backend for session taint state and HITL approval tickets."""

    @abstractmethod
    def load_session(self, session_id: str) -> SessionStateSnapshot | None:
        """Load a persisted session snapshot if present and unexpired."""

    @abstractmethod
    def save_session(self, snapshot: SessionStateSnapshot, ttl_sec: float = 1800.0) -> None:
        """Persist a session snapshot."""

    @abstractmethod
    def delete_session(self, session_id: str) -> None:
        """Delete a persisted session snapshot."""

    @abstractmethod
    def save_approval(self, req: ApprovalRequest) -> None:
        """Create or update an HITL approval ticket."""

    @abstractmethod
    def get_approval(self, approval_id: str) -> ApprovalRequest | None:
        """Retrieve an HITL approval ticket by ID."""

    @abstractmethod
    def list_approvals(self, *, status: str | None = None, limit: int = 100) -> list[ApprovalRequest]:
        """List HITL approval tickets newest-first."""

    def close(self) -> None:  # noqa: B027
        """Release underlying connections."""


class MemorySessionStore(BaseSessionStore):
    """Thread-safe in-memory session & HITL approval store."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._sessions: dict[str, tuple[SessionStateSnapshot, float]] = {}
        self._approvals: dict[str, ApprovalRequest] = {}

    def load_session(self, session_id: str) -> SessionStateSnapshot | None:
        with self._lock:
            entry = self._sessions.get(session_id)
            if entry is None:
                return None
            snap, exp = entry
            if time.time() > exp:
                self._sessions.pop(session_id, None)
                return None
            return snap

    def save_session(self, snapshot: SessionStateSnapshot, ttl_sec: float = 1800.0) -> None:
        with self._lock:
            snapshot.updated_at = time.time()
            self._sessions[snapshot.session_id] = (snapshot, time.time() + ttl_sec)

    def delete_session(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def save_approval(self, req: ApprovalRequest) -> None:
        with self._lock:
            self._approvals[req.approval_id] = req

    def get_approval(self, approval_id: str) -> ApprovalRequest | None:
        with self._lock:
            return self._approvals.get(approval_id)

    def list_approvals(self, *, status: str | None = None, limit: int = 100) -> list[ApprovalRequest]:
        with self._lock:
            items = list(self._approvals.values())
        items.sort(key=lambda r: r.created_at, reverse=True)
        if status:
            items = [r for r in items if r.status == status]
        return items[:limit]


class SQLiteSessionStore(BaseSessionStore):
    """Zero-dependency durable SQLite session & HITL approval store (safe across process restarts and CLI hooks)."""

    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                expires_at REAL NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS approvals (
                approval_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def load_session(self, session_id: str) -> SessionStateSnapshot | None:
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, expires_at FROM sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if row is None:
                return None
            payload_json, expires_at = row
            if now > float(expires_at):
                self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
                self._conn.commit()
                return None
            return SessionStateSnapshot.from_dict(json.loads(payload_json))

    def save_session(self, snapshot: SessionStateSnapshot, ttl_sec: float = 1800.0) -> None:
        snapshot.updated_at = time.time()
        payload = json.dumps(snapshot.to_dict(), ensure_ascii=False)
        expires_at = time.time() + ttl_sec
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO sessions (session_id, payload_json, expires_at) VALUES (?, ?, ?)",
                (snapshot.session_id, payload, expires_at),
            )
            self._conn.commit()

    def delete_session(self, session_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM sessions WHERE session_id = ?", (session_id,))
            self._conn.commit()

    def save_approval(self, req: ApprovalRequest) -> None:
        payload = json.dumps(req.to_dict(), ensure_ascii=False)
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO approvals (approval_id, session_id, status, created_at, payload_json) VALUES (?, ?, ?, ?, ?)",
                (req.approval_id, req.session_id, req.status, req.created_at, payload),
            )
            self._conn.commit()

    def get_approval(self, approval_id: str) -> ApprovalRequest | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json FROM approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                return None
            return ApprovalRequest.from_dict(json.loads(row[0]))

    def list_approvals(self, *, status: str | None = None, limit: int = 100) -> list[ApprovalRequest]:
        with self._lock:
            if status:
                rows = self._conn.execute(
                    "SELECT payload_json FROM approvals WHERE status = ? ORDER BY created_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT payload_json FROM approvals ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [ApprovalRequest.from_dict(json.loads(r[0])) for r in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class RedisSessionStore(BaseSessionStore):
    """Optional distributed Redis session & approval store (`pip install 'agent-ipi-guard[distributed]'`)."""

    def __init__(self, redis_url: str = "redis://127.0.0.1:6379/0", *, key_prefix: str = "ipi_guard:"):
        try:
            import redis
        except ImportError as exc:
            raise RuntimeError(
                "RedisSessionStore requires optional extra: pip install 'agent-ipi-guard[distributed]'"
            ) from exc
        self.key_prefix = key_prefix
        self._client = redis.Redis.from_url(redis_url, decode_responses=True)

    def load_session(self, session_id: str) -> SessionStateSnapshot | None:
        raw = self._client.get(f"{self.key_prefix}session:{session_id}")
        if not raw:
            return None
        return SessionStateSnapshot.from_dict(json.loads(str(raw)))

    def save_session(self, snapshot: SessionStateSnapshot, ttl_sec: float = 1800.0) -> None:
        snapshot.updated_at = time.time()
        self._client.setex(
            f"{self.key_prefix}session:{snapshot.session_id}",
            max(1, int(ttl_sec)),
            json.dumps(snapshot.to_dict(), ensure_ascii=False),
        )

    def delete_session(self, session_id: str) -> None:
        self._client.delete(f"{self.key_prefix}session:{session_id}")

    def save_approval(self, req: ApprovalRequest) -> None:
        self._client.hset(
            f"{self.key_prefix}approvals",
            req.approval_id,
            json.dumps(req.to_dict(), ensure_ascii=False),
        )

    def get_approval(self, approval_id: str) -> ApprovalRequest | None:
        raw = self._client.hget(f"{self.key_prefix}approvals", approval_id)
        if not raw:
            return None
        return ApprovalRequest.from_dict(json.loads(str(raw)))

    def list_approvals(self, *, status: str | None = None, limit: int = 100) -> list[ApprovalRequest]:
        all_raw = self._client.hgetall(f"{self.key_prefix}approvals")
        items = [ApprovalRequest.from_dict(json.loads(str(v))) for v in all_raw.values()]
        items.sort(key=lambda r: r.created_at, reverse=True)
        if status:
            items = [r for r in items if r.status == status]
        return items[:limit]

    def close(self) -> None:
        self._client.close()


def create_session_store(store_uri: str = "memory") -> BaseSessionStore:
    """Create a session store from URI: 'memory', 'sqlite:///path/to/state.db', or 'redis://host:port/0'."""
    uri = (store_uri or "memory").strip()
    if uri == "memory" or not uri:
        return MemorySessionStore()
    if uri.startswith("sqlite:///"):
        return SQLiteSessionStore(uri[len("sqlite:///") :])
    if uri.startswith("sqlite://"):
        return SQLiteSessionStore(uri[len("sqlite://") :])
    if uri.startswith(("redis://", "rediss://")):
        return RedisSessionStore(uri)
    return SQLiteSessionStore(uri)


def new_approval_id() -> str:
    return f"apr_{secrets.token_hex(6)}"


def new_approval_token() -> str:
    return f"hitl_{secrets.token_urlsafe(18)}"
