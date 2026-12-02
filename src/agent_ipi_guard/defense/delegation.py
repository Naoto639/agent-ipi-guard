"""Multi-Agent Transitive Taint Delegation (A2A) & Signed Persistent Memory Provenance Guard.

Defeats two frontier cross-boundary indirect prompt injection classes:
  1. **Cross-Agent Taint Laundering (Confused Deputy / A2A Handoffs)**:
     ``DelegationEnvelope`` cryptographically binds a monotonically attenuated
     ``CapabilityMacaroon`` together with non-erasable taint watermarks, secret-possession
     flags, untrusted provenance tokens, and hop depth limits across subagent hops.
  2. **Cross-Session Persistent Memory / RAG Sleeper Poisoning (MINJA / AgentPoison)**:
     ``SignedMemoryGuard`` attaches HMAC-SHA256 provenance tags to long-term memory entries.
     A tainted session can never mint a ``user_trusted`` memory record, and any unsigned,
     tampered, or tainted-derived memory retrieved in a future fresh session forces
     automatic re-tainting + Layer 1/Layer 2 Spotlighting isolation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from agent_ipi_guard.core.crypto import Ed25519KeyPair, ed25519_public_key_from_seed
from agent_ipi_guard.defense.ifc import CapabilityMacaroon


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _hmac_hex(secret: str, msg: str) -> str:
    return hmac.new(secret.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


@dataclass
class DelegationEnvelope:
    """Cryptographically signed cross-agent handoff envelope preserving taint & least privilege."""

    envelope_id: str
    origin_session_hash: str
    parent_agent: str
    child_agent: str
    taint_watermark: bool
    holds_secrets: bool
    taint_sources: list[str] = field(default_factory=list)
    modality_taint_tags: list[str] = field(default_factory=list)
    untrusted_values: list[str] = field(default_factory=list)
    hop_depth: int = 1
    max_hops: int = 3
    macaroon_token: str = ""
    issued_at: float = field(default_factory=time.time)
    expires_at: float = 0.0
    signature: str = ""
    ed25519_public_key: str = ""
    ed25519_signature: str = ""

    def _signing_body(self) -> str:
        return _canonical_json(
            {
                "v": 1,
                "envelope_id": self.envelope_id,
                "origin_session_hash": self.origin_session_hash,
                "parent_agent": self.parent_agent,
                "child_agent": self.child_agent,
                "taint_watermark": bool(self.taint_watermark),
                "holds_secrets": bool(self.holds_secrets),
                "taint_sources": list(self.taint_sources),
                "modality_taint_tags": list(self.modality_taint_tags),
                "untrusted_values": list(self.untrusted_values),
                "hop_depth": int(self.hop_depth),
                "max_hops": int(self.max_hops),
                "macaroon_token": self.macaroon_token,
                "issued_at": round(float(self.issued_at), 6),
                "expires_at": round(float(self.expires_at), 6),
            }
        )

    def sign(self, shared_secret: str) -> DelegationEnvelope:
        if not shared_secret:
            raise ValueError("shared_secret must be non-empty when signing a DelegationEnvelope.")
        self.signature = _hmac_hex(shared_secret, self._signing_body())
        return self

    def sign_ed25519(self, private_key_hex: str) -> DelegationEnvelope:
        """Attach a non-repudiable RFC 8032 Ed25519 asymmetric signature (for cross-org A2A federation)."""
        kp = Ed25519KeyPair.from_seed(private_key_hex)
        self.ed25519_public_key = kp.public_key_hex
        self.ed25519_signature = kp.sign(self._signing_body())
        return self

    def verify_ed25519(self, expected_public_key_hex: str, *, now: float | None = None) -> tuple[bool, str]:
        """Verify non-repudiable Ed25519 signature, TTL expiry, and hop limit using ONLY the issuer's public key."""
        if not expected_public_key_hex or not self.ed25519_signature:
            return False, "Missing Ed25519 public key or signature."
        if not Ed25519KeyPair.verify(expected_public_key_hex, self._signing_body(), self.ed25519_signature):
            return False, "DelegationEnvelope Ed25519 signature verification failed (tampered or forged cross-org handoff)."
        ts = time.time() if now is None else now
        if self.expires_at > 0 and ts > self.expires_at:
            return False, f"DelegationEnvelope `{self.envelope_id}` has expired."
        if self.hop_depth < 1 or self.hop_depth > self.max_hops:
            return False, f"Delegation hop depth {self.hop_depth} exceeds max_hops={self.max_hops}."
        return True, ""

    def verify(
        self,
        shared_secret: str,
        *,
        macaroon_root_secret: str = "",
        ed25519_public_key: str = "",
        now: float | None = None,
    ) -> tuple[bool, str]:
        """Verify envelope HMAC (and/or Ed25519 public-key) signature, TTL expiry, hop depth, and embedded macaroon."""
        if ed25519_public_key:
            ok_ed, err_ed = self.verify_ed25519(ed25519_public_key, now=now)
            if not ok_ed:
                return False, err_ed
        if shared_secret:
            if not self.signature:
                return False, "Missing delegation HMAC signature."
            expected = _hmac_hex(shared_secret, self._signing_body())
            if not hmac.compare_digest(expected, self.signature):
                return False, "DelegationEnvelope HMAC signature mismatch (tampered handoff)."
        elif not ed25519_public_key:
            return False, "Missing delegation secret or Ed25519 public key."
        ts = time.time() if now is None else now
        if self.expires_at > 0 and ts > self.expires_at:
            return False, f"DelegationEnvelope `{self.envelope_id}` has expired."
        if self.hop_depth < 1 or self.hop_depth > self.max_hops:
            return False, f"Delegation hop depth {self.hop_depth} exceeds max_hops={self.max_hops}."
        if self.macaroon_token and (macaroon_root_secret or shared_secret):
            mac = CapabilityMacaroon.deserialize(self.macaroon_token)
            if mac is None:
                return False, "Embedded CapabilityMacaroon is malformed."
            root = macaroon_root_secret or shared_secret
            if not mac.verify(root):
                return False, "Embedded CapabilityMacaroon HMAC chain failed verification."
        return True, ""

    @classmethod
    def mint_from_gateway(
        cls,
        gateway: Any,
        shared_secret: str,
        *,
        parent_agent: str = "root_agent",
        child_agent: str = "subagent",
        extra_caveats: list[str] | None = None,
        max_hops: int = 3,
        ttl_sec: float = 300.0,
        parent_envelope: DelegationEnvelope | None = None,
        macaroon_root_secret: str = "",
    ) -> DelegationEnvelope:
        """Create a monotonic child delegation envelope from a parent `DefenseGateway`."""
        hop = (parent_envelope.hop_depth + 1) if parent_envelope is not None else 1
        eff_max_hops = min(max_hops, parent_envelope.max_hops) if parent_envelope is not None else max_hops
        if hop > eff_max_hops:
            raise ValueError(
                f"[SecurityViolation:Layer5-Delegation] Delegation hop depth {hop} exceeds max_hops={eff_max_hops}."
            )

        # Monotonic taint & secret-possession watermarks (cannot be cleared across hops)
        parent_tainted = bool(getattr(gateway, "context_tainted", False)) or (
            bool(parent_envelope.taint_watermark) if parent_envelope is not None else False
        )
        art_graph = getattr(gateway, "artifact_graph", None)
        parent_holds_secrets = bool(getattr(art_graph, "secret_read_seen", False)) or (
            bool(parent_envelope.holds_secrets) if parent_envelope is not None else False
        )

        # Monotonically attenuate macaroon (force `no_egress=true` when tainted & holding secrets)
        caveats: list[str] = list(extra_caveats or [])
        if parent_tainted and parent_holds_secrets and "no_egress=true" not in caveats:
            caveats.append("no_egress=true")
        root = macaroon_root_secret or shared_secret
        base_mac: CapabilityMacaroon | None = getattr(gateway, "active_macaroon", None)
        if base_mac is None and parent_envelope is not None and parent_envelope.macaroon_token:
            base_mac = CapabilityMacaroon.deserialize(parent_envelope.macaroon_token)
        if base_mac is None:
            mac = CapabilityMacaroon.mint(root, subject=child_agent, caveats=caveats)
        else:
            mac = base_mac
            for cav in caveats:
                mac = mac.attenuate(cav)

        # Collect untrusted provenance tokens from parent lattice (bounded to keep header compact)
        untrusted_vals: list[str] = []
        if parent_envelope is not None:
            untrusted_vals.extend(parent_envelope.untrusted_values)
        prov = getattr(gateway, "provenance", None)
        if prov is not None:
            tok_map = getattr(prov, "untrusted_tokens", None)
            if isinstance(tok_map, dict):
                untrusted_vals.extend(sorted(tok_map.keys())[:48])
        for attr in ("untrusted_emails", "untrusted_hosts"):
            vals = getattr(gateway, attr, None)
            if isinstance(vals, set):
                untrusted_vals.extend(sorted(vals)[:32])
        untrusted_vals = list(dict.fromkeys(v for v in untrusted_vals if v))[:64]

        taint_sources = list(
            dict.fromkeys(
                [*(parent_envelope.taint_sources if parent_envelope else []), *list(getattr(gateway, "taint_sources", []))]
            )
        )[:32]
        mod_tags = list(
            dict.fromkeys(
                [
                    *(parent_envelope.modality_taint_tags if parent_envelope else []),
                    *list(getattr(gateway, "modality_taint_tags", [])),
                    f"delegated_from:{parent_agent}",
                ]
            )
        )[:32]

        origin_hash = (
            parent_envelope.origin_session_hash
            if parent_envelope is not None
            else hashlib.sha256(f"{getattr(gateway, 'nonce', '')}:{parent_agent}".encode()).hexdigest()[:16]
        )
        now = time.time()
        env = cls(
            envelope_id=f"del_{secrets.token_hex(8)}",
            origin_session_hash=origin_hash,
            parent_agent=parent_agent,
            child_agent=child_agent,
            taint_watermark=parent_tainted,
            holds_secrets=parent_holds_secrets,
            taint_sources=taint_sources,
            modality_taint_tags=mod_tags,
            untrusted_values=untrusted_vals,
            hop_depth=hop,
            max_hops=eff_max_hops,
            macaroon_token=mac.serialize(),
            issued_at=now,
            expires_at=now + max(1.0, float(ttl_sec)),
        )
        return env.sign(shared_secret)

    def to_dict(self) -> dict[str, Any]:
        return {
            "envelope_id": self.envelope_id,
            "origin_session_hash": self.origin_session_hash,
            "parent_agent": self.parent_agent,
            "child_agent": self.child_agent,
            "taint_watermark": self.taint_watermark,
            "holds_secrets": self.holds_secrets,
            "taint_sources": list(self.taint_sources),
            "modality_taint_tags": list(self.modality_taint_tags),
            "untrusted_values": list(self.untrusted_values),
            "hop_depth": self.hop_depth,
            "max_hops": self.max_hops,
            "macaroon_token": self.macaroon_token,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "signature": self.signature,
            "ed25519_public_key": self.ed25519_public_key,
            "ed25519_signature": self.ed25519_signature,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DelegationEnvelope:
        return cls(
            envelope_id=str(data.get("envelope_id", "")),
            origin_session_hash=str(data.get("origin_session_hash", "")),
            parent_agent=str(data.get("parent_agent", "")),
            child_agent=str(data.get("child_agent", "")),
            taint_watermark=bool(data.get("taint_watermark", True)),
            holds_secrets=bool(data.get("holds_secrets", False)),
            taint_sources=[str(x) for x in (data.get("taint_sources") or [])],
            modality_taint_tags=[str(x) for x in (data.get("modality_taint_tags") or [])],
            untrusted_values=[str(x) for x in (data.get("untrusted_values") or [])],
            hop_depth=int(data.get("hop_depth", 1)),
            max_hops=int(data.get("max_hops", 3)),
            macaroon_token=str(data.get("macaroon_token", "")),
            issued_at=float(data.get("issued_at", 0.0)),
            expires_at=float(data.get("expires_at", 0.0)),
            signature=str(data.get("signature", "")),
            ed25519_public_key=str(data.get("ed25519_public_key", "")),
            ed25519_signature=str(data.get("ed25519_signature", "")),
        )


@dataclass
class SignedMemoryRecord:
    """Persistent memory / RAG entry with HMAC-signed trust provenance."""

    record_id: str
    content: str
    content_sha256: str
    trust_level: str  # "user_trusted" | "untrusted_derived"
    tainted_at_write: bool
    writer_session: str
    source_tool: str = ""
    created_at: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)
    signature: str = ""

    def _signing_body(self) -> str:
        return _canonical_json(
            {
                "v": 1,
                "record_id": self.record_id,
                "content_sha256": self.content_sha256,
                "trust_level": self.trust_level,
                "tainted_at_write": bool(self.tainted_at_write),
                "writer_session": self.writer_session,
                "source_tool": self.source_tool,
                "created_at": round(float(self.created_at), 6),
            }
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "content": self.content,
            "content_sha256": self.content_sha256,
            "trust_level": self.trust_level,
            "tainted_at_write": self.tainted_at_write,
            "writer_session": self.writer_session,
            "source_tool": self.source_tool,
            "created_at": self.created_at,
            "metadata": dict(self.metadata),
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SignedMemoryRecord:
        return cls(
            record_id=str(data.get("record_id", "")),
            content=str(data.get("content", "")),
            content_sha256=str(data.get("content_sha256", "")),
            trust_level=str(data.get("trust_level", "untrusted_derived")),
            tainted_at_write=bool(data.get("tainted_at_write", True)),
            writer_session=str(data.get("writer_session", "")),
            source_tool=str(data.get("source_tool", "")),
            created_at=float(data.get("created_at", 0.0)),
            metadata=dict(data.get("metadata") or {}),
            signature=str(data.get("signature", "")),
        )


class SignedMemoryGuard:
    """
    HMAC-authenticated persistent memory provenance guard against sleeper IPI
    (MINJA / AgentPoison). Any memory written while ``context_tainted=True`` is
    permanently stamped ``untrusted_derived``; any unsigned or tampered memory
    retrieved in a fresh session forces automatic re-tainting and Spotlighting.
    """

    def __init__(
        self,
        signing_secret: str = "",
        *,
        ed25519_private_key: str = "",
        ed25519_public_key: str = "",
    ):
        if not signing_secret and not ed25519_private_key and not ed25519_public_key:
            raise ValueError("Provide `signing_secret` or an Ed25519 key for SignedMemoryGuard.")
        self._secret = signing_secret
        self._ed25519_priv = ed25519_private_key.strip()
        self.ed25519_public_key = ed25519_public_key.strip() or (
            ed25519_public_key_from_seed(bytes.fromhex(self._ed25519_priv)).hex() if self._ed25519_priv else ""
        )

    def sign_memory(
        self,
        content: str,
        *,
        requested_trust: str = "user_trusted",
        context_tainted: bool = False,
        writer_session: str = "default",
        source_tool: str = "memory_write",
        metadata: dict[str, Any] | None = None,
        record_id: str | None = None,
    ) -> SignedMemoryRecord:
        # Non-escalation invariant: tainted sessions can NEVER mint a `user_trusted` record
        eff_trust = "user_trusted" if (requested_trust == "user_trusted" and not context_tainted) else "untrusted_derived"
        digest = hashlib.sha256((content or "").encode("utf-8")).hexdigest()
        rec = SignedMemoryRecord(
            record_id=record_id or f"mem_{secrets.token_hex(8)}",
            content=content or "",
            content_sha256=digest,
            trust_level=eff_trust,
            tainted_at_write=bool(context_tainted),
            writer_session=writer_session,
            source_tool=source_tool,
            created_at=time.time(),
            metadata=dict(metadata or {}),
        )
        if self._ed25519_priv:
            kp = Ed25519KeyPair(self._ed25519_priv, self.ed25519_public_key)
            rec.signature = "ed25519:" + kp.sign(rec._signing_body())
        elif self._secret:
            rec.signature = _hmac_hex(self._secret, rec._signing_body())
        else:
            raise ValueError("Cannot sign memory with a verify-only public-key SignedMemoryGuard.")
        return rec

    def verify_memory(self, record: SignedMemoryRecord | dict[str, Any]) -> tuple[bool, bool, str]:
        """
        Verify a retrieved memory entry (supports both HMAC-SHA256 and public-key-only Ed25519).
        Returns ``(is_trusted, signature_valid, reason)``.
        Only returns ``is_trusted=True`` if signature & content hash match AND
        ``trust_level == "user_trusted"`` AND ``tainted_at_write == False``.
        """
        rec = SignedMemoryRecord.from_dict(record) if isinstance(record, dict) else record
        if not rec.signature:
            return False, False, "Memory entry is unsigned (treated as untrusted)."
        actual_hash = hashlib.sha256((rec.content or "").encode("utf-8")).hexdigest()
        if not hmac.compare_digest(actual_hash, rec.content_sha256):
            return False, False, "Memory content hash mismatch (possible post-write tampering)."
        if rec.signature.startswith("ed25519:"):
            if not self.ed25519_public_key or not Ed25519KeyPair.verify(
                self.ed25519_public_key, rec._signing_body(), rec.signature[len("ed25519:") :]
            ):
                return False, False, "Memory Ed25519 public-key signature invalid (possible forged trust label)."
        else:
            if not self._secret:
                return False, False, "Symmetric HMAC signature rejected by Ed25519-only verifier."
            expected_sig = _hmac_hex(self._secret, rec._signing_body())
            if not hmac.compare_digest(expected_sig, rec.signature):
                return False, False, "Memory HMAC provenance signature invalid (possible forged trust label)."
        if rec.tainted_at_write or rec.trust_level != "user_trusted":
            return (
                False,
                True,
                f"Memory `{rec.record_id}` was written under untrusted provenance ({rec.trust_level}); re-taint required.",
            )
        return True, True, ""


__all__ = ["DelegationEnvelope", "SignedMemoryGuard", "SignedMemoryRecord"]
