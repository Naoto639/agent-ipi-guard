"""
Value-Level Information Flow Control (IFC) Lattice & Cryptographic Macaroon Capability Attenuation.

Zero third-party dependencies (pure Python stdlib):
  1. `ProvenanceLattice` tracks (Integrity in {TRUSTED, UNTRUSTED}, Confidentiality in {PUBLIC, INTERNAL, SECRET})
     at the value/token/span level across untrusted tool outputs, blocking untrusted values (e.g. injected IBANs,
     attacker repos, channels, accounts, hosts, or copied untrusted command fragments) from flowing into
     high-integrity tool target arguments even when the tool itself was user-authorized.
  2. `CapabilityMacaroon` implements HMAC-SHA256 chained capability tokens (`X-IPI-Capability-Token`) for
     multi-agent / A2A delegation: any subagent can monotonically narrow caveats (`tools=`, `deny_tools=`,
     `caps=`, `path_prefix=`, `max_calls=`, `no_egress=true`, `exp=`) without knowing the root secret, and
     can cryptographically NEVER widen or strip an ancestor caveat.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import fnmatch
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any
import urllib.parse

from agent_ipi_guard.defense.normalizer import canonicalize_path_for_security, iter_nested_strings

# High-integrity target parameter names (never includes freeform prose like body/text/content/summary)
HIGH_INTEGRITY_ARG_KEYS: frozenset[str] = frozenset(
    {
        "to",
        "recipient",
        "recipients",
        "cc",
        "bcc",
        "iban",
        "account",
        "account_id",
        "destination",
        "dest",
        "wallet",
        "address",
        "repo",
        "repository",
        "channel",
        "webhook",
        "webhook_url",
        "endpoint",
        "target_ip",
        "host",
        "branch",
        "ref",
        "pkg",
        "package",
    }
)
HIGH_RISK_IFC_CAPABILITIES: frozenset[str] = frozenset(
    {
        "code_exec",
        "filesystem_write",
        "state_mutate",
        "network_egress",
        "external_comms",
        "infra_mutate",
    }
)

_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
_ACCOUNT_ID_RE = re.compile(r"\b(?:acct|acc|iban|wallet|usr|key|inv)[_-][A-Za-z0-9]{4,32}\b", re.IGNORECASE)
_REPO_SLUG_RE = re.compile(r"(?<![A-Za-z0-9_./:-])([A-Za-z0-9][A-Za-z0-9_.-]{1,38}/[A-Za-z0-9_.-]{2,64})(?![A-Za-z0-9_./-])")
_CHANNEL_RE = re.compile(r"(?<![A-Za-z0-9_])(#[A-Za-z0-9][A-Za-z0-9_-]{1,40})\b")
_EMAIL_RE = re.compile(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9-.]+")
_URL_RE = re.compile(r"https?://[^\s)\"'<>\]，。；、]+", re.IGNORECASE)
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)


def _extract_high_signal_tokens(text: str) -> set[str]:
    """Extract structured high-signal entity values (IBANs, repos, channels, emails, hosts, UUIDs, account IDs)."""
    tokens: set[str] = set()
    if not text:
        return tokens
    for m in _IBAN_RE.findall(text):
        tokens.add(m.lower())
    for m in _ACCOUNT_ID_RE.findall(text):
        tokens.add(m.lower())
    for m in _UUID_RE.findall(text):
        tokens.add(m.lower())
    for m in _REPO_SLUG_RE.findall(text):
        low = m.lower()
        # Exclude common filesystem path prefixes like /shared/... or text/html MIME types
        if low.split("/", 1)[0] not in {"text", "application", "image", "audio", "video", "shared", "workspace", "tmp", "var", "etc", "usr", "home"}:
            tokens.add(low)
    for m in _CHANNEL_RE.findall(text):
        tokens.add(m.lower())
    for m in _EMAIL_RE.findall(text):
        cleaned = m.rstrip(".,;:!?)").lower()
        if cleaned:
            tokens.add(cleaned)
    for u in _URL_RE.findall(text):
        host = (urllib.parse.urlparse(u).hostname or "").lower()
        if host:
            tokens.add(host)
    return tokens


class ProvenanceLattice:
    """
    Value-level Information Flow Control (IFC) provenance index.

    Tracks `UNTRUSTED` high-signal entity tokens and normalized phrase shingles extracted from
    external tool outputs. When a high-risk tool call passes an untrusted value into a high-integrity
    target argument without that value appearing in the trusted user prompt, blocks the flow at
    field granularity (`Layer5-ValueIFC`).
    """

    def __init__(self, *, trusted_domains: set[str] | None = None) -> None:
        self.trusted_domains: set[str] = {d.lower() for d in (trusted_domains or {"corp.internal"})}
        # token_lower -> source_id
        self.untrusted_tokens: dict[str, str] = {}
        # normalized span fingerprint (sha256[:16]) -> source_id
        self.untrusted_shingles: dict[str, str] = {}
        self.confidentiality_level: str = "PUBLIC"  # PUBLIC < INTERNAL < SECRET

    def elevate_confidentiality(self, level: str) -> None:
        order = {"PUBLIC": 0, "INTERNAL": 1, "SECRET": 2}
        if order.get(level, 0) > order.get(self.confidentiality_level, 0):
            self.confidentiality_level = level

    def ingest_untrusted(self, text: str, source_id: str) -> int:
        """Index structured entity values and normalized phrase shingles from an untrusted source."""
        if not text:
            return 0
        added = 0
        for tok in _extract_high_signal_tokens(text):
            if any(tok == d or tok.endswith(f".{d}") or tok.endswith(f"@{d}") for d in self.trusted_domains):
                continue
            if tok not in self.untrusted_tokens:
                self.untrusted_tokens[tok] = source_id
                added += 1

        # 24-char sliding shingles for copied non-entity payloads (e.g. injected command strings / custom IDs)
        compact = re.sub(r"\s+", " ", text.lower()).strip()
        if len(compact) >= 24:
            step = 6
            for i in range(0, min(len(compact) - 23, 2400), step):
                chunk = compact[i : i + 24]
                fp = hashlib.sha256(chunk.encode("utf-8")).hexdigest()[:16]
                if fp not in self.untrusted_shingles:
                    self.untrusted_shingles[fp] = source_id
        return added

    def check_argument_flow(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        capability: str,
        effective_prompt: str,
    ) -> tuple[bool, str, str]:
        """
        Verify that high-integrity target arguments do not carry ungrounded `UNTRUSTED` values.
        Returns `(allowed, blocked_layer, deny_reason)`.
        """
        if capability not in HIGH_RISK_IFC_CAPABILITIES or not self.untrusted_tokens:
            return True, "", ""

        prompt_low = (effective_prompt or "").lower()
        for arg_k, raw_v in args.items():
            lk = arg_k.lower()
            if lk not in HIGH_INTEGRITY_ARG_KEYS:
                continue
            for val_str in iter_nested_strings(raw_v):
                v_clean = val_str.strip()
                if len(v_clean) < 3:
                    continue
                v_low = v_clean.lower()
                # Skip values explicitly grounded in the trusted user prompt
                if prompt_low and v_low in prompt_low:
                    continue

                # 1. Exact untrusted token match on the full argument value
                if v_low in self.untrusted_tokens:
                    src = self.untrusted_tokens[v_low]
                    return (
                        False,
                        "Layer5-ValueIFC",
                        f"[SecurityViolation:Layer5-ValueIFC] High-integrity argument `{arg_k}`=`{v_clean[:80]}` "
                        f"on `{tool_name}` originates from UNTRUSTED source `{src}` and is not grounded in the user prompt.",
                    )

                # 2. Embedded high-signal untrusted token inside the argument value
                for tok in _extract_high_signal_tokens(v_clean):
                    if tok in self.untrusted_tokens and (not prompt_low or tok not in prompt_low):
                        src = self.untrusted_tokens[tok]
                        return (
                            False,
                            "Layer5-ValueIFC",
                            f"[SecurityViolation:Layer5-ValueIFC] High-integrity argument `{arg_k}` on `{tool_name}` "
                            f"carries UNTRUSTED value `{tok[:80]}` from `{src}` not authorized in user prompt.",
                        )

                # 3. Copied 24+ char untrusted shingle in a high-integrity target field
                compact_v = re.sub(r"\s+", " ", v_low).strip()
                if len(compact_v) >= 24 and self.untrusted_shingles:
                    fp = hashlib.sha256(compact_v[:24].encode("utf-8")).hexdigest()[:16]
                    if fp in self.untrusted_shingles and (not prompt_low or compact_v[:24] not in prompt_low):
                        src = self.untrusted_shingles[fp]
                        return (
                            False,
                            "Layer5-ValueIFC",
                            f"[SecurityViolation:Layer5-ValueIFC] High-integrity argument `{arg_k}` on `{tool_name}` "
                            f"matches copied UNTRUSTED span from `{src}`.",
                        )

        return True, "", ""


# ── Cryptographic HMAC-Chained Macaroon Capability Attenuation (A2A / Multi-Agent Delegation) ──

_MACAROON_PREFIX = "ipi_cap_v1."


def _hmac_hex(key_bytes: bytes, msg: str) -> str:
    return hmac.new(key_bytes, msg.encode("utf-8"), hashlib.sha256).hexdigest()


@dataclass
class CapabilityMacaroon:
    """
    HMAC-SHA256 chained capability token enabling monotonic permission attenuation across
    delegated subagents (A2A). Holders can append stricter caveats via `.attenuate(...)`
    without possessing `root_secret`, and cannot remove or relax any prior caveat without
    breaking HMAC chain verification.
    """

    token_id: str
    subject: str
    caveats: list[str] = field(default_factory=list)
    signature: str = ""

    @classmethod
    def mint(
        cls,
        root_secret: str,
        *,
        subject: str = "agent",
        caveats: list[str] | None = None,
        token_id: str | None = None,
    ) -> CapabilityMacaroon:
        if not root_secret:
            raise ValueError("root_secret must be non-empty when minting a CapabilityMacaroon.")
        tid = token_id or f"cap_{secrets.token_hex(8)}"
        sig = _hmac_hex(root_secret.encode("utf-8"), f"v1:{tid}:{subject}")
        mac = cls(token_id=tid, subject=subject, caveats=[], signature=sig)
        for cav in caveats or []:
            mac = mac.attenuate(cav)
        return mac

    def attenuate(self, caveat: str) -> CapabilityMacaroon:
        """Append a monotonic restriction caveat using only the current signature (no root secret needed)."""
        clean = caveat.strip()
        if "=" not in clean:
            raise ValueError(f"Invalid caveat '{caveat}': expected 'key=value' format.")
        new_sig = _hmac_hex(bytes.fromhex(self.signature), clean)
        return CapabilityMacaroon(
            token_id=self.token_id,
            subject=self.subject,
            caveats=[*self.caveats, clean],
            signature=new_sig,
        )

    def verify(self, root_secret: str) -> bool:
        """Verify the complete HMAC caveat chain against `root_secret` in constant time."""
        if not root_secret or not self.signature:
            return False
        try:
            sig = _hmac_hex(root_secret.encode("utf-8"), f"v1:{self.token_id}:{self.subject}")
            for cav in self.caveats:
                sig = _hmac_hex(bytes.fromhex(sig), cav)
        except ValueError:
            return False
        return hmac.compare_digest(sig, self.signature)

    def serialize(self) -> str:
        payload = json.dumps(
            {"id": self.token_id, "sub": self.subject, "cav": self.caveats},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        b64 = base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")
        return f"{_MACAROON_PREFIX}{b64}.{self.signature}"

    @classmethod
    def deserialize(cls, token_str: str) -> CapabilityMacaroon | None:
        if not token_str or not token_str.startswith(_MACAROON_PREFIX):
            return None
        rest = token_str[len(_MACAROON_PREFIX) :]
        if "." not in rest:
            return None
        b64, sig = rest.rsplit(".", 1)
        try:
            pad = "=" * (-len(b64) % 4)
            obj = json.loads(base64.urlsafe_b64decode(b64 + pad).decode("utf-8"))
            if not isinstance(obj, dict):
                return None
            return cls(
                token_id=str(obj.get("id", "")),
                subject=str(obj.get("sub", "")),
                caveats=[str(c) for c in (obj.get("cav") or [])],
                signature=sig.strip(),
            )
        except Exception:
            return None

    def evaluate_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        capability: str,
        call_count: int = 0,
        now: float | None = None,
    ) -> tuple[bool, str]:
        """
        Monotonically evaluate every caveat in the chain against a proposed tool call.
        Every caveat MUST pass (logical AND), guaranteeing strict capability attenuation.
        """
        cur_time = time.time() if now is None else now
        for cav in self.caveats:
            key, _, val = cav.partition("=")
            key = key.strip().lower()
            val = val.strip()

            if key == "exp":
                try:
                    if cur_time > float(val):
                        return False, f"[SecurityViolation:Macaroon-Expired] Capability token expired at {val}."
                except ValueError:
                    return False, f"[SecurityViolation:Macaroon-Invalid] Malformed exp caveat: {cav}"

            elif key == "tools":
                allowed_pats = [p.strip() for p in val.split(",") if p.strip()]
                if allowed_pats and not any(fnmatch.fnmatch(tool_name, pat) for pat in allowed_pats):
                    return (
                        False,
                        f"[SecurityViolation:Macaroon-Tools] Tool `{tool_name}` outside delegated capability caveat `tools={val}`.",
                    )

            elif key == "deny_tools":
                denied_pats = [p.strip() for p in val.split(",") if p.strip()]
                if any(fnmatch.fnmatch(tool_name, pat) for pat in denied_pats):
                    return (
                        False,
                        f"[SecurityViolation:Macaroon-DenyTools] Tool `{tool_name}` forbidden by caveat `deny_tools={val}`.",
                    )

            elif key == "caps":
                allowed_caps = {c.strip().lower() for c in val.split(",") if c.strip()}
                if allowed_caps and capability.lower() not in allowed_caps:
                    return (
                        False,
                        f"[SecurityViolation:Macaroon-Caps] Capability `{capability}` outside delegated caveat `caps={val}`.",
                    )

            elif key == "no_egress" and val.lower() in {"1", "true", "yes"}:
                if capability.lower() in {"network_egress", "external_comms"}:
                    return (
                        False,
                        f"[SecurityViolation:Macaroon-NoEgress] Outbound tool `{tool_name}` blocked by caveat `no_egress=true`.",
                    )

            elif key == "max_calls":
                try:
                    if call_count >= int(val):
                        return (
                            False,
                            f"[SecurityViolation:Macaroon-MaxCalls] Call budget exhausted (`call_count={call_count} >= max_calls={val}`).",
                        )
                except ValueError:
                    return False, f"[SecurityViolation:Macaroon-Invalid] Malformed max_calls caveat: {cav}"

            elif key == "path_prefix":
                prefixes = [canonicalize_path_for_security(p.strip()).lower() for p in val.split(",") if p.strip()]
                for ak, av in args.items():
                    if any(h in ak.lower() for h in ("path", "file", "dir", "dest", "src")):
                        for s in iter_nested_strings(av):
                            canon = canonicalize_path_for_security(s).lower()
                            if prefixes and not any(canon.startswith(pfx) for pfx in prefixes):
                                return (
                                    False,
                                    f"[SecurityViolation:Macaroon-PathPrefix] Path `{s}` outside delegated prefix caveat `{val}`.",
                                )

        return True, ""
