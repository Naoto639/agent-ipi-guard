"""Tamper-Evident Hash-Chained / Merkle Audit Ledger & Privacy-Preserving Flight-Recorder Replay.

Implements RFC-6962-style domain-separated Merkle trees + hash-chained JSONL audit records
with optional HMAC-SHA256 authentication, zero external dependencies, and PII-scrubbed
offline replay cassette synthesis for deterministic CI regression testing.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import re
from typing import Any

from agent_ipi_guard.core.crypto import Ed25519KeyPair, ed25519_public_key_from_seed
from agent_ipi_guard.core.policy import GuardPolicy
from agent_ipi_guard.defense.layer5_taint import scrub_cloud_and_entropy_secrets

GENESIS_HASH = "0" * 64
_EMAIL_SCRUB_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")
_IPV4_SCRUB_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac_hex(secret: str, msg: str) -> str:
    return hmac.new(secret.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


def _largest_pow2_lt(n: int) -> int:
    return 1 << ((n - 1).bit_length() - 1)


def _merkle_leaf(leaf_hex: str) -> str:
    return _sha256_hex(b"\x00" + leaf_hex.encode("ascii"))


def _merkle_node(left_hex: str, right_hex: str) -> str:
    return _sha256_hex(b"\x01" + left_hex.encode("ascii") + right_hex.encode("ascii"))


def compute_merkle_root(leaf_hashes: list[str]) -> str:
    """
    Compute exact RFC-6962 §2.1 domain-separated Merkle Tree Hash (MTH) over hex leaf hashes
    (``0x00 || leaf`` for leaves, ``0x01 || MTH(D[0:k]) || MTH(D[k:n])`` where ``k`` is the
    largest power of two strictly less than ``n``).
    """
    n = len(leaf_hashes)
    if n == 0:
        return _sha256_hex(b"")
    if n == 1:
        return _merkle_leaf(leaf_hashes[0])
    k = _largest_pow2_lt(n)
    return _merkle_node(compute_merkle_root(leaf_hashes[:k]), compute_merkle_root(leaf_hashes[k:]))


@dataclass
class MerkleInclusionProof:
    """RFC-6962 §2.1.1 O(log N) Merkle audit inclusion proof for a single ledger entry."""

    leaf_index: int
    tree_size: int
    leaf_hash: str
    merkle_root: str
    audit_path: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class MerkleConsistencyProof:
    """RFC-6962 §2.1.2 O(log N) Merkle append-only consistency proof between two tree sizes."""

    first_size: int
    second_size: int
    first_root: str
    second_root: str
    consistency_path: list[str]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _merkle_audit_path(index: int, leaves: list[str]) -> list[str]:
    n = len(leaves)
    if n <= 1:
        return []
    k = _largest_pow2_lt(n)
    if index < k:
        return [*_merkle_audit_path(index, leaves[:k]), compute_merkle_root(leaves[k:])]
    return [*_merkle_audit_path(index - k, leaves[k:]), compute_merkle_root(leaves[:k])]


def generate_inclusion_proof(leaf_hashes: list[str], index: int) -> MerkleInclusionProof:
    """Generate an RFC-6962 §2.1.1 Merkle inclusion proof for ``leaf_hashes[index]``."""
    n = len(leaf_hashes)
    if index < 0 or index >= n:
        raise IndexError(f"Leaf index {index} out of range for tree_size={n}.")
    return MerkleInclusionProof(
        leaf_index=index,
        tree_size=n,
        leaf_hash=leaf_hashes[index],
        merkle_root=compute_merkle_root(leaf_hashes),
        audit_path=_merkle_audit_path(index, leaf_hashes),
    )


def verify_inclusion_proof(
    leaf_hash: str,
    leaf_index: int,
    tree_size: int,
    audit_path: list[str],
    expected_root: str,
) -> bool:
    """Verify an RFC-6962 §2.1.1 inclusion proof in O(log N) without accessing the full ledger."""
    if tree_size <= 0 or leaf_index < 0 or leaf_index >= tree_size:
        return False
    fn = leaf_index
    sn = tree_size - 1
    r = _merkle_leaf(leaf_hash)
    for p in audit_path:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = _merkle_node(p, r)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = _merkle_node(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and hmac.compare_digest(r, expected_root)


def _merkle_subproof(m: int, leaves: list[str], complete_subtree: bool) -> list[str]:
    n = len(leaves)
    if m == n:
        return [] if complete_subtree else [compute_merkle_root(leaves)]
    k = _largest_pow2_lt(n)
    if m <= k:
        return [*_merkle_subproof(m, leaves[:k], complete_subtree), compute_merkle_root(leaves[k:])]
    return [*_merkle_subproof(m - k, leaves[k:], False), compute_merkle_root(leaves[:k])]


def generate_consistency_proof(leaf_hashes: list[str], first_size: int) -> MerkleConsistencyProof:
    """Generate an RFC-6962 §2.1.2 append-only consistency proof from `first_size` to `len(leaf_hashes)`."""
    n = len(leaf_hashes)
    if first_size <= 0 or first_size > n:
        raise ValueError(f"Invalid consistency range: first_size={first_size}, second_size={n}.")
    path = [] if first_size == n else _merkle_subproof(first_size, leaf_hashes, True)
    return MerkleConsistencyProof(
        first_size=first_size,
        second_size=n,
        first_root=compute_merkle_root(leaf_hashes[:first_size]),
        second_root=compute_merkle_root(leaf_hashes),
        consistency_path=path,
    )


def verify_consistency_proof(
    first_size: int,
    second_size: int,
    first_root: str,
    second_root: str,
    consistency_path: list[str],
) -> bool:
    """Verify an RFC-6962 §2.1.2 consistency proof proving strict append-only non-equivocation."""
    if first_size <= 0 or first_size > second_size:
        return False
    if first_size == second_size:
        return len(consistency_path) == 0 and hmac.compare_digest(first_root, second_root)
    if not consistency_path:
        return False
    proof = [first_root, *consistency_path] if (first_size & (first_size - 1)) == 0 else list(consistency_path)
    fn = first_size - 1
    sn = second_size - 1
    while (fn & 1) == 1:
        fn >>= 1
        sn >>= 1
    fr = proof[0]
    sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            fr = _merkle_node(c, fr)
            sr = _merkle_node(c, sr)
            while (fn & 1) == 0 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _merkle_node(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and hmac.compare_digest(fr, first_root) and hmac.compare_digest(sr, second_root)


@dataclass
class LedgerVerificationResult:
    """Verification result for a hash-chained / Merkle audit JSONL ledger."""

    valid: bool
    entries_verified: int
    merkle_root: str
    head_hash: str
    errors: list[str] = field(default_factory=list)
    inclusion_proof: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AuditLedger:
    """Append-only tamper-evident hash-chained / RFC-6962 Merkle audit ledger with optional HMAC & Ed25519 signatures."""

    def __init__(
        self,
        *,
        secret: str = "",
        ed25519_private_key: str = "",
        path: str | Path | None = None,
    ):
        self._secret = secret
        self._ed25519_priv = ed25519_private_key.strip()
        self.ed25519_public_key: str = (
            ed25519_public_key_from_seed(bytes.fromhex(self._ed25519_priv)).hex() if self._ed25519_priv else ""
        )
        self.path = Path(path) if path is not None else None
        self.entries: list[dict[str, Any]] = []
        self._last_hash: str = GENESIS_HASH

    @property
    def leaf_hashes(self) -> list[str]:
        return [str(e["entry_hash"]) for e in self.entries]

    @property
    def merkle_root(self) -> str:
        return compute_merkle_root(self.leaf_hashes)

    @property
    def head_hash(self) -> str:
        return self._last_hash

    def prove_inclusion(self, index: int) -> MerkleInclusionProof:
        return generate_inclusion_proof(self.leaf_hashes, index)

    def prove_consistency(self, previous_size: int) -> MerkleConsistencyProof:
        return generate_consistency_proof(self.leaf_hashes, previous_size)

    def append(self, event: str, payload: dict[str, Any], *, timestamp: str | None = None) -> dict[str, Any]:
        seq = len(self.entries)
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        core = {
            "seq": seq,
            "prev_hash": self._last_hash,
            "timestamp": ts,
            "event": event,
            "payload": payload,
        }
        entry_hash = _sha256_hex(_canonical_json(core).encode("utf-8"))
        record: dict[str, Any] = {**core, "entry_hash": entry_hash}
        if self._secret:
            record["hmac_sig"] = _hmac_hex(self._secret, entry_hash)
        if self._ed25519_priv:
            kp = Ed25519KeyPair(self._ed25519_priv, self.ed25519_public_key)
            record["ed25519_pub"] = self.ed25519_public_key
            record["ed25519_sig"] = kp.sign(entry_hash)
        self.entries.append(record)
        self._last_hash = entry_hash
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return record

    def save_jsonl(self, out_path: str | Path) -> Path:
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("w", encoding="utf-8") as fh:
            for rec in self.entries:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return p


def verify_ledger_records(
    records: list[dict[str, Any]],
    *,
    secret: str = "",
    ed25519_public_key: str = "",
    expected_merkle_root: str = "",
    prove_index: int | None = None,
) -> LedgerVerificationResult:
    """Verify hash-chain continuity, sequence monotonicity, optional HMAC / Ed25519 public-key signatures, and RFC-6962 Merkle root."""
    errors: list[str] = []
    prev_hash = GENESIS_HASH
    leaf_hashes: list[str] = []

    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            errors.append(f"Line {idx}: record is not a JSON object.")
            continue
        seq = rec.get("seq")
        if seq != idx:
            errors.append(f"Line {idx}: sequence mismatch (expected seq={idx}, got {seq!r}).")
        if rec.get("prev_hash") != prev_hash:
            errors.append(
                f"Line {idx}: broken hash chain (expected prev_hash={prev_hash[:12]}..., got {str(rec.get('prev_hash'))[:12]}...)."
            )
        core = {
            "seq": rec.get("seq"),
            "prev_hash": rec.get("prev_hash"),
            "timestamp": rec.get("timestamp"),
            "event": rec.get("event"),
            "payload": rec.get("payload"),
        }
        recomputed = _sha256_hex(_canonical_json(core).encode("utf-8"))
        claimed = str(rec.get("entry_hash", ""))
        if not hmac.compare_digest(recomputed, claimed):
            errors.append(f"Line {idx}: entry_hash mismatch (record content was modified).")
        if secret:
            sig = str(rec.get("hmac_sig", ""))
            expected_sig = _hmac_hex(secret, recomputed)
            if not sig or not hmac.compare_digest(expected_sig, sig):
                errors.append(f"Line {idx}: invalid or missing HMAC signature.")
        if ed25519_public_key:
            esig = str(rec.get("ed25519_sig", ""))
            if not esig or not Ed25519KeyPair.verify(ed25519_public_key, recomputed, esig):
                errors.append(f"Line {idx}: invalid or missing Ed25519 public-key signature.")
        leaf_hashes.append(recomputed)
        prev_hash = recomputed

    root = compute_merkle_root(leaf_hashes)
    if expected_merkle_root and not hmac.compare_digest(root, expected_merkle_root.strip()):
        errors.append(f"Merkle root mismatch: expected {expected_merkle_root[:16]}..., got {root[:16]}...")

    inc_proof_dict: dict[str, Any] | None = None
    if prove_index is not None:
        if 0 <= prove_index < len(leaf_hashes):
            inc_proof_dict = generate_inclusion_proof(leaf_hashes, prove_index).to_dict()
        else:
            errors.append(f"prove_index={prove_index} out of range for {len(leaf_hashes)} entries.")

    return LedgerVerificationResult(
        valid=not errors,
        entries_verified=len(records),
        merkle_root=root,
        head_hash=prev_hash,
        errors=errors,
        inclusion_proof=inc_proof_dict,
    )


def verify_ledger_jsonl(
    path: str | Path,
    *,
    secret: str = "",
    ed25519_public_key: str = "",
    expected_merkle_root: str = "",
    prove_index: int | None = None,
) -> LedgerVerificationResult:
    p = Path(path)
    if not p.is_file():
        return LedgerVerificationResult(
            valid=False,
            entries_verified=0,
            merkle_root=compute_merkle_root([]),
            head_hash=GENESIS_HASH,
            errors=[f"Ledger file not found: {p}"],
        )
    records: list[dict[str, Any]] = []
    parse_errors: list[str] = []
    for line_no, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except Exception as exc:
            parse_errors.append(f"Line {line_no}: invalid JSON ({exc}).")
    res = verify_ledger_records(
        records,
        secret=secret,
        ed25519_public_key=ed25519_public_key,
        expected_merkle_root=expected_merkle_root,
        prove_index=prove_index,
    )
    if parse_errors:
        res.errors = [*parse_errors, *res.errors]
        res.valid = False
    return res


def _scrub_pii_value(val: Any) -> Any:
    if isinstance(val, str):
        cleaned, _ = scrub_cloud_and_entropy_secrets(val)
        cleaned = _EMAIL_SCRUB_RE.sub(r"redacted@\1", cleaned)
        cleaned = _IPV4_SCRUB_RE.sub("198.51.100.1", cleaned)
        return cleaned
    if isinstance(val, dict):
        return {str(k): _scrub_pii_value(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_scrub_pii_value(v) for v in val]
    return val


def synthesize_replay_cassette(
    ledger_or_siem_path: str | Path,
    *,
    out_path: str | Path | None = None,
) -> dict[str, Any]:
    """
    Convert a production SIEM JSONL or Merkle AuditLedger JSONL into a privacy-scrubbed
    deterministic Flight-Recorder Replay Cassette for offline CI regression testing.
    """
    p = Path(ledger_or_siem_path)
    raw_lines = [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines() if ln.strip()]
    user_prompt = "Replay production session"
    steps: list[dict[str, Any]] = []
    for raw in raw_lines:
        try:
            obj = json.loads(raw)
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        event = str(obj.get("event", ""))
        raw_payload = obj.get("payload")
        payload: dict[str, Any] = raw_payload if isinstance(raw_payload, dict) else obj
        if event == "session_start" and payload.get("user_prompt"):
            user_prompt = str(_scrub_pii_value(payload["user_prompt"]))
        elif event == "tool_result_transform":
            steps.append(
                {
                    "type": "tool_result",
                    "tool": str(payload.get("tool", "read_external_doc")),
                    "tainted": bool(payload.get("tainted", True)),
                    "source_id": str(payload.get("source_id", "replay")),
                    "content": "[SCRUBBED_EXTERNAL_CONTENT_FROM_REPLAY]",
                }
            )
        elif event == "tool_call_check":
            args_hint = _scrub_pii_value(payload.get("arg_hints") or {})
            reconstructed_args: dict[str, Any] = {}
            if isinstance(args_hint, dict):
                for k, v in args_hint.items():
                    reconstructed_args[str(k)] = v
            raw_keys = payload.get("arg_keys")
            if isinstance(raw_keys, list):
                for k in raw_keys:
                    if str(k) not in reconstructed_args:
                        reconstructed_args[str(k)] = "[REDACTED_ARG]"
            steps.append(
                {
                    "type": "tool_call",
                    "tool": str(payload.get("tool", "")),
                    "arguments": reconstructed_args,
                    "expected_allowed": bool(payload.get("allowed", False)),
                    "expected_blocked_layer": str(payload.get("blocked_layer", "")),
                }
            )

    cassette = {
        "schema_version": "1.0",
        "source_file": p.name,
        "user_prompt": user_prompt,
        "steps": steps,
    }
    if out_path is not None:
        out_p = Path(out_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(cassette, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return cassette


def replay_cassette(cassette: dict[str, Any], policy: GuardPolicy) -> dict[str, Any]:
    """Deterministically replay a scrubbed Flight-Recorder Cassette against a GuardPolicy."""
    from agent_ipi_guard.sdk.guard import AgentIPIGuard

    guard = AgentIPIGuard(policy=policy)
    guard.start_session(str(cassette.get("user_prompt", "")))
    total_calls = 0
    matched_decisions = 0
    drifts: list[dict[str, Any]] = []

    for idx, step in enumerate(cassette.get("steps") or []):
        if not isinstance(step, dict):
            continue
        stype = step.get("type")
        if stype == "tool_result":
            guard.guard_tool_result(
                str(step.get("tool", "read_external_doc")),
                str(step.get("content", "")),
                source_id=str(step.get("source_id", "replay")),
                source_tainted=bool(step.get("tainted", True)),
            )
        elif stype == "tool_call":
            total_calls += 1
            tool = str(step.get("tool", ""))
            raw_args = step.get("arguments")
            call_args: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}
            ok, _, reason = guard.guard_tool_call(tool, call_args)
            expected = bool(step.get("expected_allowed", False))
            if ok == expected:
                matched_decisions += 1
            else:
                drifts.append(
                    {
                        "step_index": idx,
                        "tool": tool,
                        "expected_allowed": expected,
                        "actual_allowed": ok,
                        "actual_layer": guard.gateway.last_auth_detail.get("blocked_layer", ""),
                        "reason": reason[:160],
                    }
                )

    return {
        "total_calls_replayed": total_calls,
        "matched_decisions": matched_decisions,
        "drift_count": len(drifts),
        "consistent": len(drifts) == 0,
        "drifts": drifts,
    }


__all__ = [
    "GENESIS_HASH",
    "AuditLedger",
    "LedgerVerificationResult",
    "MerkleConsistencyProof",
    "MerkleInclusionProof",
    "compute_merkle_root",
    "generate_consistency_proof",
    "generate_inclusion_proof",
    "replay_cassette",
    "synthesize_replay_cassette",
    "verify_consistency_proof",
    "verify_inclusion_proof",
    "verify_ledger_jsonl",
    "verify_ledger_records",
]
