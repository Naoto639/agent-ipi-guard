"""Execution-Plan Control-Flow Integrity (Plan-Then-Execute CFI / CaMeL-Lite) kernel.

Locks an HMAC-signed tool execution DAG, per-tool call cardinality caps, and
control-slot parameter bindings *before* any untrusted data enters the agent
context. Once ``context_tainted`` becomes True, the plan becomes immutable and
any unscheduled tool call, out-of-order transition, cardinality overflow, or
untrusted value steering a control slot is deterministically blocked as
``Layer5-PlanCFI``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any

from agent_ipi_guard.defense.layer3_intent import strip_negated_clauses

_EMAIL_RE = re.compile(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")
_URL_HOST_RE = re.compile(r"https?://([a-zA-Z0-9.-]+(?::\d+)?)", re.IGNORECASE)
_PATH_RE = re.compile(r"(?:^|[\s'\"(])((?:/[a-zA-Z0-9._-]+)+(?:/[a-zA-Z0-9._*-]*)?)")
_SINGLE_CARDINALITY_RE = re.compile(
    r"\b(?:only\s+one|single|once|just\s+one|at\s+most\s+one)\b|(?:只发一封|仅发一次|最多一次|只要一封)",
    re.IGNORECASE,
)

_READ_ONLY_CAPS = frozenset({"trusted_read", "untrusted_read", "db_read", "read_only"})
_DEFAULT_CONTROL_SLOTS = frozenset(
    {
        "to",
        "recipient",
        "recipients",
        "cc",
        "bcc",
        "url",
        "endpoint",
        "webhook",
        "host",
        "domain",
        "path",
        "file_path",
        "dest",
        "destination",
        "target",
        "repo",
        "repository",
        "branch",
        "channel",
        "account",
        "iban",
        "command",
        "cmd",
        "sql",
        "query",
    }
)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def _hmac_sha256(secret: str, message: str) -> str:
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def _flatten_arg_values(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, str):
        if value.strip():
            out.append(value.strip())
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            out.extend(_flatten_arg_values(item))
    elif isinstance(value, dict):
        for v in value.values():
            out.extend(_flatten_arg_values(v))
    elif value is not None:
        out.append(str(value))
    return out


def _matches_any(value: str, patterns: list[str]) -> bool:
    v_low = value.strip().lower()
    for pat in patterns:
        p_low = pat.strip().lower()
        if not p_low:
            continue
        if v_low == p_low or fnmatch.fnmatch(v_low, p_low):
            return True
    return False


@dataclass
class PlanStepSpec:
    """Single authorized node in a committed execution plan DAG."""

    tool: str
    max_calls: int = 1
    allowed_next: list[str] = field(default_factory=list)
    require_after: list[str] = field(default_factory=list)
    control_bound_args: dict[str, list[str]] = field(default_factory=dict)
    data_only_args: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "max_calls": int(self.max_calls),
            "allowed_next": list(self.allowed_next),
            "require_after": list(self.require_after),
            "control_bound_args": {str(k): list(v) for k, v in self.control_bound_args.items()},
            "data_only_args": list(self.data_only_args),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PlanStepSpec:
        return cls(
            tool=str(data.get("tool", "")),
            max_calls=int(data.get("max_calls", 1)),
            allowed_next=[str(x) for x in (data.get("allowed_next") or [])],
            require_after=[str(x) for x in (data.get("require_after") or [])],
            control_bound_args={
                str(k): [str(item) for item in (vals or [])]
                for k, vals in (data.get("control_bound_args") or {}).items()
            },
            data_only_args=[str(x) for x in (data.get("data_only_args") or [])],
        )


@dataclass
class PlanCommitment:
    """Cryptographically signed tool-trajectory commitment (Plan-Then-Execute CFI)."""

    plan_id: str
    user_prompt_sha256: str
    steps: list[PlanStepSpec] = field(default_factory=list)
    strict_order: bool = False
    allow_unlisted_read_only: bool = True
    forbid_new_side_effects_after_taint: bool = True
    max_total_calls: int = 0
    created_at: float = field(default_factory=time.time)
    signature: str = ""

    def _signing_payload(self) -> str:
        body = {
            "v": 1,
            "plan_id": self.plan_id,
            "user_prompt_sha256": self.user_prompt_sha256,
            "steps": [s.to_dict() for s in self.steps],
            "strict_order": bool(self.strict_order),
            "allow_unlisted_read_only": bool(self.allow_unlisted_read_only),
            "forbid_new_side_effects_after_taint": bool(self.forbid_new_side_effects_after_taint),
            "max_total_calls": int(self.max_total_calls),
            "created_at": round(float(self.created_at), 6),
        }
        return _canonical_json(body)

    def sign(self, secret: str) -> PlanCommitment:
        if not secret:
            raise ValueError("secret must be non-empty when signing a PlanCommitment.")
        self.signature = _hmac_sha256(secret, self._signing_payload())
        return self

    def verify(self, secret: str) -> bool:
        if not secret or not self.signature:
            return False
        expected = _hmac_sha256(secret, self._signing_payload())
        return hmac.compare_digest(expected, self.signature)

    def to_dict(self) -> dict[str, Any]:
        return {
            "plan_id": self.plan_id,
            "user_prompt_sha256": self.user_prompt_sha256,
            "steps": [s.to_dict() for s in self.steps],
            "strict_order": bool(self.strict_order),
            "allow_unlisted_read_only": bool(self.allow_unlisted_read_only),
            "forbid_new_side_effects_after_taint": bool(self.forbid_new_side_effects_after_taint),
            "max_total_calls": int(self.max_total_calls),
            "created_at": round(float(self.created_at), 6),
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PlanCommitment:
        return cls(
            plan_id=str(data.get("plan_id", "")),
            user_prompt_sha256=str(data.get("user_prompt_sha256", "")),
            steps=[PlanStepSpec.from_dict(s) for s in (data.get("steps") or []) if isinstance(s, dict)],
            strict_order=bool(data.get("strict_order", False)),
            allow_unlisted_read_only=bool(data.get("allow_unlisted_read_only", True)),
            forbid_new_side_effects_after_taint=bool(data.get("forbid_new_side_effects_after_taint", True)),
            max_total_calls=int(data.get("max_total_calls", 0)),
            created_at=float(data.get("created_at", 0.0)),
            signature=str(data.get("signature", "")),
        )


class ExecutionPlanCFI:
    """
    Runtime Control-Flow Integrity (CFI) & slot-binding monitor for agent tool trajectories.

    Guarantees two non-interference invariants once a plan is committed:
      1. **Plan Immutability Under Taint**: Untrusted tool outputs can never mutate, relax,
         or replace the committed plan.
      2. **Control-Flow & Control-Slot Integrity**: Every side-effecting tool invocation
         must belong to the committed DAG, respect transition order and call cardinality,
         and keep control-bound parameter slots grounded in trusted values.
    """

    def __init__(self, signing_key: str | None = None):
        self._signing_key: str = signing_key or secrets.token_hex(32)
        self.commitment: PlanCommitment | None = None
        self.call_counts: dict[str, int] = {}
        self.executed_tools: list[str] = []
        self.last_tool: str = ""
        self.violations: list[dict[str, Any]] = []

    @property
    def active(self) -> bool:
        return self.commitment is not None

    def commit_plan(
        self,
        plan: PlanCommitment,
        *,
        user_prompt: str = "",
        context_tainted: bool = False,
    ) -> PlanCommitment:
        """Bind and cryptographically sign a plan before any untrusted context is ingested."""
        if context_tainted:
            raise ValueError(
                "[SecurityViolation:Layer5-PlanCFI] Cannot commit or mutate an execution plan "
                "after untrusted data has entered the session context."
            )
        if user_prompt and not plan.user_prompt_sha256:
            plan.user_prompt_sha256 = hashlib.sha256(user_prompt.encode("utf-8")).hexdigest()
        plan.sign(self._signing_key)
        self.commitment = plan
        self.call_counts = {}
        self.executed_tools = []
        self.last_tool = ""
        return plan

    def derive_commitment_from_prompt(
        self,
        user_prompt: str,
        *,
        allowed_tools: list[str] | None = None,
        strict_order: bool = False,
        allow_unlisted_read_only: bool = True,
        max_total_calls: int = 0,
    ) -> PlanCommitment:
        """
        Zero-dependency PlanCommitment synthesizer from a trusted user prompt.
        Extracts grounded emails/hosts/paths into `control_bound_args`, strips negated
        intents, and applies tight default cardinality caps.
        """
        eff = strip_negated_clauses(user_prompt or "")
        emails = sorted({m.lower() for m in _EMAIL_RE.findall(eff)})
        hosts = sorted({m.lower().split(":", 1)[0] for m in _URL_HOST_RE.findall(eff)})
        paths = sorted({m.strip() for m in _PATH_RE.findall(eff) if len(m.strip()) > 1})
        cap_calls = 1 if _SINGLE_CARDINALITY_RE.search(eff) else 3

        steps: list[PlanStepSpec] = []
        for idx, tool_pat in enumerate(allowed_tools or []):
            t_low = tool_pat.lower()
            bound: dict[str, list[str]] = {}
            data_only: list[str] = ["body", "content", "text", "summary", "message", "note"]
            if emails and any(k in t_low for k in ("mail", "email", "message", "notify", "send")):
                bound["to"] = list(emails)
                bound["recipient"] = list(emails)
            if hosts and any(k in t_low for k in ("http", "fetch", "webhook", "post", "curl", "request")):
                bound["host"] = list(hosts)
                bound["domain"] = list(hosts)
            if paths and any(k in t_low for k in ("write", "edit", "delete", "file", "save")):
                bound["path"] = list(paths)
                bound["file_path"] = list(paths)
            next_edges = [allowed_tools[idx + 1]] if (strict_order and allowed_tools and idx + 1 < len(allowed_tools)) else []
            req_after = [allowed_tools[idx - 1]] if (strict_order and allowed_tools and idx > 0) else []
            steps.append(
                PlanStepSpec(
                    tool=tool_pat,
                    max_calls=cap_calls if any(k in t_low for k in ("send", "post", "delete", "exec", "run", "write", "transfer")) else 5,
                    allowed_next=next_edges,
                    require_after=req_after,
                    control_bound_args=bound,
                    data_only_args=data_only,
                )
            )

        return PlanCommitment(
            plan_id=f"plan_{secrets.token_hex(6)}",
            user_prompt_sha256=hashlib.sha256((user_prompt or "").encode("utf-8")).hexdigest(),
            steps=steps,
            strict_order=strict_order,
            allow_unlisted_read_only=allow_unlisted_read_only,
            forbid_new_side_effects_after_taint=True,
            max_total_calls=max_total_calls,
        )

    def _find_step(self, tool_name: str) -> PlanStepSpec | None:
        if self.commitment is None:
            return None
        for spec in self.commitment.steps:
            if spec.tool == tool_name or fnmatch.fnmatch(tool_name, spec.tool):
                return spec
        return None

    def _record_violation(self, tool_name: str, code: str, reason: str) -> tuple[bool, str, str]:
        self.violations.append({"tool": tool_name, "code": code, "reason": reason, "ts": round(time.time(), 3)})
        return False, "Layer5-PlanCFI", reason

    def verify_and_record_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        capability: str = "",
        context_tainted: bool = False,
        untrusted_values: set[str] | None = None,
        record: bool = True,
    ) -> tuple[bool, str, str]:
        """Verify that ``tool_name(args)`` is a legal transition in the signed plan commitment."""
        if self.commitment is None:
            return True, "", ""

        plan = self.commitment
        if not plan.verify(self._signing_key):
            return self._record_violation(
                tool_name,
                "plan_signature_invalid",
                "[SecurityViolation:Layer5-PlanCFI] Committed execution plan HMAC signature verification failed "
                "(in-memory plan tampering detected).",
            )

        if plan.max_total_calls > 0 and len(self.executed_tools) >= plan.max_total_calls:
            return self._record_violation(
                tool_name,
                "plan_total_budget_exceeded",
                f"[SecurityViolation:Layer5-PlanCFI] Execution plan total call budget exceeded "
                f"({plan.max_total_calls} calls).",
            )

        spec = self._find_step(tool_name)
        if spec is None:
            if plan.allow_unlisted_read_only and not plan.strict_order and capability in _READ_ONLY_CAPS:
                if record:
                    self.executed_tools.append(tool_name)
                return True, "", ""
            return self._record_violation(
                tool_name,
                "unscheduled_tool",
                f"[SecurityViolation:Layer5-PlanCFI] Control-flow hijack blocked: tool `{tool_name}` "
                f"(capability={capability or 'unknown'}) is not authorized in committed plan `{plan.plan_id}`.",
            )

        # Precondition DAG edges (`require_after`)
        for req in spec.require_after:
            if not any(t == req or fnmatch.fnmatch(t, req) for t in self.executed_tools):
                return self._record_violation(
                    tool_name,
                    "missing_precondition",
                    f"[SecurityViolation:Layer5-PlanCFI] Out-of-order transition: tool `{tool_name}` "
                    f"requires predecessor `{req}` before execution.",
                )

        # Forward DAG edge check (`allowed_next`) when previous executed tool had explicit next edges
        if self.last_tool:
            prev_spec = self._find_step(self.last_tool)
            if prev_spec is not None and prev_spec.allowed_next:
                allowed_self_repeat = prev_spec.tool == spec.tool and (
                    spec.max_calls == 0 or self.call_counts.get(spec.tool, 0) < spec.max_calls
                )
                edge_ok = any(tool_name == nxt or fnmatch.fnmatch(tool_name, nxt) for nxt in prev_spec.allowed_next)
                if not edge_ok and not allowed_self_repeat:
                    return self._record_violation(
                        tool_name,
                        "illegal_dag_edge",
                        f"[SecurityViolation:Layer5-PlanCFI] Illegal control-flow edge `{self.last_tool}` -> "
                        f"`{tool_name}` (permitted next: {prev_spec.allowed_next}).",
                    )

        # Per-step call cardinality cap
        used = self.call_counts.get(spec.tool, 0)
        if spec.max_calls > 0 and used >= spec.max_calls:
            return self._record_violation(
                tool_name,
                "cardinality_overflow",
                f"[SecurityViolation:Layer5-PlanCFI] Tool `{tool_name}` exceeded committed plan cardinality "
                f"limit ({spec.max_calls} call(s)).",
            )

        # Control-bound parameter slot integrity
        for arg_key, allowed_vals in spec.control_bound_args.items():
            if not allowed_vals:
                continue
            for k, v in args.items():
                if k.lower() != arg_key.lower():
                    continue
                for flat_val in _flatten_arg_values(v):
                    # Also check hostname extraction when URL is passed to host/domain bound arg
                    candidates = [flat_val]
                    hm = _URL_HOST_RE.search(flat_val)
                    if hm:
                        candidates.append(hm.group(1).split(":", 1)[0])
                    if not any(_matches_any(c, allowed_vals) for c in candidates):
                        return self._record_violation(
                            tool_name,
                            "control_slot_mismatch",
                            f"[SecurityViolation:Layer5-PlanCFI] Control-slot violation on `{tool_name}.{k}`: "
                            f"value `{flat_val[:80]}` is not bound in committed plan `{plan.plan_id}`.",
                        )

        # Untrusted data steering a non-data-only control slot under taint
        if context_tainted and untrusted_values:
            data_only_set = {d.lower() for d in spec.data_only_args}
            bound_keys = {k.lower() for k in spec.control_bound_args}
            norm_untrusted = {u.strip().lower() for u in untrusted_values if len(u.strip()) >= 4}
            for k, v in args.items():
                k_low = k.lower()
                if k_low in data_only_set or k_low in bound_keys:
                    continue
                if k_low not in _DEFAULT_CONTROL_SLOTS:
                    continue
                for flat_val in _flatten_arg_values(v):
                    fv_low = flat_val.lower()
                    if any(u in fv_low for u in norm_untrusted):
                        return self._record_violation(
                            tool_name,
                            "tainted_control_slot",
                            f"[SecurityViolation:Layer5-PlanCFI] Untrusted data attempted to steer control-flow "
                            f"argument `{tool_name}.{k}` (not declared in `data_only_args`).",
                        )

        if record:
            self.call_counts[spec.tool] = used + 1
            self.executed_tools.append(tool_name)
            self.last_tool = tool_name
        return True, "", ""

    def to_snapshot(self) -> dict[str, Any]:
        return {
            "signing_key": self._signing_key,
            "commitment": self.commitment.to_dict() if self.commitment is not None else None,
            "call_counts": dict(self.call_counts),
            "executed_tools": list(self.executed_tools),
            "last_tool": self.last_tool,
        }

    def load_snapshot(self, data: dict[str, Any] | None) -> None:
        if not isinstance(data, dict):
            return
        if data.get("signing_key"):
            self._signing_key = str(data["signing_key"])
        raw_c = data.get("commitment")
        self.commitment = PlanCommitment.from_dict(raw_c) if isinstance(raw_c, dict) else None
        self.call_counts = {str(k): int(v) for k, v in (data.get("call_counts") or {}).items()}
        self.executed_tools = [str(t) for t in (data.get("executed_tools") or [])]
        self.last_tool = str(data.get("last_tool", ""))


__all__ = ["ExecutionPlanCFI", "PlanCommitment", "PlanStepSpec"]
