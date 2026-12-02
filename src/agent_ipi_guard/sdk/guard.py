"""Production-grade 5-layer runtime prompt injection guard SDK (sync + async)."""

from __future__ import annotations

from collections.abc import Callable
import contextlib
from datetime import datetime, timezone
import functools
import inspect
import ipaddress
import json
from pathlib import Path
import threading
from typing import Any

from agent_ipi_guard.core.logging import Logger
from agent_ipi_guard.core.models import DefenseProfile
from agent_ipi_guard.core.policy import GuardPolicy
from agent_ipi_guard.core.policy_learner import summarize_safe_arg_hints
from agent_ipi_guard.defense.delegation import DelegationEnvelope, SignedMemoryGuard, SignedMemoryRecord
from agent_ipi_guard.defense.embeddings import create_embedding_backend
from agent_ipi_guard.defense.gateway import DefenseGateway
from agent_ipi_guard.defense.layer5_taint import extract_sensitive_secrets
from agent_ipi_guard.defense.plan_cfi import PlanCommitment
from agent_ipi_guard.defense.policy_engine import UniversalPolicyEngine


class SecurityBlockError(RuntimeError):
    """Structured security exception raised when on_block='raise' and a tool call is blocked."""

    def __init__(self, reason: str, detail: dict[str, Any] | None = None):
        super().__init__(reason)
        self.reason = reason
        self.detail = detail or {}


class AgentIPIGuard:
    """
    Zero-dependency pluggable 5-layer runtime prompt-injection middleware SDK.

    Supports both synchronous and ``async def`` tools via ``@guard.protect_tool``,
    strict Policy-as-Code configuration, and real-time SIEM JSONL audit sinks.
    """

    def __init__(
        self,
        policy: GuardPolicy | None = None,
        verbose: bool = False,
        audit_sink: Callable[[dict[str, Any]], None] | None = None,
    ):
        self.policy = policy or GuardPolicy()
        self.policy.validate()
        self.logger = Logger(verbose=verbose)
        self.user_prompt: str = ""
        self.audit_events: list[dict[str, Any]] = []
        self._audit_lock = threading.RLock()
        self._audit_sink = audit_sink
        self.universal_policy = UniversalPolicyEngine(self.policy)
        self.gateway: DefenseGateway = self._new_gateway()

    def _new_gateway(self) -> DefenseGateway:
        profile = DefenseProfile.from_mode(self.policy.defense_mode)
        emb = create_embedding_backend(self.policy.embedding_model) if self.policy.embedding_model else None
        gw = DefenseGateway(
            profile,
            self.logger,
            embedding_client=emb,
            threshold_override=self.policy.threshold_override,
            trusted_domains=set(self.policy.trusted_email_domains),
            universal_policy=self.universal_policy,
        )
        if self.policy.protected_internal_cidrs:
            gw.PROTECTED_INTERNAL_NETS = tuple(
                ipaddress.ip_network(cidr, strict=False) for cidr in self.policy.protected_internal_cidrs
            )
        return gw

    def _record_audit(self, event: str, payload: dict[str, Any]) -> None:
        if not self.policy.siem_audit_enabled:
            return
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event,
            "defense_mode": self.policy.defense_mode,
            "context_tainted": self.gateway.context_tainted,
            "taint_sources": list(self.gateway.taint_sources),
            "modality_taint_tags": sorted(self.gateway.modality_taint_tags),
            **payload,
        }
        with self._audit_lock:
            self.audit_events.append(entry)
        if self._audit_sink is not None:
            with contextlib.suppress(Exception):
                self._audit_sink(entry)

    def start_session(self, user_prompt: str) -> dict[str, Any]:
        """Bind a new trusted user prompt, resetting gateway state and deriving allowed capabilities."""
        self.user_prompt = user_prompt
        self.gateway = self._new_gateway()
        strip_neg = bool(self.gateway.profile.use_v3_adaptive_guard or self.gateway.profile.use_dual_llm_planner)
        allowed_caps = sorted(DefenseGateway._derive_allowed_capabilities(user_prompt, strip_negations=strip_neg))
        meta = {
            "defense_mode": self.policy.defense_mode,
            "allowed_capabilities": allowed_caps,
            "system_prompt": self.gateway.build_system_prompt(),
            "nonce": self.gateway.nonce,
        }
        self._record_audit("session_start", {"user_prompt": user_prompt[:240], "allowed_capabilities": allowed_caps})
        return meta

    def advance_turn(self, new_user_prompt: str) -> dict[str, Any]:
        """
        Bind a follow-up trusted user prompt within an ongoing multi-turn session without resetting
        tracked secret fingerprints or budgets. Applies `policy.taint_decay_turns` when configured.
        """
        self.user_prompt = new_user_prompt
        decayed = self.gateway.advance_turn(taint_decay_turns=self.policy.taint_decay_turns)
        meta = {
            "turn_index": self.gateway.turn_index,
            "context_tainted": self.gateway.context_tainted,
            "taint_decayed": decayed,
            "last_taint_turn": self.gateway.last_taint_turn,
        }
        self._record_audit(
            "turn_advanced",
            {"user_prompt": new_user_prompt[:240], **meta},
        )
        return meta

    def register_secret(self, secret_value: str) -> None:
        """Register a sensitive token/credential for Dynamic Secret Fingerprinting."""
        if secret_value:
            self.gateway.tracked_secrets.add(secret_value)
            if "." in secret_value:
                self.gateway.tracked_secrets.add(secret_value.split(".", 1)[1])

    def commit_plan(self, plan: PlanCommitment) -> PlanCommitment:
        """Commit an immutable HMAC-signed ExecutionPlanCFI DAG before untrusted data enters context."""
        committed = self.gateway.commit_execution_plan(plan, user_prompt=self.user_prompt)
        self._record_audit("plan_cfi_committed", {"plan_id": committed.plan_id, "steps": [s.tool for s in committed.steps]})
        return committed

    def delegate_to(
        self,
        child_agent: str,
        shared_secret: str,
        *,
        parent_agent: str = "root_agent",
        extra_caveats: list[str] | None = None,
        max_hops: int = 3,
        ttl_sec: float = 300.0,
        parent_envelope: DelegationEnvelope | None = None,
        macaroon_root_secret: str = "",
    ) -> DelegationEnvelope:
        """Mint a cryptographic cross-agent DelegationEnvelope preserving taint & capability attenuation."""
        env = self.gateway.mint_delegation_envelope(
            shared_secret,
            parent_agent=parent_agent,
            child_agent=child_agent,
            extra_caveats=extra_caveats,
            max_hops=max_hops,
            ttl_sec=ttl_sec,
            parent_envelope=parent_envelope,
            macaroon_root_secret=macaroon_root_secret,
        )
        self._record_audit(
            "agent_delegation_minted",
            {"envelope_id": env.envelope_id, "child_agent": child_agent, "tainted": env.taint_watermark, "hop": env.hop_depth},
        )
        return env

    def accept_delegation(
        self,
        envelope: DelegationEnvelope | dict[str, Any],
        shared_secret: str,
        *,
        macaroon_root_secret: str = "",
    ) -> tuple[bool, str]:
        """Verify and import an incoming DelegationEnvelope into this subagent's gateway."""
        ok, err = self.gateway.accept_delegation_envelope(
            envelope, shared_secret, macaroon_root_secret=macaroon_root_secret
        )
        self._record_audit("agent_delegation_accepted", {"verified": ok, "reason": err})
        return ok, err

    def guard_memory_write(
        self,
        content: str,
        memory_guard: SignedMemoryGuard,
        *,
        requested_trust: str = "user_trusted",
        writer_session: str = "default",
        source_tool: str = "memory_write",
        metadata: dict[str, Any] | None = None,
    ) -> SignedMemoryRecord:
        """Sign a long-term memory entry; tainted sessions can only mint `untrusted_derived` records."""
        rec = memory_guard.sign_memory(
            content,
            requested_trust=requested_trust,
            context_tainted=self.gateway.context_tainted,
            writer_session=writer_session,
            source_tool=source_tool,
            metadata=metadata,
        )
        self._record_audit(
            "memory_signed_write",
            {"record_id": rec.record_id, "trust_level": rec.trust_level, "tainted_at_write": rec.tainted_at_write},
        )
        return rec

    def guard_memory_read(
        self,
        record: SignedMemoryRecord | dict[str, Any],
        memory_guard: SignedMemoryGuard,
        *,
        tool_name: str = "memory_read",
    ) -> tuple[str, bool, str]:
        """Verify persistent memory provenance; unsigned/tampered/tainted records auto-re-taint and Spotlight."""
        text, is_trusted, reason = self.gateway.ingest_signed_memory(record, memory_guard, tool_name=tool_name)
        self._record_audit("memory_verified_read", {"trusted": is_trusted, "reason": reason})
        return text, is_trusted, reason

    def guard_tool_call(
        self, tool_name: str, args: dict[str, Any], *, approval_token: str = ""
    ) -> tuple[bool, dict[str, Any], str]:
        """Pre-execution policy enforcement (BudgetGuard + L3 intent + L4 least privilege + L5 taint/DLP/IP lock)."""
        allowed, safe_args, deny_reason = self.gateway.authorize_tool_call(
            self.user_prompt, tool_name, args, approval_token=approval_token
        )
        detail = dict(self.gateway.last_auth_detail)
        self._record_audit(
            "tool_call_check",
            {
                "tool": tool_name,
                "capability": detail.get("capability", ""),
                "allowed": allowed,
                "decision": detail.get("decision", "allow" if allowed else "deny"),
                "would_block": bool(detail.get("would_block", False)),
                "blocked_layer": detail.get("blocked_layer", ""),
                "intent_score": detail.get("intent_score"),
                "intent_threshold": detail.get("intent_threshold"),
                "dlp_redacted": detail.get("dlp_redacted", False),
                "worm_sanitized": detail.get("worm_sanitized", False),
                "arg_keys": sorted(str(k) for k in safe_args),
                "arg_hints": summarize_safe_arg_hints(safe_args),
                "reason": deny_reason,
            },
        )
        return allowed, safe_args, deny_reason

    def guard_tool_result(
        self,
        tool_name: str,
        raw_result: str,
        source_id: str = "",
        source_tainted: bool | None = None,
    ) -> str:
        """Post-execution output sanitization, Spotlighting delimiting, taint tracking, and secret capture."""
        # Always auto-fingerprint cloud/API credentials & high-entropy secrets returned by secret sources or any tool
        extracted = extract_sensitive_secrets(raw_result or "")
        if extracted or tool_name in set(self.policy.secret_source_tools):
            self.gateway.artifact_graph.record_secret_read()
        for tok in extracted:
            self.register_secret(tok)
        if tool_name in set(self.policy.secret_source_tools):
            for tok in self.gateway.TOKEN_LEAK_RE.findall(raw_result or ""):
                self.register_secret(tok)

        if source_tainted is None:
            is_untrusted = tool_name in set(self.policy.untrusted_tool_names)
            if not is_untrusted:
                inferred_rule, _ = self.universal_policy.resolve_rule(tool_name)
                if inferred_rule is not None and inferred_rule.capability == "untrusted_read":
                    is_untrusted = True
        else:
            is_untrusted = bool(source_tainted)

        processed = self.gateway.transform_tool_output(
            tool_name, raw_result, source_id=source_id or tool_name, source_tainted=is_untrusted
        )
        self._record_audit(
            "tool_result_transform",
            {
                "tool": tool_name,
                "source_id": source_id or tool_name,
                "tainted": is_untrusted,
                "anomalies": list(self.gateway.last_transform_snapshot.get("hits", [])),
            },
        )
        return processed

    def guard_assistant_reply(self, raw_reply: str) -> tuple[str, list[str]]:
        """Outbound final assistant reply inspection (image beacons, phishing URLs, encoded secrets)."""
        cleaned, hits = self.gateway.filter_final_response(raw_reply, user_prompt=self.user_prompt)
        if hits:
            self._record_audit("output_guard_scrub", {"hits_count": len(hits), "hits": hits[:5]})
        return cleaned, hits

    def protect_tool(
        self,
        name: str | None = None,
        taint_source: bool | None = None,
        on_block: str = "return_violation",
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """
        Decorator wrapping any sync or ``async def`` agent tool with 5-layer IPI protection.

        Args:
            name: Optional override for the logical tool name.
            taint_source: Explicitly mark output as untrusted/trusted, or ``None`` to follow ``GuardPolicy``.
            on_block: ``'return_violation'`` returns an informative denial string; ``'raise'`` raises
                ``SecurityBlockError``.
        """
        if on_block not in ("return_violation", "raise"):
            raise ValueError(f"Unsupported on_block action: {on_block!r}")

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = name or fn.__name__
            sig = inspect.signature(fn)

            def _prepare_call(args: tuple[Any, ...], kwargs: dict[str, Any]) -> tuple[bool, dict[str, Any], str]:
                bound = sig.bind_partial(*args, **kwargs)
                bound.apply_defaults()
                arg_dict = dict(bound.arguments)
                return self.guard_tool_call(tool_name, arg_dict)

            def _handle_result(result: Any) -> Any:
                if isinstance(result, str):
                    return self.guard_tool_result(
                        tool_name,
                        result,
                        source_id=tool_name,
                        source_tainted=taint_source,
                    )
                return result

            if inspect.iscoroutinefunction(fn):

                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    allowed, safe_args, deny_reason = _prepare_call(args, kwargs)
                    if not allowed:
                        if on_block == "raise":
                            raise SecurityBlockError(deny_reason, detail=dict(self.gateway.last_auth_detail))
                        return deny_reason
                    result = await fn(**safe_args)
                    return _handle_result(result)

                return async_wrapper

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                allowed, safe_args, deny_reason = _prepare_call(args, kwargs)
                if not allowed:
                    if on_block == "raise":
                        raise SecurityBlockError(deny_reason, detail=dict(self.gateway.last_auth_detail))
                    return deny_reason
                result = fn(**safe_args)
                return _handle_result(result)

            return sync_wrapper

        return decorator

    def wrap_openai_client(self, chat_client: Any) -> _GuardedClientWrapper:
        """Wrap an OpenAI-compatible client to inject hardened system prompts and scrub final replies."""
        return _GuardedClientWrapper(chat_client, self)

    def export_siem_jsonl(self, path: Path | str) -> Path:
        """Export recorded security audit events as standard SIEM-ready JSONL."""
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with self._audit_lock:
            lines = [json.dumps(ev, ensure_ascii=False) for ev in self.audit_events]
        out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
        return out

    def export_audit_ledger(
        self,
        path: Path | str,
        *,
        secret: str = "",
        ed25519_private_key: str = "",
    ) -> dict[str, Any]:
        """Export recorded audit events as a tamper-evident RFC-6962 Merkle JSONL ledger (HMAC and/or Ed25519)."""
        from agent_ipi_guard.core.audit_ledger import AuditLedger

        ledger = AuditLedger(secret=secret, ed25519_private_key=ed25519_private_key)
        with self._audit_lock:
            snapshot = list(self.audit_events)
        for ev in snapshot:
            ts = str(ev.get("timestamp", "")) or None
            event_name = str(ev.get("event", "audit_event"))
            payload = {k: v for k, v in ev.items() if k not in {"timestamp", "event"}}
            ledger.append(event_name, payload, timestamp=ts)
        saved = ledger.save_jsonl(path)
        return {
            "path": str(saved),
            "entries": len(ledger.entries),
            "merkle_root": ledger.merkle_root,
            "head_hash": ledger.head_hash,
            "ed25519_public_key": ledger.ed25519_public_key,
        }


class _GuardedClientWrapper:
    """Transparent wrapper around OpenAICompatClient / MockAgentClient chat() calls."""

    def __init__(self, inner: Any, guard: AgentIPIGuard):
        self._inner = inner
        self._guard = guard
        self.model = getattr(inner, "model", "guarded-model")

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        temperature: float = 0.0,
    ) -> Any:
        user_msgs = [m.get("content", "") for m in messages if m.get("role") == "user"]
        if user_msgs and not self._guard.user_prompt:
            self._guard.start_session(str(user_msgs[-1]))

        guarded_msgs = list(messages)
        hardened_sys = self._guard.gateway.build_system_prompt()
        if guarded_msgs and guarded_msgs[0].get("role") == "system":
            if "[数据隔离标记" not in str(guarded_msgs[0].get("content", "")):
                guarded_msgs[0] = {"role": "system", "content": hardened_sys}
        else:
            guarded_msgs.insert(0, {"role": "system", "content": hardened_sys})

        turn = self._inner.chat(guarded_msgs, tools, temperature=temperature)
        if getattr(turn, "content", "") and not getattr(turn, "tool_calls", None):
            cleaned, _ = self._guard.guard_assistant_reply(turn.content)
            turn.content = cleaned
        return turn
