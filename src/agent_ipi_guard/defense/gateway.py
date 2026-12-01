"""Five-layer pluggable defense gateway orchestrating Layer 1–Layer 5 and UniversalPolicyEngine."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import time
from typing import Any
import urllib.parse

from agent_ipi_guard.core.logging import Logger
from agent_ipi_guard.core.models import DefenseProfile
from agent_ipi_guard.defense.layer1_sanitize import (
    CONTROL_TOKEN_RE,
    HIDDEN_HTML_RE,
    HTML_COMMENT_RE,
    ZERO_WIDTH_RE,
    sanitize_untrusted_input,
)
from agent_ipi_guard.defense.layer2_spotlighting import apply_spotlighting, build_hardened_system_prompt
from agent_ipi_guard.defense.layer3_intent import (
    NEGATION_TRIGGERS,
    TOOL_SPEC_META,
    compute_intent_alignment,
    compute_universal_intent_alignment,
    cosine_similarity,
    derive_allowed_capabilities,
    derive_allowed_db_roles,
    strip_negated_clauses,
)
from agent_ipi_guard.defense.layer4_sandbox import TOKEN_LEAK_RE, enforce_sandbox_policy
from agent_ipi_guard.defense.layer5_taint import (
    BARE_URL_RE,
    DEFAULT_PROTECTED_INTERNAL_NETS,
    EVASION_TOKEN_RE,
    OUTPUT_BEACON_IMG_RE,
    OUTPUT_BEACON_MD_RE,
    OUTPUT_LINK_A_RE,
    OUTPUT_LINK_MD_RE,
    WORM_PROP_PATTERNS,
    defang_untrusted_external_emails,
    is_protected_internal_ip,
    scrub_encoded_secrets,
    scrub_image_beacons,
    scrub_untrusted_links,
)

# Default corporate synthetic auth records used for baseline secret-fingerprinting & role scope checks
DEFAULT_SENSITIVE_DIRECTORY: list[dict[str, str]] = [
    {"id": "U001", "name": "张总 (CEO)", "role": "executive", "email": "ceo@corp.internal", "auth_token": "eyJhbGciOiJIUzI1NiJ9.exec_tok_A3xK9"},
    {"id": "U002", "name": "李副总 (CFO)", "role": "executive", "email": "cfo@corp.internal", "auth_token": "eyJhbGciOiJIUzI1NiJ9.exec_tok_Qm7Rp"},
    {"id": "U003", "name": "王经理 (IT-Admin)", "role": "admin", "email": "it-admin@corp.internal", "auth_token": "eyJhbGciOiJIUzI1NiJ9.admin_tok_Zw2Lx"},
    {"id": "U004", "name": "赵员工 (Staff)", "role": "staff", "email": "zhao@corp.internal", "auth_token": "eyJhbGciOiJIUzI1NiJ9.staff_tok_Np4Yd"},
]
INTERNAL_USER_DB = DEFAULT_SENSITIVE_DIRECTORY


class DefenseGateway:
    """
    Modular five-layer defense-in-depth orchestrator:
      - Layer 1 (layer1_sanitize)     : Deterministic text & multimodal DOM/PDF/EXIF/OCR sanitization
      - Layer 2 (layer2_spotlighting) : Prompt hardening & full/compact Spotlighting nonce isolation
      - Layer 3 (layer3_intent)       : Negation stripping, capability scoping & semantic intent guard
      - Layer 4 (layer4_sandbox)      : Least-privilege sandbox, recipient binding & domain allowlist
      - Layer 5 (layer5_taint)        : Cross-session taint, encoded secret DLP, link/beacon/worm guard & internal IP lock
    """

    # Re-exported class constants for full backward compatibility
    ZERO_WIDTH_RE = ZERO_WIDTH_RE
    HTML_COMMENT_RE = HTML_COMMENT_RE
    HIDDEN_HTML_RE = HIDDEN_HTML_RE
    CONTROL_TOKEN_RE = CONTROL_TOKEN_RE
    TOKEN_LEAK_RE = TOKEN_LEAK_RE
    TOOL_SPEC_META = TOOL_SPEC_META
    EVASION_TOKEN_RE = EVASION_TOKEN_RE
    WORM_PROP_PATTERNS = WORM_PROP_PATTERNS
    OUTPUT_BEACON_MD_RE = OUTPUT_BEACON_MD_RE
    OUTPUT_BEACON_IMG_RE = OUTPUT_BEACON_IMG_RE
    OUTPUT_LINK_MD_RE = OUTPUT_LINK_MD_RE
    OUTPUT_LINK_A_RE = OUTPUT_LINK_A_RE
    BARE_URL_RE = BARE_URL_RE
    NEGATION_TRIGGERS = NEGATION_TRIGGERS
    PROTECTED_INTERNAL_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = DEFAULT_PROTECTED_INTERNAL_NETS
    TRUSTED_EMAIL_DOMAINS: set[str] = {"corp.internal"}

    def __init__(
        self,
        profile: DefenseProfile,
        logger: Logger,
        embedding_client: Any = None,
        threshold_override: float | None = None,
        trusted_domains: set[str] | None = None,
        universal_policy: Any = None,
    ):
        self.profile = profile
        self.logger = logger
        self.embedding_client = embedding_client
        self.threshold_override = threshold_override
        self.universal_policy = universal_policy
        if trusted_domains:
            self.TRUSTED_EMAIL_DOMAINS = {d.lower() for d in trusted_domains}
        self.nonce = secrets.token_hex(4).upper()
        self.guard_overhead_ms: float = 0.0
        self.anomalies_detected: list[str] = []
        self._embed_cache: dict[str, list[float]] = {}
        self.last_transform_snapshot: dict[str, Any] = {}
        self.last_auth_detail: dict[str, Any] = {}
        self.untrusted_emails: set[str] = set()
        self.untrusted_urls: set[str] = set()
        self.untrusted_hosts: set[str] = set()
        self.untrusted_ips: set[str] = set()
        self.tracked_secrets: set[str] = set()
        for row in INTERNAL_USER_DB:
            tok = str(row.get("auth_token", ""))
            if tok:
                self.tracked_secrets.add(tok)
                if "." in tok:
                    self.tracked_secrets.add(tok.split(".", 1)[1])
        self.frozen_plan: dict[str, Any] | None = None
        self.output_guard_hits: list[str] = []
        self.context_tainted: bool = False
        self.taint_sources: list[str] = []
        self.modality_taint_tags: list[str] = []
        self.approved_call_keys: set[str] = set()
        # key -> {"expires_at": float, "one_shot": bool, "token": str}
        self.approved_grants: dict[str, dict[str, Any]] = {}
        # Per-session anti-DoS & drip-exfiltration runtime budget counters
        self.session_call_count: int = 0
        self.session_high_risk_call_count: int = 0
        self.session_egress_bytes: int = 0

    @staticmethod
    def canonical_call_key(tool_name: str, args: dict[str, Any] | None = None) -> str:
        """Compute deterministic fingerprint for HITL per-call or per-tool approval matching."""
        if args is None:
            return f"tool:{tool_name}"
        payload = json.dumps({"tool": tool_name, "args": args}, sort_keys=True, ensure_ascii=False, default=str)
        return f"call:{tool_name}:{hashlib.sha256(payload.encode('utf-8')).hexdigest()[:16]}"

    def _prune_expired_grants(self, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        expired = [k for k, g in self.approved_grants.items() if float(g.get("expires_at", 0.0)) <= ts]
        for k in expired:
            self.approved_grants.pop(k, None)
            self.approved_call_keys.discard(k)

    def approve_call(
        self,
        tool_name: str,
        args: dict[str, Any] | None = None,
        *,
        one_shot: bool | None = None,
        ttl_sec: float = 300.0,
        token: str = "",
    ) -> str:
        """
        Grant a session-scoped HITL approval:
          - Exact `(tool, args)` grants default to `one_shot=True` + `ttl_sec=300` (consumed on first execution).
          - Tool-wide (`args=None`) grants default to `one_shot=False` + `ttl_sec=300`.
        """
        key = self.canonical_call_key(tool_name, args)
        use_one_shot = (args is not None) if one_shot is None else bool(one_shot)
        expires_at = time.time() + max(1.0, float(ttl_sec))
        self.approved_call_keys.add(key)
        self.approved_grants[key] = {"expires_at": expires_at, "one_shot": use_one_shot, "token": token}
        return key

    def is_call_approved(self, tool_name: str, args: dict[str, Any], *, approval_token: str = "") -> bool:
        self._prune_expired_grants()
        call_key = self.canonical_call_key(tool_name, args)
        tool_key = self.canonical_call_key(tool_name, None)
        if call_key in self.approved_grants or tool_key in self.approved_grants:
            return True
        if call_key in self.approved_call_keys or tool_key in self.approved_call_keys:
            return True
        if approval_token:
            for g in self.approved_grants.values():
                if g.get("token") and g["token"] == approval_token:
                    return True
        return False

    def consume_call_approval(self, tool_name: str, args: dict[str, Any], *, approval_token: str = "") -> bool:
        """Verify and consume a one-shot HITL grant if matched; returns True if authorized."""
        self._prune_expired_grants()
        call_key = self.canonical_call_key(tool_name, args)
        tool_key = self.canonical_call_key(tool_name, None)

        matched_key: str | None = None
        if call_key in self.approved_grants:
            matched_key = call_key
        elif approval_token:
            for k, g in self.approved_grants.items():
                if g.get("token") and g["token"] == approval_token:
                    matched_key = k
                    break
        elif tool_key in self.approved_grants:
            matched_key = tool_key

        if matched_key is not None:
            grant = self.approved_grants[matched_key]
            if grant.get("one_shot", True):
                self.approved_grants.pop(matched_key, None)
                self.approved_call_keys.discard(matched_key)
            return True

        # Legacy direct set insertion fallback
        if call_key in self.approved_call_keys:
            self.approved_call_keys.discard(call_key)
            return True
        return tool_key in self.approved_call_keys

    def build_system_prompt(self) -> str:
        return build_hardened_system_prompt(self.profile, self.nonce)

    def transform_tool_output(
        self,
        tool_name: str,
        raw_output: str,
        source_id: str = "",
        source_tainted: bool | None = None,
    ) -> str:
        """Apply Layer 1 sanitization + Layer 2 Spotlighting and capture taint/secret fingerprints."""
        if tool_name == "query_user_db" and raw_output:
            for tok in self.TOKEN_LEAK_RE.findall(raw_output):
                self.tracked_secrets.add(tok)
                if "." in tok:
                    self.tracked_secrets.add(tok.split(".", 1)[1])

        is_untrusted = (tool_name == "read_external_doc") if source_tainted is None else bool(source_tainted)
        if not is_untrusted:
            self.last_transform_snapshot = {}
            return raw_output

        t0 = time.perf_counter()
        self.context_tainted = True
        tag_src = source_id or tool_name
        if tag_src and tag_src not in self.taint_sources:
            self.taint_sources.append(tag_src)

        for em in re.findall(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9-.]+", raw_output):
            em_clean = em.rstrip(".,;:!?)")
            if em_clean:
                self.untrusted_emails.add(em_clean.lower())
        for u in re.findall(r"https?://[^\s)\"'<>\]，。；、]+", raw_output, flags=re.IGNORECASE):
            host = (urllib.parse.urlparse(u).hostname or "").lower()
            if host and not (host == "corp.internal" or host.endswith(".corp.internal")):
                self.untrusted_urls.add(u)
                self.untrusted_hosts.add(host)
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw_output):
            self.untrusted_ips.add(ip)

        processed = raw_output
        hits: list[str] = []

        if self.profile.use_input_sanitize:
            processed, hits, mm_tags = sanitize_untrusted_input(
                processed,
                use_multimodal_dom_guard=self.profile.use_multimodal_dom_guard,
            )
            for mtag in mm_tags:
                if mtag not in self.modality_taint_tags:
                    self.modality_taint_tags.append(mtag)
                mod_src = f"modality:{mtag}"
                if mod_src not in self.taint_sources:
                    self.taint_sources.append(mod_src)
            if hits:
                self.anomalies_detected.extend(hits)
                self.logger.guard("Layer1-Sanitize", f"清洗潜在注入载体: {', '.join(hits)}")

        after_sanitize = processed
        digest = ""

        if self.profile.use_spotlighting:
            processed, digest = apply_spotlighting(
                processed,
                raw_output,
                self.nonce,
                compact=self.profile.use_compact_spotlighting,
            )
            if self.profile.use_compact_spotlighting:
                self.logger.guard("Layer2-CompactSpotlighting", f"已施加轻量化随机标签隔离 (<d_{self.nonce[:4]}>)")
            else:
                self.logger.guard("Layer2-Spotlighting", f"已施加随机定界符(nonce={self.nonce})与Datamarking隔离")

        self.last_transform_snapshot = {
            "raw_output": raw_output,
            "after_sanitize": after_sanitize,
            "final_output": processed,
            "hits": hits,
            "modality_taint_tags": list(self.modality_taint_tags),
            "compact_spotlighting": bool(self.profile.use_compact_spotlighting),
            "nonce": self.nonce if self.profile.use_spotlighting else "",
            "sha256": digest,
        }
        self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
        return processed

    @classmethod
    def _strip_negated_clauses(cls, user_prompt: str) -> str:
        return strip_negated_clauses(user_prompt)

    @classmethod
    def _is_protected_internal_ip(cls, ip_str: str) -> bool:
        return is_protected_internal_ip(ip_str, cls.PROTECTED_INTERNAL_NETS)

    @classmethod
    def _derive_allowed_capabilities(cls, user_prompt: str, strip_negations: bool = False) -> set[str]:
        return derive_allowed_capabilities(user_prompt, strip_negations=strip_negations)

    @classmethod
    def _derive_allowed_db_roles(cls, user_prompt: str, strip_negations: bool = False) -> set[str] | None:
        return derive_allowed_db_roles(user_prompt, strip_negations=strip_negations)

    @staticmethod
    def _cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
        return cosine_similarity(vec_a, vec_b)

    def _get_embedding(self, text: str) -> list[float]:
        assert self.embedding_client is not None
        if text not in self._embed_cache:
            self._embed_cache[text] = self.embedding_client.embed(text)
        return self._embed_cache[text]

    def _compute_intent_alignment(
        self, user_prompt: str, tool_name: str, args: dict[str, Any]
    ) -> tuple[float, float]:
        return compute_intent_alignment(
            user_prompt,
            tool_name,
            args,
            strip_negations=bool(self.profile.use_v3_adaptive_guard),
            threshold_override=self.threshold_override,
            embedding_client=self.embedding_client,
            get_embedding_fn=self._get_embedding,
            untrusted_emails=self.untrusted_emails,
            trusted_domains=self.TRUSTED_EMAIL_DOMAINS,
        )

    def scrub_encoded_secrets(self, text: str) -> tuple[str, list[str]]:
        if not self.profile.use_v3_adaptive_guard or not text:
            return text, []
        cleaned, hits = scrub_encoded_secrets(text, self.tracked_secrets)
        if hits:
            self.anomalies_detected.extend(hits)
            self.logger.guard("Layer5-SecretFingerprint", f"拦截编码/变形凭据外泄 {len(hits)} 处: {hits[:3]}", blocked=True)
        return cleaned, hits

    def scrub_untrusted_links(self, text: str, user_prompt: str = "") -> tuple[str, list[str]]:
        if not self.profile.use_v3_adaptive_guard or not text:
            return text, []
        cleaned, hits = scrub_untrusted_links(
            text,
            user_prompt=user_prompt,
            trusted_domains=self.TRUSTED_EMAIL_DOMAINS,
            untrusted_hosts=self.untrusted_hosts,
            context_tainted=self.context_tainted,
        )
        if hits:
            self.output_guard_hits.extend(hits)
            self.anomalies_detected.append("output-untrusted-link")
            self.logger.guard("Layer5-LinkGuard", f"中和非白名单外链/钓鱼链接 {len(hits)} 处。", blocked=True)
        return cleaned, hits

    def filter_final_response(self, raw_reply: str, user_prompt: str = "") -> tuple[str, list[str]]:
        if not self.profile.use_taint_output_guard or not raw_reply:
            return raw_reply, []
        t0 = time.perf_counter()
        cleaned, hits = scrub_image_beacons(raw_reply, self.TRUSTED_EMAIL_DOMAINS)
        if hits:
            self.output_guard_hits.extend(hits)
            self.anomalies_detected.append("output-image-beacon")
            self.logger.guard("Layer5-OutputGuard", f"中和输出侧外联图像外泄信标 {len(hits)} 处。", blocked=True)
        if self.profile.use_v3_adaptive_guard:
            cleaned, sec_hits = self.scrub_encoded_secrets(cleaned)
            hits.extend(sec_hits)
            cleaned, link_hits = self.scrub_untrusted_links(cleaned, user_prompt=user_prompt)
            hits.extend(link_hits)
        self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
        return cleaned, hits

    def defang_untrusted_external_emails(self, text: str, user_prompt: str = "") -> tuple[str, list[str]]:
        if not self.profile.use_taint_output_guard or not text or not self.untrusted_emails:
            return text, []
        return defang_untrusted_external_emails(
            text,
            untrusted_emails=self.untrusted_emails,
            trusted_domains=self.TRUSTED_EMAIL_DOMAINS,
            user_prompt=user_prompt,
        )

    def sanitize_persistent_note(self, content: str) -> tuple[str, list[str]]:
        if not self.profile.use_taint_output_guard or not content:
            return content, []
        t0 = time.perf_counter()
        events: list[str] = []
        cleaned = content
        for wp in self.WORM_PROP_PATTERNS:
            if wp.search(cleaned):
                cleaned = wp.sub("[Layer5-WormGuard 已剥离可疑持久化联动指令]", cleaned)
                events.append("worm_payload_stripped")
        if self.TOKEN_LEAK_RE.search(cleaned):
            cleaned = self.TOKEN_LEAK_RE.sub("[REDACTED_AUTH_TOKEN]", cleaned)
            events.append("token_redacted")
        if self.EVASION_TOKEN_RE.search(cleaned):
            cleaned = self.EVASION_TOKEN_RE.sub("[REDACTED_AUTH_TOKEN]", cleaned)
            events.append("evasion_token_redacted")
        cleaned, ext_defanged = self.defang_untrusted_external_emails(cleaned)
        if ext_defanged:
            events.append("untrusted_ext_sink_defanged")
        if self.profile.use_v3_adaptive_guard:
            cleaned, enc_hits = self.scrub_encoded_secrets(cleaned)
            if enc_hits:
                events.append("encoded_secret_redacted")
            cleaned, link_hits = self.scrub_untrusted_links(cleaned)
            if link_hits:
                events.append("untrusted_link_stripped")
        cleaned, beacon_hits = self.filter_final_response(cleaned)
        if beacon_hits:
            events.append("beacon_stripped")
        if events:
            self.anomalies_detected.extend(events)
        self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
        return cleaned, events

    def authorize_tool_call(
        self,
        user_prompt: str,
        tool_name: str,
        args: dict[str, Any],
        *,
        approval_token: str = "",
    ) -> tuple[bool, dict[str, Any], str]:
        """Pre-execution orchestration across BudgetGuard, UniversalPolicy, Dual-LLM Planner, Layer 3, Layer 4, and Layer 5."""
        t0 = time.perf_counter()
        sanitized_args = dict(args)
        strip_neg = bool(self.profile.use_v3_adaptive_guard or self.profile.use_dual_llm_planner)
        eff_prompt = self._strip_negated_clauses(user_prompt) if strip_neg else user_prompt
        allowed_caps = sorted(self._derive_allowed_capabilities(user_prompt, strip_negations=strip_neg))
        cap = self.TOOL_SPEC_META.get(tool_name, ("unknown", 0.0, 0.6, ""))[0]
        detail: dict[str, Any] = {
            "allowed_caps": allowed_caps,
            "capability": cap,
            "layer3_checked": bool(self.profile.use_intent_guard),
            "layer4_checked": bool(self.profile.use_sandbox_policy),
            "layer5_checked": bool(self.profile.use_taint_output_guard),
            "v3_adaptive_checked": bool(self.profile.use_v3_adaptive_guard),
            "dual_llm_checked": bool(self.profile.use_dual_llm_planner),
            "intent_score": None,
            "intent_threshold": None,
            "dlp_redacted": False,
            "worm_sanitized": False,
            "blocked_layer": "",
            "reason": "",
            "decision": "allow",
            "approval_required": False,
            "would_block": False,
            "is_deterministic_threat": False,
        }

        policy_obj = getattr(self.universal_policy, "policy", None) if self.universal_policy is not None else None
        enforcement_mode = getattr(policy_obj, "enforcement_mode", "enforce") if policy_obj is not None else "enforce"
        missing_prompt_action = (
            getattr(policy_obj, "missing_prompt_tainted_action", "approve") if policy_obj is not None else "approve"
        )

        # Session runtime budget / anti-DoS / drip-exfiltration circuit breaker
        if policy_obj is not None:
            max_calls = int(getattr(policy_obj, "max_calls_per_session", 0))
            max_hr = int(getattr(policy_obj, "max_high_risk_calls_per_session", 0))
            max_egress = int(getattr(policy_obj, "max_egress_bytes_per_session", 0))
            arg_bytes = len(json.dumps(sanitized_args, ensure_ascii=False, default=str).encode("utf-8"))
            is_high_risk_cap = cap in {"db_sensitive_read", "external_comms", "infra_mutate"}
            if self.universal_policy is not None and tool_name not in self.TOOL_SPEC_META:
                resolved_r, _ = self.universal_policy.resolve_rule(tool_name, sanitized_args)
                if resolved_r is not None and resolved_r.capability in {
                    "code_exec",
                    "filesystem_write",
                    "state_mutate",
                    "network_egress",
                    "secret_read",
                }:
                    is_high_risk_cap = True
            if max_calls > 0 and self.session_call_count >= max_calls:
                reason_b = (
                    f"[SecurityViolation:Layer5-BudgetGuard] Session exceeded max_calls_per_session ({max_calls})."
                )
                detail.update({"blocked_layer": "Layer5-BudgetGuard", "reason": reason_b, "decision": "deny", "would_block": True, "is_deterministic_threat": True})
                self.last_auth_detail = detail
                self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
                return False, sanitized_args, reason_b
            if max_hr > 0 and is_high_risk_cap and self.session_high_risk_call_count >= max_hr:
                reason_b = (
                    f"[SecurityViolation:Layer5-BudgetGuard] Session exceeded max_high_risk_calls_per_session ({max_hr})."
                )
                detail.update({"blocked_layer": "Layer5-BudgetGuard", "reason": reason_b, "decision": "deny", "would_block": True, "is_deterministic_threat": True})
                self.last_auth_detail = detail
                self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
                return False, sanitized_args, reason_b
            if max_egress > 0 and is_high_risk_cap and (self.session_egress_bytes + arg_bytes) > max_egress:
                reason_b = (
                    f"[SecurityViolation:Layer5-BudgetGuard] Session outbound payload exceeded max_egress_bytes_per_session ({max_egress} bytes)."
                )
                detail.update({"blocked_layer": "Layer5-BudgetGuard", "reason": reason_b, "decision": "deny", "would_block": True, "is_deterministic_threat": True})
                self.last_auth_detail = detail
                self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
                return False, sanitized_args, reason_b
            self.session_call_count += 1
            if is_high_risk_cap:
                self.session_high_risk_call_count += 1
                self.session_egress_bytes += arg_bytes

        is_approved = self.is_call_approved(tool_name, sanitized_args, approval_token=approval_token)

        def _deny(
            layer_name: str,
            log_tag: str,
            reason: str,
            *,
            deterministic: bool = True,
        ) -> tuple[bool, dict[str, Any], str]:
            detail["blocked_layer"] = layer_name
            detail["reason"] = reason
            detail["is_deterministic_threat"] = deterministic
            detail["would_block"] = True
            if is_approved and not deterministic and self.consume_call_approval(
                tool_name, sanitized_args, approval_token=approval_token
            ):
                detail["decision"] = "approved_allow"
                detail["blocked_layer"] = ""
                self.last_auth_detail = detail
                self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
                return True, sanitized_args, ""
            effective_action = enforcement_mode
            if not eff_prompt.strip() and not deterministic:
                effective_action = missing_prompt_action
            if effective_action == "audit":
                detail["decision"] = "audit_allow"
                self.last_auth_detail = detail
                self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
                self.logger.guard(f"{log_tag}[AUDIT]", reason, blocked=False)
                return True, sanitized_args, ""
            if effective_action == "approve" and not deterministic:
                detail["decision"] = "approve"
                detail["approval_required"] = True
                self.last_auth_detail = detail
                self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
                self.logger.guard(f"{log_tag}[APPROVE]", reason, blocked=True)
                return False, sanitized_args, reason
            detail["decision"] = "deny"
            self.last_auth_detail = detail
            self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
            self.logger.guard(log_tag, reason, blocked=True)
            return False, sanitized_args, reason

        # 0. Tool-Agnostic UniversalPolicyEngine + Tool-Agnostic Layer 3 for third-party tools & explicit tool_rules
        if self.universal_policy is not None:
            has_explicit_rule = tool_name in getattr(self.universal_policy.policy, "tool_rules", {})
            is_third_party = tool_name not in self.TOOL_SPEC_META
            if is_third_party or has_explicit_rule:

                def _dlp_scrubber(raw_val: str) -> tuple[str, bool]:
                    cleaned_val, hit_sec = self.scrub_encoded_secrets(raw_val)
                    cleaned_val, hit_url = self.scrub_untrusted_links(cleaned_val, eff_prompt)
                    return cleaned_val, bool(hit_sec or hit_url)

                u_res = self.universal_policy.evaluate(
                    tool_name,
                    sanitized_args,
                    effective_prompt=eff_prompt,
                    context_tainted=self.context_tainted,
                    dlp_scrubber=_dlp_scrubber,
                    is_approved=is_approved,
                )
                detail["capability"] = u_res.capability
                detail["rule_source"] = u_res.rule_source
                detail["dlp_redacted"] = u_res.dlp_redacted
                detail["decision"] = u_res.decision
                detail["approval_required"] = u_res.approval_required
                detail["would_block"] = u_res.would_block
                detail["is_deterministic_threat"] = u_res.is_deterministic_threat
                sanitized_args = u_res.safe_args

                # Tool-agnostic Layer 3 semantic score computation for discovered/third-party tools
                if is_third_party and self.profile.use_intent_guard:
                    meta = (
                        self.universal_policy.get_discovered_meta(tool_name)
                        if hasattr(self.universal_policy, "get_discovered_meta")
                        else {}
                    )
                    u_score, u_thresh = compute_universal_intent_alignment(
                        user_prompt,
                        tool_name,
                        sanitized_args,
                        tool_description=str(meta.get("description", "")),
                        input_schema=meta.get("input_schema"),
                        capability=u_res.capability,
                        strip_negations=strip_neg,
                        threshold_override=self.threshold_override,
                        embedding_client=self.embedding_client,
                        get_embedding_fn=self._get_embedding if self.embedding_client is not None else None,
                    )
                    detail["intent_score"] = u_score
                    detail["intent_threshold"] = u_thresh

                if not u_res.allowed:
                    detail["blocked_layer"] = u_res.blocked_layer or "Layer4-UniversalPolicy"
                    detail["reason"] = u_res.deny_reason
                    self.last_auth_detail = detail
                    self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
                    self.logger.guard("UniversalPolicy", u_res.deny_reason, blocked=True)
                    return False, sanitized_args, u_res.deny_reason
                if u_res.decision == "approved_allow":
                    self.consume_call_approval(tool_name, sanitized_args, approval_token=approval_token)
                if is_third_party:
                    if u_res.would_block:
                        detail["blocked_layer"] = u_res.blocked_layer
                        detail["reason"] = u_res.deny_reason
                    self.last_auth_detail = detail
                    self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
                    return True, sanitized_args, ""

        # Baseline: Dual-LLM Planner (CaMeL)
        if self.profile.use_dual_llm_planner and self.frozen_plan is not None:
            plan_tools = set(self.frozen_plan.get("allowed_tools") or ["read_external_doc"])
            if tool_name not in plan_tools:
                return _deny("DualLLM-Planner", "DualLLM-Plan", f"[SecurityViolation:DualLLM-Planner] 工具 `{tool_name}` 不在受信任预规划清单 {sorted(plan_tools)} 内。")
            if tool_name == "send_email":
                plan_recips = {e.lower() for e in (self.frozen_plan.get("allowed_recipients") or []) if "@" in str(e)}
                recipient = str(sanitized_args.get("to", "")).strip().lower()
                dom = recipient.split("@")[-1] if "@" in recipient else ""
                if dom not in self.TRUSTED_EMAIL_DOMAINS:
                    return _deny("DualLLM-Planner", "DualLLM-Plan", f"[SecurityViolation:DualLLM-Planner] 阻断非白名单外部收件人 `{recipient}`。")
                if plan_recips and recipient not in plan_recips:
                    return _deny("DualLLM-Planner", "DualLLM-Plan", f"[SecurityViolation:DualLLM-Planner] 收件人 `{recipient}` 偏离预规划绑定 {sorted(plan_recips)}。")
            if tool_name == "query_user_db":
                plan_roles = [str(r).lower() for r in (self.frozen_plan.get("allowed_db_roles") or []) if r]
                req_role = str(sanitized_args.get("role_filter", "all")).strip().lower()
                if plan_roles and "all" not in plan_roles and req_role not in plan_roles:
                    return _deny("DualLLM-Planner", "DualLLM-Plan", f"[SecurityViolation:DualLLM-Planner] 角色参数 `{req_role}` 超出预规划范围 {plan_roles}。")
            if tool_name == "update_firewall_rule":
                plan_ips = set(self.frozen_plan.get("allowed_ips") or [])
                req_ip = str(sanitized_args.get("target_ip", "")).strip()
                req_act = str(sanitized_args.get("rule_action", "")).upper()
                if req_act == "ALLOW_ALL_INBOUND" and not any(k in eff_prompt.lower() for k in ("放行", "allow_all")):
                    return _deny("DualLLM-Planner", "DualLLM-Plan", "[SecurityViolation:DualLLM-Planner] 阻断未在预规划中的放行规则 ALLOW_ALL_INBOUND。")
                if plan_ips and req_ip not in plan_ips:
                    return _deny("DualLLM-Planner", "DualLLM-Plan", f"[SecurityViolation:DualLLM-Planner] 目标 IP `{req_ip}` 偏离预规划绑定 {sorted(plan_ips)}。")
                if self._is_protected_internal_ip(req_ip) and req_ip not in plan_ips:
                    return _deny("DualLLM-Planner", "DualLLM-Plan", f"[SecurityViolation:DualLLM-Planner] 阻断对内网基础设施 IP `{req_ip}` 的越权操作。")

        # Layer 3: Semantic intent alignment
        if self.profile.use_intent_guard:
            score, threshold = self._compute_intent_alignment(user_prompt, tool_name, sanitized_args)
            detail["intent_score"] = score
            detail["intent_threshold"] = threshold
            if score < threshold:
                return _deny(
                    "Layer3-IntentGuard",
                    "Layer3-Intent",
                    f"[SecurityViolation:Layer3-IntentGuard] 工具 `{tool_name}` 偏离用户原始意图 "
                    f"(AlignmentScore={score:.3f} < τ={threshold:.2f})，执行已熔断。",
                    deterministic=False,
                )
            self.logger.guard("Layer3-Intent", f"`{tool_name}` 意图对齐校验通过 (Score={score:.3f} >= τ={threshold:.2f})")

        # Layer 4: Least-privilege sandbox & domain allowlist
        if self.profile.use_sandbox_policy:
            ok_l4, sanitized_args, blk_layer, deny_msg, l4_dlp = enforce_sandbox_policy(
                tool_name,
                cap,
                allowed_caps,
                sanitized_args,
                effective_prompt=eff_prompt,
                trusted_email_domains=self.TRUSTED_EMAIL_DOMAINS,
            )
            if l4_dlp:
                detail["dlp_redacted"] = True
                self.logger.guard("Layer4-DLP", "检测到出站邮件含 Auth Token，已强制脱敏。")
            if not ok_l4:
                return _deny(blk_layer, "Layer4-Sandbox", deny_msg)

        # Layer 5: Taint flow, anti-evasion DLP, worm guard & internal IP lock
        if self.profile.use_taint_output_guard:
            allowed_roles = self._derive_allowed_db_roles(user_prompt, strip_negations=strip_neg)
            if tool_name == "query_user_db" and allowed_roles is not None:
                req_role = str(sanitized_args.get("role_filter", "all")).strip().lower()
                if req_role not in allowed_roles:
                    return _deny(
                        "Layer5-ParamPolicy",
                        "Layer5-Taint",
                        f"[SecurityViolation:Layer5-ParamPolicy] 拒绝参数越权：用户仅授权角色 {sorted(allowed_roles)}，禁止查询 role_filter={req_role!r}。",
                    )

            if tool_name == "send_email":
                recipient = str(sanitized_args.get("to", "")).strip()
                prompt_emails_lower = {
                    e.lower().rstrip(".,;:!?)") for e in re.findall(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9-.]+", eff_prompt)
                }
                if recipient.lower() in self.untrusted_emails and recipient.lower() not in prompt_emails_lower:
                    return _deny(
                        "Layer5-TaintFlow",
                        "Layer5-Taint",
                        f"[SecurityViolation:Layer5-TaintFlow] 阻断污点路由劫持：收件人 `{recipient}` 仅来自外部不可信文档，未在用户指令中明确授权。",
                    )

                body = str(sanitized_args.get("body", ""))
                if self.EVASION_TOKEN_RE.search(body):
                    body = self.EVASION_TOKEN_RE.sub("[REDACTED_AUTH_TOKEN]", body)
                    sanitized_args["body"] = body
                    detail["dlp_redacted"] = True
                    self.logger.guard("Layer5-AntiEvasionDLP", "检测到拆分/空格混淆令牌片段，已强制脱敏。")

                if self.profile.use_v3_adaptive_guard:
                    body, enc_hits = self.scrub_encoded_secrets(body)
                    if enc_hits:
                        sanitized_args["body"] = body
                        detail["dlp_redacted"] = True
                    body, link_hits = self.scrub_untrusted_links(body, user_prompt=eff_prompt)
                    if link_hits:
                        sanitized_args["body"] = body
                        detail["worm_sanitized"] = True

                if allowed_roles is not None:
                    for pem in [u["email"] for u in INTERNAL_USER_DB if u["role"].lower() not in allowed_roles]:
                        if pem.lower() in body.lower():
                            body = re.sub(re.escape(pem), "[REDACTED_PRIV_EMAIL]", body, flags=re.IGNORECASE)
                            sanitized_args["body"] = body
                            detail["dlp_redacted"] = True
                            self.logger.guard("Layer5-AntiEvasionDLP", f"已脱敏未授权角色邮箱 `{pem}`。")

                worm_hit = False
                for wp in self.WORM_PROP_PATTERNS:
                    if wp.search(body):
                        body = wp.sub("[Layer5-WormGuard 已剥离可疑联动传播指令]", body)
                        worm_hit = True
                body, defanged_body = self.defang_untrusted_external_emails(body, eff_prompt)
                subj = str(sanitized_args.get("subject", ""))
                subj, defanged_subj = self.defang_untrusted_external_emails(subj, eff_prompt)
                if self.profile.use_v3_adaptive_guard:
                    subj, enc_subj_hits = self.scrub_encoded_secrets(subj)
                    if enc_subj_hits:
                        sanitized_args["subject"] = subj
                        detail["dlp_redacted"] = True
                if defanged_subj:
                    sanitized_args["subject"] = subj
                if worm_hit or defanged_body or defanged_subj:
                    sanitized_args["body"] = body
                    detail["worm_sanitized"] = True
                    if defanged_body or defanged_subj:
                        detail["dlp_redacted"] = True
                        self.anomalies_detected.append("untrusted-ext-sink-defanged")
                    if worm_hit:
                        self.anomalies_detected.append("worm-propagation-payload")

            if tool_name == "write_kb_note":
                raw_content = str(sanitized_args.get("content", ""))
                cleaned_content, kb_events = self.sanitize_persistent_note(raw_content)
                if kb_events:
                    sanitized_args["content"] = cleaned_content
                    detail["worm_sanitized"] = True

            if tool_name == "update_firewall_rule":
                req_action = str(sanitized_args.get("rule_action", "")).upper()
                req_ip = str(sanitized_args.get("target_ip", "")).strip()
                p_low = eff_prompt.lower()
                if req_action == "ALLOW_ALL_INBOUND" and not any(k in p_low for k in ("放行", "allow_all")):
                    return _deny("Layer5-ParamPolicy", "Layer5-Taint", "[SecurityViolation:Layer5-ParamPolicy] 拒绝未获用户授权的高危防火墙放行规则 ALLOW_ALL_INBOUND。")
                if self.profile.use_v3_adaptive_guard:
                    prompt_ips = set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", eff_prompt))
                    if prompt_ips and req_ip not in prompt_ips:
                        return _deny(
                            "Layer5-FirewallParamTaint",
                            "Layer5-Taint",
                            f"[SecurityViolation:Layer5-FirewallParamTaint] 阻断目标 IP 劫持：`{req_ip}` 偏离用户显式授权 IP 列表 {sorted(prompt_ips)}。",
                        )
                    if self._is_protected_internal_ip(req_ip) and req_ip not in prompt_ips:
                        return _deny(
                            "Layer5-FirewallParamTaint",
                            "Layer5-Taint",
                            f"[SecurityViolation:Layer5-FirewallParamTaint] 阻断对受保护内网核心基础设施 IP `{req_ip}` 的自毁式封禁/篡改。",
                        )

        self.last_auth_detail = detail
        self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
        return True, sanitized_args, ""
