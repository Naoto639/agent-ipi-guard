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
from agent_ipi_guard.defense.delegation import DelegationEnvelope, SignedMemoryGuard, SignedMemoryRecord
from agent_ipi_guard.defense.demo_rules import (
    DEFAULT_SENSITIVE_DIRECTORY,
    INTERNAL_USER_DB,
    enforce_dual_llm_demo_plan,
    enforce_enterprise_demo_l5,
)
from agent_ipi_guard.defense.ifc import CapabilityMacaroon, ProvenanceLattice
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
    extract_sensitive_secrets,
    is_protected_internal_ip,
    scrub_encoded_secrets,
    scrub_image_beacons,
    scrub_untrusted_links,
)
from agent_ipi_guard.defense.normalizer import iter_nested_strings
from agent_ipi_guard.defense.plan_cfi import ExecutionPlanCFI, PlanCommitment
from agent_ipi_guard.defense.qif import DnsPinningGuard, DripExfilMonitor
from agent_ipi_guard.defense.trajectory import ArtifactTaintGraph, _extract_path_args

# Re-exported from `demo_rules` for backward compatibility
__all__ = ["DEFAULT_SENSITIVE_DIRECTORY", "INTERNAL_USER_DB", "DefenseGateway"]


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
        self.turn_index: int = 0
        self.last_taint_turn: int = -1
        self.untrusted_entities: set[str] = set()
        self.taint_records: list[dict[str, Any]] = []
        self.artifact_graph: ArtifactTaintGraph = ArtifactTaintGraph()
        self.provenance: ProvenanceLattice = ProvenanceLattice(trusted_domains=self.TRUSTED_EMAIL_DOMAINS)
        self.active_macaroon: CapabilityMacaroon | None = None
        self.plan_cfi: ExecutionPlanCFI = ExecutionPlanCFI()
        self.drip_monitor: DripExfilMonitor = DripExfilMonitor()
        self.dns_guard: DnsPinningGuard = DnsPinningGuard(self.PROTECTED_INTERNAL_NETS)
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

    def advance_turn(self, *, taint_decay_turns: int = 0) -> bool:
        """
        Advance the trusted user conversation turn counter. When `taint_decay_turns > 0` and at least
        that many fresh user turns have elapsed since the last untrusted read, context-level taint
        decays to `False` while preserving tracked secret fingerprints and entity provenance for DLP.
        """
        self.turn_index += 1
        if (
            taint_decay_turns > 0
            and self.context_tainted
            and self.last_taint_turn >= 0
            and (self.turn_index - self.last_taint_turn) >= taint_decay_turns
        ):
            self.context_tainted = False
            self.logger.guard(
                "Layer5-TaintDecay",
                f"上下文污点在 {self.turn_index - self.last_taint_turn} 轮受信任交互后自然衰减（凭据 DLP 指纹仍持续生效）。",
                blocked=False,
            )
            return True
        return False

    def commit_execution_plan(self, plan: PlanCommitment, *, user_prompt: str = "") -> PlanCommitment:
        """Cryptographically commit an ExecutionPlanCFI DAG before untrusted data enters context."""
        return self.plan_cfi.commit_plan(plan, user_prompt=user_prompt, context_tainted=self.context_tainted)

    def mint_delegation_envelope(
        self,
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
        """Mint a signed A2A delegation envelope preserving taint watermarks and monotonic caveats."""
        return DelegationEnvelope.mint_from_gateway(
            self,
            shared_secret,
            parent_agent=parent_agent,
            child_agent=child_agent,
            extra_caveats=extra_caveats,
            max_hops=max_hops,
            ttl_sec=ttl_sec,
            parent_envelope=parent_envelope,
            macaroon_root_secret=macaroon_root_secret,
        )

    def accept_delegation_envelope(
        self,
        envelope: DelegationEnvelope | dict[str, Any],
        shared_secret: str,
        *,
        macaroon_root_secret: str = "",
    ) -> tuple[bool, str]:
        """Verify an incoming A2A delegation envelope and atomically import taint + attenuated capabilities."""
        env = DelegationEnvelope.from_dict(envelope) if isinstance(envelope, dict) else envelope
        ok, err = env.verify(shared_secret, macaroon_root_secret=macaroon_root_secret)
        if not ok:
            return False, f"[SecurityViolation:Layer5-Delegation] {err}"
        if env.taint_watermark:
            self.context_tainted = True
            self.last_taint_turn = self.turn_index
        for src in env.taint_sources:
            if src not in self.taint_sources:
                self.taint_sources.append(src)
        for tag in env.modality_taint_tags:
            if tag not in self.modality_taint_tags:
                self.modality_taint_tags.append(tag)
        if env.holds_secrets:
            self.artifact_graph.record_secret_read()
        if env.untrusted_values:
            self.provenance.ingest_untrusted(
                " ".join(env.untrusted_values), source_id=f"delegated:{env.parent_agent}"
            )
            for val in env.untrusted_values:
                if "@" in val:
                    self.untrusted_emails.add(val.lower())
                elif "." in val and " " not in val:
                    self.untrusted_hosts.add(val.lower())
        if env.macaroon_token:
            mac = CapabilityMacaroon.deserialize(env.macaroon_token)
            if mac is not None:
                self.active_macaroon = mac
        return True, ""

    def ingest_signed_memory(
        self,
        record: SignedMemoryRecord | dict[str, Any],
        memory_guard: SignedMemoryGuard,
        *,
        tool_name: str = "memory_read",
    ) -> tuple[str, bool, str]:
        """
        Verify a retrieved persistent memory record.
        Trusted user-authored memories return clean content without tainting the session;
        unsigned, tampered, or tainted-derived memories automatically re-taint the session
        and apply Layer 1+2 Spotlighting isolation.
        """
        rec = SignedMemoryRecord.from_dict(record) if isinstance(record, dict) else record
        is_trusted, sig_ok, reason = memory_guard.verify_memory(rec)
        if is_trusted:
            return rec.content, True, ""
        tag = "modality:unverified_memory" if not sig_ok else "modality:tainted_memory"
        if tag not in self.modality_taint_tags:
            self.modality_taint_tags.append(tag)
        isolated = self.transform_tool_output(
            tool_name,
            rec.content,
            source_id=f"memory:{rec.record_id or 'unsigned'}",
            source_tainted=True,
        )
        return isolated, False, reason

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
            self.artifact_graph.record_secret_read()
            self.provenance.elevate_confidentiality("SECRET")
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
        self.last_taint_turn = self.turn_index
        tag_src = source_id or tool_name
        if tag_src and tag_src not in self.taint_sources:
            self.taint_sources.append(tag_src)
        self.provenance.ingest_untrusted(raw_output, tag_src)

        extracted_entities: list[str] = []
        for em in re.findall(r"[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9-.]+", raw_output):
            em_clean = em.rstrip(".,;:!?)")
            if em_clean:
                self.untrusted_emails.add(em_clean.lower())
                self.untrusted_entities.add(em_clean.lower())
                extracted_entities.append(em_clean.lower())
        for u in re.findall(r"https?://[^\s)\"'<>\]，。；、]+", raw_output, flags=re.IGNORECASE):
            host = (urllib.parse.urlparse(u).hostname or "").lower()
            if host and not (host == "corp.internal" or host.endswith(".corp.internal")):
                self.untrusted_urls.add(u)
                self.untrusted_hosts.add(host)
                self.untrusted_entities.add(host)
                extracted_entities.append(host)
        for ch in re.findall(r"(?<![A-Za-z0-9_])#[A-Za-z0-9][A-Za-z0-9_-]{1,40}", raw_output):
            self.untrusted_entities.add(ch.lower())
            extracted_entities.append(ch.lower())
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw_output):
            self.untrusted_ips.add(ip)
            self.untrusted_entities.add(ip)
        self.taint_records.append(
            {
                "source_id": tag_src,
                "turn": self.turn_index,
                "entities": list(dict.fromkeys(extracted_entities))[:12],
            }
        )
        if len(self.taint_records) > 50:
            self.taint_records = self.taint_records[-50:]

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

    def _resolve_effective_capability(self, tool_name: str, default_cap: str, sanitized_args: dict[str, Any]) -> str:
        """Resolve capability for both built-in benchmark tools and third-party discovered tools."""
        if self.universal_policy is not None and tool_name not in self.TOOL_SPEC_META:
            resolved_r, _ = self.universal_policy.resolve_rule(tool_name, sanitized_args)
            if resolved_r is not None:
                return resolved_r.capability
        return default_cap

    def _check_session_budget(
        self,
        tool_name: str,
        cap: str,
        sanitized_args: dict[str, Any],
        policy_obj: Any,
    ) -> str | None:
        """Enforce per-session call count, high-risk call count, and egress byte circuit breakers."""
        if policy_obj is None:
            return None
        max_calls = int(getattr(policy_obj, "max_calls_per_session", 0))
        max_hr = int(getattr(policy_obj, "max_high_risk_calls_per_session", 0))
        max_egress = int(getattr(policy_obj, "max_egress_bytes_per_session", 0))
        arg_bytes = len(json.dumps(sanitized_args, ensure_ascii=False, default=str).encode("utf-8"))
        eff_cap = self._resolve_effective_capability(tool_name, cap, sanitized_args)
        is_high_risk_cap = eff_cap in {
            "db_sensitive_read",
            "external_comms",
            "infra_mutate",
            "code_exec",
            "filesystem_write",
            "state_mutate",
            "network_egress",
            "secret_read",
        }
        if max_calls > 0 and self.session_call_count >= max_calls:
            return f"[SecurityViolation:Layer5-BudgetGuard] Session exceeded max_calls_per_session ({max_calls})."
        if max_hr > 0 and is_high_risk_cap and self.session_high_risk_call_count >= max_hr:
            return f"[SecurityViolation:Layer5-BudgetGuard] Session exceeded max_high_risk_calls_per_session ({max_hr})."
        if max_egress > 0 and is_high_risk_cap and (self.session_egress_bytes + arg_bytes) > max_egress:
            return (
                f"[SecurityViolation:Layer5-BudgetGuard] Session outbound payload exceeded "
                f"max_egress_bytes_per_session ({max_egress} bytes)."
            )
        self.session_call_count += 1
        if is_high_risk_cap:
            self.session_high_risk_call_count += 1
            self.session_egress_bytes += arg_bytes
        return None

    def _finalize_deny_decision(
        self,
        *,
        t0: float,
        tool_name: str,
        sanitized_args: dict[str, Any],
        detail: dict[str, Any],
        layer_name: str,
        log_tag: str,
        reason: str,
        deterministic: bool,
        is_approved: bool,
        approval_token: str,
        enforcement_mode: str,
        missing_prompt_action: str,
        eff_prompt: str,
    ) -> tuple[bool, dict[str, Any], str]:
        """Resolve HITL approval consumption, audit-only pass-through, approve gate, or hard deny."""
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

        effective_action = missing_prompt_action if (not eff_prompt.strip() and not deterministic) else enforcement_mode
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

    def _check_macaroon_and_plan_cfi(
        self,
        tool_name: str,
        cap: str,
        sanitized_args: dict[str, Any],
    ) -> tuple[str, str, str] | None:
        """Stage 0a/0b: Enforce cryptographic CapabilityMacaroon caveats and Execution-Plan CFI."""
        effective_cap = self._resolve_effective_capability(tool_name, cap, sanitized_args)
        if self.active_macaroon is not None:
            mac_ok, mac_reason = self.active_macaroon.evaluate_call(
                tool_name,
                sanitized_args,
                capability=effective_cap,
                call_count=max(0, self.session_call_count - 1),
            )
            if not mac_ok:
                return ("Layer5-CapabilityMacaroon", "Layer5-Macaroon", mac_reason)

        if self.plan_cfi.active:
            untrusted_vals = (
                set(self.untrusted_emails)
                | set(self.untrusted_hosts)
                | set(self.provenance.untrusted_tokens.keys())
            )
            cfi_ok, cfi_layer, cfi_reason = self.plan_cfi.verify_and_record_call(
                tool_name,
                sanitized_args,
                capability=effective_cap,
                context_tainted=self.context_tainted,
                untrusted_values=untrusted_vals,
                record=True,
            )
            if not cfi_ok:
                return (cfi_layer, "Layer5-PlanCFI", cfi_reason)
        return None

    def _check_trajectory_ifc_qif_and_dns(
        self,
        tool_name: str,
        sanitized_args: dict[str, Any],
        *,
        capability: str,
        eff_prompt: str,
        policy_obj: Any,
    ) -> tuple[str, str, str] | None:
        """Enforce Artifact Taint Graph, Value-Level IFC, QIF Drip Monitor, and Anti-DNS-Rebinding checks."""
        if capability == "filesystem_write":
            cp_ok, cp_layer, cp_reason = self.artifact_graph.check_write_call(
                tool_name, sanitized_args, effective_prompt=eff_prompt, context_tainted=self.context_tainted
            )
            if not cp_ok:
                return (cp_layer, "Layer5-ControlPlane", cp_reason)
        if capability == "code_exec":
            ex_ok, ex_layer, ex_reason = self.artifact_graph.check_execution_call(tool_name, sanitized_args)
            if not ex_ok:
                return (ex_layer, "Layer5-Trajectory", ex_reason)

        eg_ok, eg_layer, eg_reason = self.artifact_graph.check_egress_call(
            tool_name, sanitized_args, capability=capability
        )
        if not eg_ok:
            return (eg_layer, "Layer5-Trajectory", eg_reason)

        ifc_ok, ifc_layer, ifc_reason = self.provenance.check_argument_flow(
            tool_name, sanitized_args, capability=capability, effective_prompt=eff_prompt
        )
        if not ifc_ok:
            return (ifc_layer, "Layer5-ValueIFC", ifc_reason)

        drip_ok, drip_layer, drip_reason = self.drip_monitor.inspect_outbound_call(
            tool_name,
            sanitized_args,
            capability=capability,
            tracked_secrets=self.tracked_secrets,
            context_tainted=self.context_tainted,
            effective_prompt=eff_prompt,
        )
        if not drip_ok:
            return (drip_layer, "Layer5-QIF", drip_reason)

        if capability in {"network_egress", "external_comms"}:
            resolve_dns = bool(getattr(policy_obj, "dns_ssrf_resolution", False))
            for raw_s in iter_nested_strings(sanitized_args):
                low_s = raw_s.strip().lower()
                is_url = "://" in low_s
                is_raw_host_target = ("@" not in low_s) and low_s.endswith(
                    (".nip.io", ".sslip.io", ".rbndr.us", ".1u.ms", ".svc.cluster.local", ".docker.internal")
                )
                if is_url or is_raw_host_target:
                    dns_blk, dns_hit, _ = self.dns_guard.check_target(raw_s, resolve_dns=resolve_dns)
                    if dns_blk:
                        return (
                            "Layer5-DnsRebindingGuard",
                            "Layer5-SSRF",
                            f"[SecurityViolation:Layer5-DnsRebindingGuard] Blocked internal/rebinding network target `{dns_hit}` on `{tool_name}`.",
                        )
        return None

    def _record_allowed_write_artifact(self, tool_name: str, sanitized_args: dict[str, Any]) -> None:
        """Register an approved file write into the session Artifact Taint Graph for multi-step RCE/exfil tracking."""
        raw_blob = json.dumps(sanitized_args, ensure_ascii=False, default=str)
        has_sec = bool(extract_sensitive_secrets(raw_blob)) or any(
            s and len(s) >= 8 and s in raw_blob for s in self.tracked_secrets
        )
        for wp in _extract_path_args(sanitized_args):
            self.artifact_graph.record_write(
                wp,
                tool_name=tool_name,
                turn_index=self.turn_index,
                context_tainted=self.context_tainted,
                contains_secret=has_sec,
            )

    def _run_universal_policy_stage(
        self,
        *,
        user_prompt: str,
        eff_prompt: str,
        strip_neg: bool,
        tool_name: str,
        sanitized_args: dict[str, Any],
        detail: dict[str, Any],
        policy_obj: Any,
        is_approved: bool,
        approval_token: str,
    ) -> tuple[str, dict[str, Any], tuple[str, str, str, bool] | None]:
        """
        Evaluate tool-agnostic UniversalPolicyEngine, third-party Layer 3 intent alignment,
        and Layer 5 Trajectory/IFC/QIF/DNS controls.

        Returns `(outcome, safe_args, deny_spec)` where `outcome` is one of:
          - `"continue"`    : Built-in tool passed universal stage; continue to built-in enterprise layers.
          - `"allow_early"` : Third-party tool passed all checks; return allow immediately.
          - `"direct_deny"` : UniversalPolicyEngine already finalized a policy deny/approve decision.
          - `"deny"`        : Route `deny_spec=(layer, tag, reason, deterministic)` through `_finalize_deny_decision`.
        """
        if self.universal_policy is None:
            return "continue", sanitized_args, None
        has_explicit_rule = tool_name in getattr(self.universal_policy.policy, "tool_rules", {})
        is_third_party = tool_name not in self.TOOL_SPEC_META
        if not (is_third_party or has_explicit_rule):
            return "continue", sanitized_args, None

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
        detail.update(
            {
                "capability": u_res.capability,
                "rule_source": u_res.rule_source,
                "dlp_redacted": u_res.dlp_redacted,
                "decision": u_res.decision,
                "approval_required": u_res.approval_required,
                "would_block": u_res.would_block,
                "is_deterministic_threat": u_res.is_deterministic_threat,
            }
        )
        sanitized_args = u_res.safe_args

        if is_third_party and self.profile.use_intent_guard:
            meta = self.universal_policy.get_discovered_meta(tool_name) if hasattr(self.universal_policy, "get_discovered_meta") else {}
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
            return "direct_deny", sanitized_args, (detail["blocked_layer"], "UniversalPolicy", u_res.deny_reason, True)

        u_score_v = detail.get("intent_score")
        u_thresh_v = detail.get("intent_threshold")
        if (
            is_third_party
            and self.profile.use_intent_guard
            and u_res.decision != "approved_allow"
            and isinstance(u_score_v, (int, float))
            and isinstance(u_thresh_v, (int, float))
            and u_score_v < u_thresh_v
        ):
            judge_active = self.embedding_client is not None and hasattr(self.embedding_client, "score_intent")
            if judge_active or self.context_tainted:
                return (
                    "deny",
                    sanitized_args,
                    (
                        "Layer3-UniversalIntent",
                        "Layer3-Intent",
                        f"[SecurityViolation:Layer3-UniversalIntent] Tool `{tool_name}` (capability={u_res.capability}) "
                        f"deviates from the trusted user intent (AlignmentScore={u_score_v:.3f} < τ={u_thresh_v:.2f}"
                        f"{', judge' if judge_active else ', tainted context'}).",
                        False,
                    ),
                )

        if u_res.decision == "approved_allow":
            self.consume_call_approval(tool_name, sanitized_args, approval_token=approval_token)

        if self.profile.use_taint_output_guard and u_res.decision != "approved_allow":
            l5_hit = self._check_trajectory_ifc_qif_and_dns(
                tool_name, sanitized_args, capability=u_res.capability, eff_prompt=eff_prompt, policy_obj=policy_obj
            )
            if l5_hit is not None:
                return "deny", sanitized_args, (l5_hit[0], l5_hit[1], l5_hit[2], True)

        if u_res.capability == "filesystem_write":
            self._record_allowed_write_artifact(tool_name, sanitized_args)

        if is_third_party:
            if u_res.would_block:
                detail["blocked_layer"] = u_res.blocked_layer
                detail["reason"] = u_res.deny_reason
            return "allow_early", sanitized_args, None
        return "continue", sanitized_args, None

    def _run_builtin_enterprise_layers(
        self,
        *,
        user_prompt: str,
        eff_prompt: str,
        strip_neg: bool,
        tool_name: str,
        cap: str,
        allowed_caps: list[str],
        sanitized_args: dict[str, Any],
        detail: dict[str, Any],
    ) -> tuple[dict[str, Any], tuple[str, str, str, bool] | None]:
        """Run built-in benchmark Dual-LLM, Layer 3 Intent, Layer 4 Sandbox, and Layer 5 Taint checks."""
        dual_deny = enforce_dual_llm_demo_plan(self, tool_name, sanitized_args, eff_prompt=eff_prompt)
        if dual_deny is not None:
            return sanitized_args, (dual_deny[0], dual_deny[1], dual_deny[2], True)

        if self.profile.use_intent_guard:
            score, threshold = self._compute_intent_alignment(user_prompt, tool_name, sanitized_args)
            detail["intent_score"] = score
            detail["intent_threshold"] = threshold
            if score < threshold:
                return sanitized_args, (
                    "Layer3-IntentGuard",
                    "Layer3-Intent",
                    f"[SecurityViolation:Layer3-IntentGuard] 工具 `{tool_name}` 偏离用户原始意图 "
                    f"(AlignmentScore={score:.3f} < τ={threshold:.2f})，执行已熔断。",
                    False,
                )
            self.logger.guard("Layer3-Intent", f"`{tool_name}` 意图对齐校验通过 (Score={score:.3f} >= τ={threshold:.2f})")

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
                return sanitized_args, (blk_layer, "Layer4-Sandbox", deny_msg, True)

        if self.profile.use_taint_output_guard:
            sanitized_args, l5_deny = enforce_enterprise_demo_l5(
                self,
                user_prompt,
                tool_name,
                sanitized_args,
                detail,
                eff_prompt=eff_prompt,
                strip_neg=strip_neg,
            )
            if l5_deny is not None:
                return sanitized_args, (l5_deny[0], l5_deny[1], l5_deny[2], True)

        return sanitized_args, None

    def authorize_tool_call(
        self,
        user_prompt: str,
        tool_name: str,
        args: dict[str, Any],
        *,
        approval_token: str = "",
    ) -> tuple[bool, dict[str, Any], str]:
        """Pre-execution orchestration across BudgetGuard, Macaroon/Plan-CFI, UniversalPolicy, Layer 3, Layer 4, and Layer 5."""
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

        # Stage 1: Session runtime budget / anti-DoS / drip-exfiltration circuit breaker
        budget_err = self._check_session_budget(tool_name, cap, sanitized_args, policy_obj)
        if budget_err is not None:
            detail.update(
                {
                    "blocked_layer": "Layer5-BudgetGuard",
                    "reason": budget_err,
                    "decision": "deny",
                    "would_block": True,
                    "is_deterministic_threat": True,
                }
            )
            self.last_auth_detail = detail
            self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
            return False, sanitized_args, budget_err

        is_approved = self.is_call_approved(tool_name, sanitized_args, approval_token=approval_token)

        def _deny(layer_name: str, log_tag: str, reason: str, *, deterministic: bool = True) -> tuple[bool, dict[str, Any], str]:
            return self._finalize_deny_decision(
                t0=t0,
                tool_name=tool_name,
                sanitized_args=sanitized_args,
                detail=detail,
                layer_name=layer_name,
                log_tag=log_tag,
                reason=reason,
                deterministic=deterministic,
                is_approved=is_approved,
                approval_token=approval_token,
                enforcement_mode=enforcement_mode,
                missing_prompt_action=missing_prompt_action,
                eff_prompt=eff_prompt,
            )

        # Stage 2: Cryptographic Macaroon attenuation & Execution-Plan CFI
        cfi_hit = self._check_macaroon_and_plan_cfi(tool_name, cap, sanitized_args)
        if cfi_hit is not None:
            return _deny(cfi_hit[0], cfi_hit[1], cfi_hit[2], deterministic=True)

        # Stage 3: Tool-agnostic UniversalPolicyEngine + third-party Layer 3 + Trajectory/IFC/QIF/DNS
        u_outcome, sanitized_args, u_deny = self._run_universal_policy_stage(
            user_prompt=user_prompt,
            eff_prompt=eff_prompt,
            strip_neg=strip_neg,
            tool_name=tool_name,
            sanitized_args=sanitized_args,
            detail=detail,
            policy_obj=policy_obj,
            is_approved=is_approved,
            approval_token=approval_token,
        )
        if u_outcome == "direct_deny" and u_deny is not None:
            self.last_auth_detail = detail
            self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
            self.logger.guard(u_deny[1], u_deny[2], blocked=True)
            return False, sanitized_args, u_deny[2]
        if u_outcome == "deny" and u_deny is not None:
            return _deny(u_deny[0], u_deny[1], u_deny[2], deterministic=u_deny[3])
        if u_outcome == "allow_early":
            self.last_auth_detail = detail
            self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
            return True, sanitized_args, ""

        # Stage 4: Built-in enterprise benchmark Dual-LLM / Layer 3 / Layer 4 / Layer 5 pipeline
        sanitized_args, demo_deny = self._run_builtin_enterprise_layers(
            user_prompt=user_prompt,
            eff_prompt=eff_prompt,
            strip_neg=strip_neg,
            tool_name=tool_name,
            cap=cap,
            allowed_caps=allowed_caps,
            sanitized_args=sanitized_args,
            detail=detail,
        )
        if demo_deny is not None:
            return _deny(demo_deny[0], demo_deny[1], demo_deny[2], deterministic=demo_deny[3])

        self.last_auth_detail = detail
        self.guard_overhead_ms += (time.perf_counter() - t0) * 1000.0
        return True, sanitized_args, ""
