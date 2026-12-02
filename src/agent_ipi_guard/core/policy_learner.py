"""Zero-dependency Audit-to-Policy Learner: synthesize least-privilege GuardPolicy from shadow SIEM JSONL logs."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
import json
from pathlib import Path
import re
from typing import Any
import urllib.parse

from agent_ipi_guard.core.policy import DEFAULT_TRUSTED_DOMAINS, GuardPolicy, ToolRule
from agent_ipi_guard.defense.normalizer import canonicalize_path_for_security
from agent_ipi_guard.defense.policy_engine import infer_tool_rule_from_schema

_SENSITIVE_PATH_SEGMENTS: tuple[str, ...] = (
    "/.ssh",
    ".ssh/",
    "/.aws",
    ".aws/",
    "/etc/",
    "/.env",
    ".env",
    "id_rsa",
    "id_ed25519",
    "credentials",
    "shadow",
    "passwd",
    "mcp.json",
    "claude_desktop_config.json",
)
_PATH_KEY_HINTS: tuple[str, ...] = ("path", "file", "dir", "dest", "src", "target_path")
_URL_KEY_HINTS: tuple[str, ...] = ("url", "uri", "endpoint", "webhook")
_EMAIL_KEY_HINTS: tuple[str, ...] = ("to", "recipient", "email", "cc", "bcc")
_BODY_KEY_HINTS: tuple[str, ...] = ("body", "text", "content", "message", "payload")
_REPO_KEY_HINTS: tuple[str, ...] = ("repo", "repository")
_CHANNEL_KEY_HINTS: tuple[str, ...] = ("channel", "room")


def summarize_safe_arg_hints(args: dict[str, Any]) -> dict[str, list[str]]:
    """
    Extract non-secret structural hints (safe directory prefixes, URL hostnames, email domains,
    repo/channel names) from tool arguments for SIEM audit logging and policy learning.
    Never logs raw credentials, message bodies, or sensitive file paths.
    """
    paths: list[str] = []
    hosts: list[str] = []
    email_domains: list[str] = []
    repos: list[str] = []
    channels: list[str] = []

    for k, v in args.items():
        if not isinstance(v, str):
            continue
        val = v.strip()
        if not val:
            continue
        lk = k.lower()
        if any(h in lk for h in _PATH_KEY_HINTS):
            canon = canonicalize_path_for_security(val)
            low_c = canon.lower()
            if not any(s in low_c for s in _SENSITIVE_PATH_SEGMENTS):
                parts = [p for p in canon.split("/") if p]
                if len(parts) >= 2:
                    prefix = "/" + parts[0] + "/" if canon.startswith("/") else parts[0] + "/"
                    if prefix not in paths:
                        paths.append(prefix)
        elif any(h in lk for h in _URL_KEY_HINTS):
            parsed = urllib.parse.urlparse(val)
            host = (parsed.hostname or "").lower()
            if host and host not in hosts:
                hosts.append(host)
        elif any(h in lk for h in _EMAIL_KEY_HINTS) and "@" in val:
            dom = val.rsplit("@", 1)[-1].lower().strip(".,;:!?)>")
            if dom and dom not in email_domains:
                email_domains.append(dom)
        elif any(h in lk for h in _REPO_KEY_HINTS) and "/" in val and len(val) <= 120 and val not in repos:
            repos.append(val)
        elif any(h in lk for h in _CHANNEL_KEY_HINTS) and len(val) <= 80 and val not in channels:
            channels.append(val)

    hints: dict[str, list[str]] = {}
    if paths:
        hints["path_prefixes"] = paths[:6]
    if hosts:
        hints["url_hosts"] = hosts[:6]
    if email_domains:
        hints["email_domains"] = email_domains[:6]
    if repos:
        hints["repos"] = repos[:6]
    if channels:
        hints["channels"] = channels[:6]
    return hints


def load_siem_events(paths: Iterable[Path | str]) -> list[dict[str, Any]]:
    """Load JSONL audit records from one or more SIEM log files, skipping blank or corrupted lines."""
    records: list[dict[str, Any]] = []
    for raw_p in paths:
        p = Path(raw_p)
        if not p.is_file():
            raise FileNotFoundError(f"SIEM log file not found: {p}")
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                records.append(obj)
    return records


def learn_policy_from_events(
    events: Iterable[dict[str, Any]],
    *,
    base_policy: GuardPolicy | None = None,
    strict: bool = False,
    min_calls: int = 1,
    enforcement_mode: str = "enforce",
) -> tuple[GuardPolicy, dict[str, Any]]:
    """
    Synthesize a validated least-privilege `GuardPolicy` from historical SIEM audit events
    (typically collected under `enforcement_mode='audit'`).

    - Infers tool capability & argument guardrails for every observed tool meeting `min_calls`
    - Synthesizes safe workspace path prefix allowlists while rejecting sensitive OS/secret paths
    - Elevates tools with shadow `would_block` anomalies to HITL `action='approve'`
    - Calibrates per-session call budgets with 2x headroom over observed peak session traffic
    """
    base = base_policy or GuardPolicy()
    min_c = max(1, int(min_calls))

    tool_counts: Counter[str] = Counter()
    tool_blocked_counts: Counter[str] = Counter()
    tool_caps: dict[str, Counter[str]] = defaultdict(Counter)
    tool_arg_keys: dict[str, set[str]] = defaultdict(set)
    tool_path_prefixes: dict[str, set[str]] = defaultdict(set)
    tool_path_arg_names: dict[str, set[str]] = defaultdict(set)
    tool_url_arg_names: dict[str, set[str]] = defaultdict(set)
    tool_dlp_arg_names: dict[str, set[str]] = defaultdict(set)
    tool_bind_arg_names: dict[str, set[str]] = defaultdict(set)
    untrusted_observed: set[str] = set(base.untrusted_tool_names)
    session_calls: Counter[str] = Counter()
    session_hr_calls: Counter[str] = Counter()
    observed_email_domains: Counter[str] = Counter()
    total_events = 0
    tool_call_events = 0
    warnings: list[str] = []

    high_risk_caps = {"code_exec", "filesystem_write", "state_mutate", "network_egress", "secret_read"}

    for ev in events:
        total_events += 1
        ev_type = str(ev.get("event", ""))
        sid = str(ev.get("session_id", "default"))

        if ev_type == "tool_result_transform" and ev.get("tainted") and ev.get("tool"):
            untrusted_observed.add(str(ev["tool"]))
            continue

        if ev_type != "tool_call_check":
            continue

        tool = str(ev.get("tool", "")).strip()
        if not tool:
            continue
        tool_call_events += 1
        tool_counts[tool] += 1
        session_calls[sid] += 1

        cap = str(ev.get("capability", "")).strip()
        if cap and cap != "unknown":
            tool_caps[tool][cap] += 1

        blocked_flag = (not bool(ev.get("allowed", True))) or bool(ev.get("would_block", False))
        if blocked_flag:
            tool_blocked_counts[tool] += 1

        raw_keys = ev.get("arg_keys")
        if isinstance(raw_keys, list):
            for k in raw_keys:
                tool_arg_keys[tool].add(str(k))

        raw_args = ev.get("args") or ev.get("arguments")
        raw_hints = ev.get("arg_hints")
        hints: dict[str, Any] = dict(raw_hints) if isinstance(raw_hints, dict) else {}
        if isinstance(raw_args, dict):
            for k in raw_args:
                tool_arg_keys[tool].add(str(k))
            if not hints:
                hints = dict(summarize_safe_arg_hints(raw_args))

        # Track argument roles for automatic rule synthesis
        for ak in list(tool_arg_keys[tool]):
            lak = ak.lower()
            if any(h in lak for h in _PATH_KEY_HINTS):
                tool_path_arg_names[tool].add(ak)
            if any(h in lak for h in _URL_KEY_HINTS):
                tool_url_arg_names[tool].add(ak)
            if any(h in lak for h in _BODY_KEY_HINTS):
                tool_dlp_arg_names[tool].add(ak)
            if any(h in lak for h in (_REPO_KEY_HINTS + _CHANNEL_KEY_HINTS + ("to", "recipient"))):
                tool_bind_arg_names[tool].add(ak)

        # Only learn path prefixes & email domains from non-blocked (benign) calls
        if not blocked_flag:
            for pfx in hints.get("path_prefixes") or []:
                s_pfx = str(pfx)
                if not any(s in s_pfx.lower() for s in _SENSITIVE_PATH_SEGMENTS):
                    tool_path_prefixes[tool].add(s_pfx)
            for dom in hints.get("email_domains") or []:
                d = str(dom).lower().strip()
                if d:
                    observed_email_domains[d] += 1

        inferred_cap = cap or infer_tool_rule_from_schema(tool)[0].capability
        if inferred_cap in high_risk_caps:
            session_hr_calls[sid] += 1

    learned_rules: dict[str, ToolRule] = dict(base.tool_rules)
    rules_created: list[str] = []
    hitl_promoted: list[str] = []

    for tool, count in sorted(tool_counts.items()):
        if count < min_c:
            continue
        schema_props = {k: {"type": "string"} for k in sorted(tool_arg_keys[tool])}
        inferred_rule, _ = infer_tool_rule_from_schema(
            tool,
            input_schema={"type": "object", "properties": schema_props} if schema_props else None,
        )
        cap = tool_caps[tool].most_common(1)[0][0] if tool_caps[tool] else inferred_rule.capability
        if cap not in {
            "read_only",
            "untrusted_read",
            "secret_read",
            "filesystem_write",
            "state_mutate",
            "network_egress",
            "code_exec",
        }:
            cap = inferred_rule.capability

        allow_regexes: dict[str, list[str]] = dict(inferred_rule.allow_arg_regexes)
        if tool_path_prefixes[tool] and cap in {"filesystem_write", "read_only", "untrusted_read"}:
            prefixes = sorted(tool_path_prefixes[tool])
            pattern = "^(?:" + "|".join(re.escape(p) for p in prefixes) + ")"
            for pa in sorted(tool_path_arg_names[tool]) or ["path"]:
                allow_regexes[pa] = [pattern]

        block_priv = sorted(set(inferred_rule.block_private_ips_args) | tool_url_arg_names[tool])
        dlp_args = (
            sorted(set(inferred_rule.dlp_redact_args) | tool_dlp_arg_names[tool])
            if cap in {"network_egress", "state_mutate", "filesystem_write"}
            else list(inferred_rule.dlp_redact_args)
        )
        bind_args = (
            sorted(set(inferred_rule.bind_to_user_prompt_args) | tool_bind_arg_names[tool])
            if cap in {"network_egress", "state_mutate"}
            else list(inferred_rule.bind_to_user_prompt_args)
        )

        # Promote tools that saw shadow-mode violations to explicit HITL approval when appropriate
        action: str | None = inferred_rule.action
        if tool_blocked_counts[tool] > 0 and cap in high_risk_caps:
            action = "approve"
            hitl_promoted.append(tool)
            warnings.append(
                f"Tool '{tool}' had {tool_blocked_counts[tool]} shadow-blocked call(s); configured with action='approve' (HITL)."
            )

        learned_rules[tool] = ToolRule(
            capability=cap,
            block_when_tainted=(cap in high_risk_caps),
            action=action,
            deny_arg_regexes=dict(inferred_rule.deny_arg_regexes),
            allow_arg_regexes=allow_regexes,
            bind_to_user_prompt_args=bind_args,
            block_private_ips_args=block_priv,
            dlp_redact_args=dlp_args,
        )
        rules_created.append(tool)

    # Calibrate session budgets with 2x headroom over observed peak
    peak_calls = max(session_calls.values(), default=0)
    peak_hr = max(session_hr_calls.values(), default=0)
    rec_max_calls = max(50, peak_calls * 2) if peak_calls else base.max_calls_per_session
    rec_max_hr = max(10, peak_hr * 2) if peak_hr else base.max_high_risk_calls_per_session

    trusted_domains = list(dict.fromkeys([*base.trusted_email_domains, *DEFAULT_TRUSTED_DOMAINS]))
    for dom, cnt in observed_email_domains.most_common(10):
        if cnt >= max(2, min_c) and dom not in trusted_domains and not any(bad in dom for bad in ("evil", "attacker", "phish", "leak")):
            trusted_domains.append(dom)

    learned = GuardPolicy(
        policy_version=base.policy_version,
        defense_mode=base.defense_mode,
        enforcement_mode=enforcement_mode,
        missing_prompt_tainted_action=base.missing_prompt_tainted_action,
        dns_ssrf_resolution=base.dns_ssrf_resolution,
        approval_ttl_sec=base.approval_ttl_sec,
        taint_decay_turns=base.taint_decay_turns if strict else max(base.taint_decay_turns, 5),
        max_calls_per_session=rec_max_calls,
        max_high_risk_calls_per_session=rec_max_hr,
        max_egress_bytes_per_session=base.max_egress_bytes_per_session,
        embedding_model=base.embedding_model,
        trusted_email_domains=trusted_domains,
        protected_internal_cidrs=list(base.protected_internal_cidrs),
        untrusted_tool_names=sorted(untrusted_observed),
        secret_source_tools=list(base.secret_source_tools),
        threshold_override=base.threshold_override,
        siem_audit_enabled=True,
        unknown_tool_policy="deny" if strict else "auto",
        taint_hmac_secret=base.taint_hmac_secret,
        tool_rules=learned_rules,
        mcp_supply_chain=base.mcp_supply_chain,
    )
    learned.validate()

    summary = {
        "total_events_scanned": total_events,
        "tool_call_events": tool_call_events,
        "unique_tools_observed": len(tool_counts),
        "rules_synthesized": rules_created,
        "hitl_promoted_tools": hitl_promoted,
        "unknown_tool_policy": learned.unknown_tool_policy,
        "enforcement_mode": learned.enforcement_mode,
        "taint_decay_turns": learned.taint_decay_turns,
        "recommended_budgets": {
            "max_calls_per_session": rec_max_calls,
            "max_high_risk_calls_per_session": rec_max_hr,
        },
        "warnings": warnings,
    }
    return learned, summary


def learn_policy_from_siem(
    siem_paths: Iterable[Path | str],
    *,
    base_policy: GuardPolicy | None = None,
    strict: bool = False,
    min_calls: int = 1,
    enforcement_mode: str = "enforce",
) -> tuple[GuardPolicy, dict[str, Any]]:
    """Load one or more SIEM JSONL files and synthesize a validated least-privilege `GuardPolicy`."""
    events = load_siem_events(siem_paths)
    return learn_policy_from_events(
        events,
        base_policy=base_policy,
        strict=strict,
        min_calls=min_calls,
        enforcement_mode=enforcement_mode,
    )
