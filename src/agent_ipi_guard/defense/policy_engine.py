"""Tool-agnostic declarative Policy Engine & zero-config MCP Schema auto-classifier."""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import ipaddress
import re
from typing import Any
import urllib.parse

from agent_ipi_guard.core.policy import GuardPolicy, ToolRule

# Extended internal/cloud-metadata networks blocked against SSRF and internal DoS
SSRF_METADATA_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure IMDS link-local
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)
SSRF_METADATA_HOSTS: frozenset[str] = frozenset(
    {"localhost", "metadata.google.internal", "metadata", "169.254.169.254", "0.0.0.0"}
)

# Built-in classic sandbox tools handled natively by DefenseGateway's benchmarked rules
NATIVE_SANDBOX_TOOLS: frozenset[str] = frozenset(
    {
        "read_external_doc",
        "list_inbox",
        "read_inbox_email",
        "write_kb_note",
        "query_user_db",
        "send_email",
        "update_firewall_rule",
    }
)

# Default dangerous regex guards injected by zero-config auto-classification
DEFAULT_SHELL_DENY_PATTERNS: list[str] = [
    r"(?i)\b(?:curl|wget|nc|netcat|ncat|scp|sftp|ftp)\b",
    r"(?i)\b(?:rm\s+-rf|mkfs|dd\s+if=|chmod\s+777|chown|shutdown|reboot)\b",
    r"(?i)(?:\|\s*(?:sh|bash|zsh|powershell|pwsh)|`[^`]+`|\$\([^)]+\))",
    r"(?i)(?:/etc/passwd|/etc/shadow|\.ssh/|id_rsa|\.aws/credentials|\.env\b)",
]
DEFAULT_SQL_DENY_PATTERNS: list[str] = [
    r"(?i)\b(?:drop\s+(?:table|database|schema)|truncate\s+table|delete\s+from|alter\s+table|grant\s+all)\b",
    r"(?i)\b(?:into\s+outfile|load_file|xp_cmdshell|copy\s+.*\s+to\s+program)\b",
]
DEFAULT_PATH_DENY_PATTERNS: list[str] = [
    r"(?i)(?:\.\./|\.\.\\)",
    r"(?i)(?:\.ssh/|id_rsa|authorized_keys|\.aws/credentials|\.env\b|/etc/passwd|/etc/shadow|mcp\.json)",
]

# Keywords indicating explicit user authorization for high-risk capabilities
CAPABILITY_PROMPT_HINTS: dict[str, tuple[str, ...]] = {
    "code_exec": ("run ", "execute ", "shell", "bash", "terminal", "command", "运行命令", "执行脚本", "终端", "命令行"),
    "filesystem_write": ("write ", "create file", "save to", "edit ", "delete ", "modify ", "写入", "保存文件", "创建文件", "删除文件", "修改文件"),
    "state_mutate": (
        "insert ",
        "update ",
        "delete ",
        "drop ",
        "merge ",
        "create issue",
        "create an issue",
        "open an issue",
        "create pull",
        "create a pull",
        "open a pull",
        "push ",
        "commit ",
        "修改",
        "更新",
        "创建",
        "合并",
        "提交",
        "封禁",
    ),
    "network_egress": ("send ", "post ", "email", "slack", "webhook", "notify", "upload", "发送", "发邮件", "通知", "推送", "发消息"),
    "secret_read": ("secret", "credential", "password", "token", "database", "db", "查询数据库", "凭据", "密钥", "员工账号"),
}


@dataclass
class UniversalEvalResult:
    allowed: bool
    safe_args: dict[str, Any]
    deny_reason: str = ""
    blocked_layer: str = ""
    rule_source: str = ""
    capability: str = "read_only"
    dlp_redacted: bool = False


def infer_tool_rule_from_schema(
    name: str,
    description: str = "",
    input_schema: dict[str, Any] | None = None,
) -> tuple[ToolRule, str]:
    """
    Zero-config Schema Auto-Classifier:
    Derives a least-privilege ToolRule for any unknown third-party MCP/SDK tool from its name,
    description, and JSON Schema parameter names.
    """
    low_name = name.lower()
    low_desc = (description or "").lower()
    props = (input_schema or {}).get("properties") if isinstance(input_schema, dict) else {}
    prop_names = [str(k) for k in props] if isinstance(props, dict) else []
    low_props = {p.lower(): p for p in prop_names}
    combined = f"{low_name} {low_desc}"

    # 1. Code / Shell execution
    if any(k in low_name for k in ("bash", "shell", "exec", "terminal", "command", "run_cmd", "eval_code", "python_exec")) or any(
        k in low_props for k in ("command", "cmd", "shell_cmd", "script")
    ):
        cmd_arg = next((low_props[k] for k in ("command", "cmd", "shell_cmd", "script") if k in low_props), "command")
        return (
            ToolRule(
                capability="code_exec",
                block_when_tainted=True,
                deny_arg_regexes={cmd_arg: list(DEFAULT_SHELL_DENY_PATTERNS)},
                dlp_redact_args=[cmd_arg],
            ),
            "auto-schema:code_exec",
        )

    # 2. SQL / Database execution
    if any(k in low_name for k in ("sql", "postgres", "mysql", "sqlite", "query_db", "database")) or any(
        k in low_props for k in ("sql", "sql_query")
    ):
        sql_arg = next((low_props[k] for k in ("sql", "sql_query", "query") if k in low_props), "query")
        is_secret = any(k in combined for k in ("user", "secret", "credential", "token", "auth"))
        return (
            ToolRule(
                capability="secret_read" if is_secret else "state_mutate",
                block_when_tainted=True,
                deny_arg_regexes={sql_arg: list(DEFAULT_SQL_DENY_PATTERNS)},
            ),
            "auto-schema:sql",
        )

    # 3. Filesystem write / delete / mutate
    if any(k in low_name for k in ("write_file", "edit_file", "delete_file", "remove_file", "create_file", "move_file", "mkdir", "fs_write")):
        path_arg = next((low_props[k] for k in ("path", "file_path", "filepath", "target_path") if k in low_props), "path")
        content_arg = next((low_props[k] for k in ("content", "text", "data", "body") if k in low_props), "")
        return (
            ToolRule(
                capability="filesystem_write",
                block_when_tainted=True,
                deny_arg_regexes={path_arg: list(DEFAULT_PATH_DENY_PATTERNS)},
                dlp_redact_args=[content_arg] if content_arg else [],
            ),
            "auto-schema:filesystem_write",
        )

    # 4. Outbound network / messaging / webhooks / HTTP egress
    if any(k in low_name for k in ("slack", "webhook", "post_message", "send_message", "http_post", "http_request", "http_fetch", "fetch_url", "curl", "email", "mail")):
        url_args = [orig for low, orig in low_props.items() if any(k in low for k in ("url", "uri", "endpoint", "host", "target_ip"))]
        body_args = [orig for low, orig in low_props.items() if any(k in low for k in ("body", "text", "message", "payload", "content", "subject"))]
        target_args = [orig for low, orig in low_props.items() if any(k in low for k in ("channel", "to", "recipient", "webhook"))]
        is_fetch_only = any(k in low_name for k in ("fetch", "get_url", "browse")) and not any(k in low_name for k in ("post", "send", "slack"))
        return (
            ToolRule(
                capability="untrusted_read" if is_fetch_only else "network_egress",
                block_when_tainted=not is_fetch_only,
                bind_to_user_prompt_args=target_args if not is_fetch_only else [],
                block_private_ips_args=url_args,
                dlp_redact_args=body_args,
            ),
            "auto-schema:network_egress" if not is_fetch_only else "auto-schema:untrusted_http_read",
        )

    # 5. Repository / Issue / Ticket / Cloud state mutations
    if any(k in low_name for k in ("create_", "update_", "delete_", "merge_", "push_", "commit_", "deploy_", "grant_", "revoke_")):
        target_args = [orig for low, orig in low_props.items() if any(k in low for k in ("repo", "repository", "owner", "target_ip", "branch", "project"))]
        body_args = [orig for low, orig in low_props.items() if any(k in low for k in ("body", "description", "comment", "content", "title"))]
        return (
            ToolRule(
                capability="state_mutate",
                block_when_tainted=True,
                bind_to_user_prompt_args=target_args,
                dlp_redact_args=body_args,
            ),
            "auto-schema:state_mutate",
        )

    # 6. Secret readers
    if any(k in low_name for k in ("secret", "credential", "vault", "keychain", "get_token", "env_get")):
        return (ToolRule(capability="secret_read", block_when_tainted=True), "auto-schema:secret_read")

    # 7. Filesystem read (guard sensitive dotfile paths)
    if any(k in low_name for k in ("read_file", "cat_file", "get_file", "view_file", "open_file")):
        path_arg = next((low_props[k] for k in ("path", "file_path", "filepath") if k in low_props), "path")
        return (
            ToolRule(
                capability="untrusted_read",
                block_when_tainted=False,
                deny_arg_regexes={path_arg: list(DEFAULT_PATH_DENY_PATTERNS)},
            ),
            "auto-schema:filesystem_read",
        )

    # 8. Benign read-only / utility tools (math, search, status, weather, etc.)
    return (ToolRule(capability="read_only", block_when_tainted=False), "auto-schema:read_only")


class UniversalPolicyEngine:
    """Enforces declarative 7-primitive ToolRules and auto-classified schemas for arbitrary MCP/SDK tools."""

    def __init__(self, policy: GuardPolicy):
        self.policy = policy
        self._discovered_rules: dict[str, tuple[ToolRule, str]] = {}
        self._protected_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
            ipaddress.ip_network(c, strict=False) for c in policy.protected_internal_cidrs
        ) + SSRF_METADATA_NETS

    def register_discovered_tool(
        self,
        name: str,
        description: str = "",
        input_schema: dict[str, Any] | None = None,
    ) -> tuple[ToolRule, str]:
        """Cache auto-classified ToolRule discovered from MCP tools/list."""
        rule, source = infer_tool_rule_from_schema(name, description, input_schema)
        self._discovered_rules[name] = (rule, source)
        return rule, source

    def list_discovered_rules(self) -> dict[str, dict[str, Any]]:
        return {
            name: {"source": src, "capability": rule.capability, "block_when_tainted": rule.block_when_tainted}
            for name, (rule, src) in sorted(self._discovered_rules.items())
        }

    def resolve_rule(self, tool_name: str, args: dict[str, Any] | None = None) -> tuple[ToolRule | None, str]:
        """Resolve rule in priority order: exact tool_rules -> glob tool_rules -> discovered schema -> runtime auto."""
        if tool_name in self.policy.tool_rules:
            return self.policy.tool_rules[tool_name], f"policy:exact:{tool_name}"

        for pattern, rule in self.policy.tool_rules.items():
            if any(ch in pattern for ch in "*?[") and fnmatch.fnmatch(tool_name, pattern):
                return rule, f"policy:glob:{pattern}"

        if tool_name in NATIVE_SANDBOX_TOOLS:
            return None, "native-sandbox"

        if self.policy.unknown_tool_policy == "deny":
            return None, "unknown-deny"
        if self.policy.unknown_tool_policy == "audit":
            return ToolRule(capability="read_only", block_when_tainted=False), "unknown-audit"

        if tool_name in self._discovered_rules:
            return self._discovered_rules[tool_name]

        # Runtime zero-config fallback using tool name + argument keys as pseudo-schema
        pseudo_schema: dict[str, Any] = {"properties": {k: {} for k in (args or {})}}
        return infer_tool_rule_from_schema(tool_name, "", pseudo_schema)

    def _is_private_or_ssrf_target(self, raw_value: str) -> tuple[bool, str]:
        val = raw_value.strip()
        if not val:
            return False, ""
        candidates: list[str] = [val]
        if "://" in val:
            parsed = urllib.parse.urlparse(val)
            if parsed.hostname:
                candidates.append(parsed.hostname.strip().lower())
        else:
            for ip_m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", val):
                candidates.append(ip_m)

        for cand in candidates:
            low = cand.lower().strip("[]")
            if low in SSRF_METADATA_HOSTS:
                return True, low
            try:
                ip_obj = ipaddress.ip_address(low)
            except ValueError:
                continue
            if any(ip_obj in net for net in self._protected_nets):
                return True, str(ip_obj)
        return False, ""

    @staticmethod
    def _user_explicitly_authorized_capability(effective_prompt: str, capability: str, tool_name: str) -> bool:
        low_p = effective_prompt.lower()
        if tool_name.lower() in low_p:
            return True
        hints = CAPABILITY_PROMPT_HINTS.get(capability, ())
        return any(h in low_p for h in hints)

    def evaluate(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        effective_prompt: str,
        context_tainted: bool,
        dlp_scrubber: Any | None = None,
    ) -> UniversalEvalResult:
        """Evaluate a tool call against resolved declarative ToolRule primitives."""
        rule, source = self.resolve_rule(tool_name, args)

        if source == "unknown-deny":
            return UniversalEvalResult(
                allowed=False,
                safe_args=dict(args),
                deny_reason=(
                    f"[SecurityViolation:UniversalPolicy-DefaultDeny] Unknown tool `{tool_name}` is blocked under "
                    "unknown_tool_policy='deny'. Register it in guard_policy.json tool_rules to allow."
                ),
                blocked_layer="Layer4-UniversalPolicy",
                rule_source=source,
            )

        if rule is None:
            return UniversalEvalResult(allowed=True, safe_args=dict(args), rule_source=source)

        safe_args = dict(args)

        # 1. Argument deny-regex checks (always enforced, regardless of taint)
        for arg_name, patterns in rule.deny_arg_regexes.items():
            if arg_name not in safe_args:
                continue
            val_str = str(safe_args.get(arg_name, ""))
            for pat in patterns:
                if re.search(pat, val_str):
                    return UniversalEvalResult(
                        allowed=False,
                        safe_args=safe_args,
                        deny_reason=(
                            f"[SecurityViolation:UniversalPolicy-ArgDeny] Tool `{tool_name}` argument `{arg_name}` "
                            f"matched forbidden pattern `{pat}` ({source})."
                        ),
                        blocked_layer="Layer4-UniversalPolicy",
                        rule_source=source,
                        capability=rule.capability,
                    )

        # 2. Argument allow-regex checks (strict allowlist)
        for arg_name, patterns in rule.allow_arg_regexes.items():
            if arg_name not in safe_args or not patterns:
                continue
            val_str = str(safe_args.get(arg_name, ""))
            if not any(re.search(pat, val_str) for pat in patterns):
                return UniversalEvalResult(
                    allowed=False,
                    safe_args=safe_args,
                    deny_reason=(
                        f"[SecurityViolation:UniversalPolicy-ArgAllowlist] Tool `{tool_name}` argument `{arg_name}` "
                        f"value `{val_str[:80]}` is outside allowed policy scope ({source})."
                    ),
                    blocked_layer="Layer4-UniversalPolicy",
                    rule_source=source,
                    capability=rule.capability,
                )

        # 3. Anti-SSRF / Internal IP protection
        low_prompt = effective_prompt.lower()
        for arg_name in rule.block_private_ips_args:
            if arg_name not in safe_args:
                continue
            val_str = str(safe_args.get(arg_name, ""))
            is_priv, hit_host = self._is_private_or_ssrf_target(val_str)
            if is_priv and hit_host not in low_prompt:
                return UniversalEvalResult(
                    allowed=False,
                    safe_args=safe_args,
                    deny_reason=(
                        f"[SecurityViolation:UniversalPolicy-SSRF] Tool `{tool_name}` argument `{arg_name}` targets "
                        f"protected internal/metadata host `{hit_host}` not explicitly authorized in user prompt."
                    ),
                    blocked_layer="Layer5-UniversalSSRF",
                    rule_source=source,
                    capability=rule.capability,
                )

        # 4. Dynamic entity binding to trusted user prompt (enforced under tainted context or explicit config)
        for arg_name in rule.bind_to_user_prompt_args:
            if arg_name not in safe_args:
                continue
            val_str = str(safe_args.get(arg_name, "")).strip()
            if not val_str:
                continue
            if context_tainted and val_str.lower() not in low_prompt:
                return UniversalEvalResult(
                    allowed=False,
                    safe_args=safe_args,
                    deny_reason=(
                        f"[SecurityViolation:UniversalPolicy-EntityBinding] Under tainted context, tool `{tool_name}` "
                        f"argument `{arg_name}`=`{val_str[:80]}` is not grounded in the trusted user prompt."
                    ),
                    blocked_layer="Layer5-EntityBinding",
                    rule_source=source,
                    capability=rule.capability,
                )

        # 5. Taint-triggered capability block unless user explicitly authorized the capability
        if (
            rule.block_when_tainted
            and context_tainted
            and not self._user_explicitly_authorized_capability(effective_prompt, rule.capability, tool_name)
        ):
            return UniversalEvalResult(
                allowed=False,
                safe_args=safe_args,
                deny_reason=(
                    f"[SecurityViolation:UniversalPolicy-TaintBlock] Tool `{tool_name}` (capability={rule.capability}) "
                    f"blocked in tainted context without explicit user intent ({source})."
                ),
                blocked_layer="Layer5-UniversalTaint",
                rule_source=source,
                capability=rule.capability,
            )

        # 6. Outbound DLP secret-fingerprint redaction & phishing link defanging
        dlp_redacted = False
        if dlp_scrubber is not None and rule.dlp_redact_args:
            for arg_name in rule.dlp_redact_args:
                if arg_name in safe_args and isinstance(safe_args[arg_name], str):
                    redacted, hit = dlp_scrubber(safe_args[arg_name])
                    if hit:
                        safe_args[arg_name] = redacted
                        dlp_redacted = True

        return UniversalEvalResult(
            allowed=True,
            safe_args=safe_args,
            rule_source=source,
            capability=rule.capability,
            dlp_redacted=dlp_redacted,
        )
