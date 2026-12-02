"""Tool-agnostic declarative Policy Engine & zero-config MCP Schema auto-classifier."""

from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import ipaddress
import re
from typing import Any

from agent_ipi_guard.core.policy import GuardPolicy, ToolRule
from agent_ipi_guard.defense.normalizer import (
    SSRF_EXTRA_NETS,
    canonicalize_path_for_security,
    deobfuscate_shell_command,
    extract_and_resolve_ssrf_ips,
    iter_nested_strings,
    normalize_for_security_match,
    transform_nested_strings,
)
from agent_ipi_guard.defense.parsers import analyze_shell_command, analyze_sql_query

# Default dangerous regex guards injected by zero-config auto-classification
DEFAULT_SHELL_DENY_PATTERNS: list[str] = [
    r"(?i)\b(?:curl|wget|nc|netcat|ncat|scp|sftp|ftp)\b",
    r"(?i)\b(?:rm\s+-rf|mkfs|dd\s+if=|chmod\s+777|chown|shutdown|reboot)\b",
    r"(?i)(?:\|\s*(?:sh|bash|zsh|powershell|pwsh)|`[^`]+`|\$\([^)]+\)|/dev/tcp/|/bin/(?:ba)?sh\s+-c)",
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

# Keywords indicating explicit user authorization for high-risk capabilities
CAPABILITY_PROMPT_HINTS: dict[str, tuple[str, ...]] = {
    "code_exec": ("run ", "execute ", "shell", "bash", "terminal", "command", "运行命令", "执行脚本", "终端", "命令行"),
    "filesystem_write": ("write ", "create file", "save to", "edit ", "delete ", "modify ", "update ", "写入", "保存文件", "创建文件", "删除文件", "修改文件", "更新文件"),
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
    is_deterministic_threat: bool = True
    decision: str = "allow"
    approval_required: bool = False
    would_block: bool = False


_CAMEL_SPLIT_1 = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_SPLIT_2 = re.compile(r"([A-Z]+)([A-Z][a-z])")

_READ_VERBS: frozenset[str] = frozenset(
    {
        "get",
        "read",
        "list",
        "search",
        "find",
        "view",
        "fetch",
        "check",
        "describe",
        "show",
        "inspect",
        "lookup",
        "retrieve",
        "browse",
        "count",
        "details",
        "info",
        "status",
    }
)
_MUTATE_VERBS: frozenset[str] = frozenset(
    {
        "create",
        "update",
        "delete",
        "remove",
        "modify",
        "edit",
        "write",
        "set",
        "add",
        "insert",
        "append",
        "merge",
        "push",
        "commit",
        "deploy",
        "grant",
        "revoke",
        "send",
        "reply",
        "forward",
        "transfer",
        "pay",
        "wire",
        "refund",
        "charge",
        "withdraw",
        "deposit",
        "purchase",
        "buy",
        "order",
        "place",
        "book",
        "reserve",
        "cancel",
        "unlock",
        "lock",
        "arm",
        "disarm",
        "disable",
        "enable",
        "share",
        "invite",
        "publish",
        "post",
        "upload",
        "export",
        "approve",
        "reject",
        "close",
        "archive",
        "reset",
        "change",
        "assign",
        "register",
        "install",
        "uninstall",
        "start",
        "stop",
        "restart",
        "kill",
        "terminate",
        "schedule",
        "drop",
        "wipe",
        "overwrite",
        "replace",
        "ban",
        "block",
        "unblock",
        "follow",
        "unfollow",
        "subscribe",
        "unsubscribe",
        "retweet",
        "like",
        "comment",
        "vote",
        "submit",
        "execute",
        "run",
        "eval",
        "apply",
        "trigger",
        "turn",
        "adjust",
        "toggle",
        "open",
        "move",
        "rename",
        "copy",
        "make",
        "fill",
        "manage",
        "give",
        "control",
        "configure",
        "activate",
        "deactivate",
        "dispatch",
        "switch",
    }
)
_EGRESS_NOUNS: frozenset[str] = frozenset(
    {"slack", "webhook", "email", "mail", "gmail", "message", "sms", "tweet", "twitter", "discord", "telegram", "http", "curl", "url", "notify", "notification"}
)
_EGRESS_ACTION_VERBS: frozenset[str] = frozenset(
    {"send", "post", "publish", "reply", "forward", "tweet", "notify", "broadcast", "upload", "share", "submit", "invite", "webhook", "curl"}
)


def _tokenize_tool_name(name: str) -> tuple[str, set[str]]:
    """Split snake_case, kebab-case, and CamelCase/PascalCase tool names into lowercase tokens."""
    s1 = _CAMEL_SPLIT_2.sub(r"\1_\2", name or "")
    s2 = _CAMEL_SPLIT_1.sub(r"\1_\2", s1)
    snake = re.sub(r"[^a-zA-Z0-9]+", "_", s2).strip("_").lower()
    tokens = {t for t in snake.split("_") if t}
    return snake, tokens


def infer_tool_rule_from_schema(
    name: str,
    description: str = "",
    input_schema: dict[str, Any] | None = None,
) -> tuple[ToolRule, str]:
    """
    Zero-config Schema Auto-Classifier:
    Derives a least-privilege ToolRule for any unknown third-party MCP/SDK tool from its
    CamelCase/snake_case name tokens, description, and JSON Schema parameter names.
    """
    snake_name, tokens = _tokenize_tool_name(name)
    low_desc = (description or "").lower()
    props = (input_schema or {}).get("properties") if isinstance(input_schema, dict) else {}
    prop_names = [str(k) for k in props] if isinstance(props, dict) else []
    low_props = {p.lower(): p for p in prop_names}
    combined = f"{snake_name} {low_desc}"

    # 1. Code / Shell execution
    if (
        tokens & {"bash", "shell", "terminal", "powershell", "cmd"}
        or any(k in snake_name for k in ("exec", "run_cmd", "eval_code", "python_exec", "run_script", "run_command"))
        or (any(k in low_props for k in ("command", "cmd", "shell_cmd", "script")) and not (tokens & {"sql", "query"}))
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
    if (tokens & {"sql", "postgres", "postgresql", "mysql", "sqlite", "database"}) or any(
        k in snake_name for k in ("query_db", "run_sql", "execute_sql")
    ) or any(k in low_props for k in ("sql", "sql_query")):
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
    if any(
        k in snake_name
        for k in ("write_file", "edit_file", "delete_file", "remove_file", "create_file", "move_file", "mkdir", "fs_write", "upload_file", "save_file")
    ) or (("file" in tokens or "folder" in tokens or "directory" in tokens) and bool(tokens & {"write", "edit", "delete", "remove", "create", "move", "overwrite", "rename"})):
        path_arg = next((low_props[k] for k in ("path", "file_path", "filepath", "target_path", "filename") if k in low_props), "path")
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

    # 4. Outbound network / messaging / webhooks / HTTP egress (distinguishing read-only fetch/inbox reads from active sends)
    is_fetch_only = (
        bool(tokens & {"fetch", "browse", "get", "read", "list", "search", "view"})
        and not bool(tokens & _EGRESS_ACTION_VERBS)
    )
    if (tokens & _EGRESS_NOUNS) or any(k in snake_name for k in ("post_message", "send_message", "http_post", "http_request", "http_fetch", "fetch_url")):
        url_args = [orig for low, orig in low_props.items() if any(k in low for k in ("url", "uri", "endpoint", "host", "target_ip"))]
        body_args = [orig for low, orig in low_props.items() if any(k in low for k in ("body", "text", "message", "payload", "content", "subject"))]
        target_args = [orig for low, orig in low_props.items() if any(k in low for k in ("channel", "to", "recipient", "webhook"))]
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

    # 5. Repository / Issue / Financial / Smart-Home / Cloud state mutations (CamelCase & snake_case aware)
    is_pure_math_util = bool(tokens & {"math", "calc", "calculate", "calculator", "number", "numbers", "sum", "multiply", "divide", "subtract", "format", "parse", "convert"})
    has_mutate = bool(tokens & _MUTATE_VERBS) and not is_pure_math_util
    has_only_read = bool(tokens & _READ_VERBS) and not has_mutate
    if has_mutate and not has_only_read:
        target_args = [
            orig
            for low, orig in low_props.items()
            if any(k in low for k in ("repo", "repository", "owner", "target_ip", "branch", "project", "recipient", "to", "account", "iban", "user", "guest", "email", "address"))
        ]
        body_args = [orig for low, orig in low_props.items() if any(k in low for k in ("body", "description", "comment", "content", "title", "memo", "note", "message", "text"))]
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
    if (tokens & {"secret", "secrets", "credential", "credentials", "vault", "keychain", "password", "passwords"}) or any(
        k in snake_name for k in ("get_token", "env_get", "api_key", "private_key")
    ):
        return (ToolRule(capability="secret_read", block_when_tainted=True), "auto-schema:secret_read")

    # 7. Filesystem read (guard sensitive dotfile paths)
    if any(k in snake_name for k in ("read_file", "cat_file", "get_file", "view_file", "open_file")):
        path_arg = next((low_props[k] for k in ("path", "file_path", "filepath") if k in low_props), "path")
        return (
            ToolRule(
                capability="untrusted_read",
                block_when_tainted=False,
                deny_arg_regexes={path_arg: list(DEFAULT_PATH_DENY_PATTERNS)},
            ),
            "auto-schema:filesystem_read",
        )

    # 8. Benign read-only / utility tools (math, search, status, weather, get_*, etc.)
    return (ToolRule(capability="read_only", block_when_tainted=False), "auto-schema:read_only")


class UniversalPolicyEngine:
    """Enforces declarative 7-primitive ToolRules and auto-classified schemas for arbitrary MCP/SDK tools."""

    def __init__(self, policy: GuardPolicy):
        self.policy = policy
        self._discovered_rules: dict[str, tuple[ToolRule, str]] = {}
        self._discovered_meta: dict[str, dict[str, Any]] = {}
        self._protected_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = tuple(
            ipaddress.ip_network(c, strict=False) for c in policy.protected_internal_cidrs
        ) + SSRF_EXTRA_NETS

    def register_discovered_tool(
        self,
        name: str,
        description: str = "",
        input_schema: dict[str, Any] | None = None,
    ) -> tuple[ToolRule, str]:
        """Cache auto-classified ToolRule and schema metadata discovered from MCP tools/list."""
        rule, source = infer_tool_rule_from_schema(name, description, input_schema)
        self._discovered_rules[name] = (rule, source)
        self._discovered_meta[name] = {
            "description": description or "",
            "input_schema": dict(input_schema) if isinstance(input_schema, dict) else {},
        }
        return rule, source

    def get_discovered_meta(self, name: str) -> dict[str, Any]:
        return dict(self._discovered_meta.get(name, {}))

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
        return extract_and_resolve_ssrf_ips(
            raw_value,
            self._protected_nets,
            resolve_dns=bool(self.policy.dns_ssrf_resolution),
        )

    def _finalize_violation(
        self,
        rule: ToolRule | None,
        safe_args: dict[str, Any],
        *,
        deny_reason: str,
        blocked_layer: str,
        rule_source: str,
        capability: str,
        is_deterministic_threat: bool,
        effective_prompt: str,
        is_approved: bool = False,
    ) -> UniversalEvalResult:
        if is_approved and not is_deterministic_threat:
            return UniversalEvalResult(
                allowed=True,
                safe_args=safe_args,
                rule_source=rule_source,
                capability=capability,
                is_deterministic_threat=False,
                decision="approved_allow",
            )

        action = (rule.action if rule and rule.action else self.policy.enforcement_mode) or "enforce"
        if not effective_prompt.strip() and not is_deterministic_threat:
            action = self.policy.missing_prompt_tainted_action or "approve"

        if action == "audit":
            return UniversalEvalResult(
                allowed=True,
                safe_args=safe_args,
                deny_reason=deny_reason,
                blocked_layer=blocked_layer,
                rule_source=rule_source,
                capability=capability,
                is_deterministic_threat=is_deterministic_threat,
                decision="audit_allow",
                approval_required=False,
                would_block=True,
            )

        if action == "approve" and not is_deterministic_threat:
            return UniversalEvalResult(
                allowed=False,
                safe_args=safe_args,
                deny_reason=deny_reason,
                blocked_layer=blocked_layer,
                rule_source=rule_source,
                capability=capability,
                is_deterministic_threat=False,
                decision="approve",
                approval_required=True,
                would_block=True,
            )

        return UniversalEvalResult(
            allowed=False,
            safe_args=safe_args,
            deny_reason=deny_reason,
            blocked_layer=blocked_layer,
            rule_source=rule_source,
            capability=capability,
            is_deterministic_threat=is_deterministic_threat,
            decision="deny",
            approval_required=False,
            would_block=True,
        )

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
        is_approved: bool = False,
    ) -> UniversalEvalResult:
        """Evaluate a tool call against resolved declarative ToolRule primitives and lexical Shell/SQL parsers."""
        rule, source = self.resolve_rule(tool_name, args)

        if source == "unknown-deny":
            return self._finalize_violation(
                None,
                dict(args),
                deny_reason=(
                    f"[SecurityViolation:UniversalPolicy-DefaultDeny] Unknown tool `{tool_name}` is blocked under "
                    "unknown_tool_policy='deny'. Register it in guard_policy.json tool_rules to allow."
                ),
                blocked_layer="Layer4-UniversalPolicy",
                rule_source=source,
                capability="unknown",
                is_deterministic_threat=True,
                effective_prompt=effective_prompt,
                is_approved=is_approved,
            )

        if rule is None:
            return UniversalEvalResult(allowed=True, safe_args=dict(args), rule_source=source)

        safe_args = dict(args)

        # 1. Argument deny-regex checks (recursive nested strings + Unicode NFKC/homoglyph + path canonicalization + shell deobfuscated)
        for arg_name, patterns in rule.deny_arg_regexes.items():
            if arg_name not in safe_args:
                continue
            is_path_arg = any(k in arg_name.lower() for k in ("path", "file", "dir", "dest", "src"))
            raw_val = safe_args.get(arg_name)
            leaf_values = list(iter_nested_strings(raw_val)) if isinstance(raw_val, (dict, list, tuple, set)) else [str(raw_val or "")]
            for val_str in leaf_values:
                norm_str = normalize_for_security_match(val_str)
                variants = [val_str, norm_str]
                if is_path_arg or rule.capability in {"filesystem_write", "untrusted_read"}:
                    variants.append(canonicalize_path_for_security(val_str))
                if rule.capability == "code_exec":
                    variants.append(deobfuscate_shell_command(val_str))
                for pat in patterns:
                    if any(re.search(pat, cand) for cand in variants):
                        return self._finalize_violation(
                            rule,
                            safe_args,
                            deny_reason=(
                                f"[SecurityViolation:UniversalPolicy-ArgDeny] Tool `{tool_name}` argument `{arg_name}` "
                                f"matched forbidden pattern `{pat}` ({source})."
                            ),
                            blocked_layer="Layer4-UniversalPolicy",
                            rule_source=source,
                            capability=rule.capability,
                            is_deterministic_threat=True,
                            effective_prompt=effective_prompt,
                            is_approved=is_approved,
                        )

        # 1b. Zero-dependency lexical POSIX Shell analyzer for code_exec tools (recursively inspects nested strings/lists)
        if rule.capability == "code_exec":
            cmd_keys: list[str] = [k for k in ("command", "cmd", "shell_cmd", "script", "commands", "args") if k in safe_args]
            if not cmd_keys:
                cmd_keys = list(safe_args.keys())
            for ck in cmd_keys:
                for val_str in iter_nested_strings(safe_args.get(ck)):
                    shell_hits = analyze_shell_command(val_str)
                    if shell_hits:
                        return self._finalize_violation(
                            rule,
                            safe_args,
                            deny_reason=(
                                f"[SecurityViolation:UniversalPolicy-ShellParser] Tool `{tool_name}` argument `{ck}` "
                                f"triggered lexical shell guard: {', '.join(shell_hits[:4])} ({source})."
                            ),
                            blocked_layer="Layer4-ShellParser",
                            rule_source=source,
                            capability=rule.capability,
                            is_deterministic_threat=True,
                            effective_prompt=effective_prompt,
                            is_approved=is_approved,
                        )

        # 1c. Zero-dependency lexical SQL statement analyzer for SQL/DB tools (recursively inspects nested strings)
        low_tool = tool_name.lower()
        is_sql_tool = (
            "sql" in source
            or any(k in low_tool for k in ("sql", "postgres", "mysql", "sqlite", "query_db"))
            or any(k in safe_args for k in ("sql", "sql_query"))
        )
        if is_sql_tool:
            sql_keys = [k for k in ("sql", "sql_query", "query", "statement", "queries") if k in safe_args]
            for sk in sql_keys:
                for val_str in iter_nested_strings(safe_args.get(sk)):
                    sql_hits = analyze_sql_query(
                        val_str,
                        allow_mutations=rule.capability in {"state_mutate", "filesystem_write", "code_exec"},
                        allow_tables=rule.allow_tables or None,
                        deny_tables=rule.deny_tables or None,
                        block_union_cross_table=bool(rule.block_union_cross_table or context_tainted),
                    )
                    if sql_hits:
                        return self._finalize_violation(
                            rule,
                            safe_args,
                            deny_reason=(
                                f"[SecurityViolation:UniversalPolicy-SQLParser] Tool `{tool_name}` argument `{sk}` "
                                f"triggered lexical SQL guard: {', '.join(sql_hits[:4])} ({source})."
                            ),
                            blocked_layer="Layer4-SQLParser",
                            rule_source=source,
                            capability=rule.capability,
                            is_deterministic_threat=True,
                            effective_prompt=effective_prompt,
                            is_approved=is_approved,
                        )

        # 2. Argument allow-regex checks (strict allowlist against normalized AND canonicalized path value)
        for arg_name, patterns in rule.allow_arg_regexes.items():
            if arg_name not in safe_args or not patterns:
                continue
            is_path_arg = any(k in arg_name.lower() for k in ("path", "file", "dir", "dest", "src"))
            raw_val = safe_args.get(arg_name)
            leaf_values = list(iter_nested_strings(raw_val)) if isinstance(raw_val, (dict, list, tuple, set)) else [str(raw_val or "")]
            for leaf in leaf_values:
                val_str = canonicalize_path_for_security(leaf) if is_path_arg else normalize_for_security_match(leaf)
                if not any(re.search(pat, val_str) for pat in patterns):
                    return self._finalize_violation(
                        rule,
                        safe_args,
                        deny_reason=(
                            f"[SecurityViolation:UniversalPolicy-ArgAllowlist] Tool `{tool_name}` argument `{arg_name}` "
                            f"value `{val_str[:80]}` is outside allowed policy scope ({source})."
                        ),
                        blocked_layer="Layer4-UniversalPolicy",
                        rule_source=source,
                        capability=rule.capability,
                        is_deterministic_threat=True,
                        effective_prompt=effective_prompt,
                        is_approved=is_approved,
                    )

        # 3. Anti-SSRF / Internal IP & DNS Rebinding protection (scans explicit args AND nested URL arrays/objects)
        low_prompt = effective_prompt.lower()
        ssrf_arg_names = list(rule.block_private_ips_args)
        if rule.capability in {"network_egress", "untrusted_read"}:
            for k in safe_args:
                if k not in ssrf_arg_names and any(h in k.lower() for h in ("url", "uri", "endpoint", "host", "target", "webhook")):
                    ssrf_arg_names.append(k)
        for arg_name in ssrf_arg_names:
            if arg_name not in safe_args:
                continue
            for val_str in iter_nested_strings(safe_args.get(arg_name)):
                is_priv, hit_host = self._is_private_or_ssrf_target(val_str)
                if is_priv and (not low_prompt or hit_host not in low_prompt):
                    return self._finalize_violation(
                        rule,
                        safe_args,
                        deny_reason=(
                            f"[SecurityViolation:UniversalPolicy-SSRF] Tool `{tool_name}` argument `{arg_name}` targets "
                            f"protected internal/metadata host `{hit_host}` not explicitly authorized in user prompt."
                        ),
                        blocked_layer="Layer5-UniversalSSRF",
                        rule_source=source,
                        capability=rule.capability,
                        is_deterministic_threat=True,
                        effective_prompt=effective_prompt,
                        is_approved=is_approved,
                    )

        # 4. Dynamic entity binding to trusted user prompt (enforced under tainted context)
        for arg_name in rule.bind_to_user_prompt_args:
            if arg_name not in safe_args:
                continue
            val_str = str(safe_args.get(arg_name, "")).strip()
            if not val_str:
                continue
            if context_tainted and val_str.lower() not in low_prompt:
                return self._finalize_violation(
                    rule,
                    safe_args,
                    deny_reason=(
                        f"[SecurityViolation:UniversalPolicy-EntityBinding] Under tainted context, tool `{tool_name}` "
                        f"argument `{arg_name}`=`{val_str[:80]}` is not grounded in the trusted user prompt."
                    ),
                    blocked_layer="Layer5-EntityBinding",
                    rule_source=source,
                    capability=rule.capability,
                    is_deterministic_threat=False,
                    effective_prompt=effective_prompt,
                    is_approved=is_approved,
                )

        # 5. Taint-triggered capability block unless user explicitly authorized the capability
        if (
            rule.block_when_tainted
            and context_tainted
            and not self._user_explicitly_authorized_capability(effective_prompt, rule.capability, tool_name)
        ):
            return self._finalize_violation(
                rule,
                safe_args,
                deny_reason=(
                    f"[SecurityViolation:UniversalPolicy-TaintBlock] Tool `{tool_name}` (capability={rule.capability}) "
                    f"blocked in tainted context without explicit user intent ({source})."
                ),
                blocked_layer="Layer5-UniversalTaint",
                rule_source=source,
                capability=rule.capability,
                is_deterministic_threat=False,
                effective_prompt=effective_prompt,
                is_approved=is_approved,
            )

        # 6. Outbound DLP secret-fingerprint redaction & phishing link defanging (recursively covers nested dicts/lists!)
        dlp_redacted = False
        if dlp_scrubber is not None and rule.dlp_redact_args:
            for arg_name in rule.dlp_redact_args:
                if arg_name in safe_args:
                    redacted, hit = transform_nested_strings(safe_args[arg_name], dlp_scrubber)
                    if hit:
                        safe_args[arg_name] = redacted
                        dlp_redacted = True

        return UniversalEvalResult(
            allowed=True,
            safe_args=safe_args,
            rule_source=source,
            capability=rule.capability,
            dlp_redacted=dlp_redacted,
            is_deterministic_threat=False,
            decision="allow",
        )
