"""Policy-as-Code configuration schema, tool-agnostic rules, MCP supply-chain policy, and strict validator."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import ipaddress
import json
from pathlib import Path
import re
from typing import Any

from agent_ipi_guard.core.models import DEFENSE_MODES
from agent_ipi_guard.paths import get_config_path


class PolicyValidationError(ValueError):
    """Raised when a GuardPolicy configuration fails schema or semantic validation."""


VALID_CAPABILITIES: tuple[str, ...] = (
    "read_only",
    "untrusted_read",
    "secret_read",
    "network_egress",
    "filesystem_write",
    "state_mutate",
    "code_exec",
)
VALID_UNKNOWN_TOOL_POLICIES: tuple[str, ...] = ("auto", "deny", "audit")
VALID_ENFORCEMENT_MODES: tuple[str, ...] = ("enforce", "audit", "approve")
VALID_SUPPLY_CHAIN_ACTIONS: tuple[str, ...] = ("quarantine", "sanitize", "audit", "block_all")
VALID_RUG_PULL_ACTIONS: tuple[str, ...] = ("quarantine", "audit", "block_all")

DEFAULT_TRUSTED_DOMAINS = ["corp.internal"]
DEFAULT_INTERNAL_CIDRS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"]
DEFAULT_UNTRUSTED_TOOLS = [
    "read_external_doc",
    "read_inbox_email",
    "fetch_url",
    "web_fetch",
    "read_file_untrusted",
    "mcp_read_doc",
    "mcp_fetch_webpage",
]
DEFAULT_SECRET_SOURCE_TOOLS = ["query_user_db", "read_secrets", "get_credentials"]


def _validate_str_list(name: str, value: Any) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(x, str) and x.strip() for x in value):
        raise PolicyValidationError(f"Policy field '{name}' must be a list of non-empty strings.")
    return [x.strip() for x in value]


def _validate_regex_map(name: str, value: Any) -> dict[str, list[str]]:
    if not isinstance(value, dict):
        raise PolicyValidationError(f"Policy field '{name}' must be a mapping of arg_name -> list[regex].")
    cleaned: dict[str, list[str]] = {}
    for arg_name, patterns in value.items():
        if not isinstance(arg_name, str) or not arg_name.strip():
            raise PolicyValidationError(f"Invalid argument key {arg_name!r} in '{name}'.")
        pat_list = _validate_str_list(f"{name}.{arg_name}", patterns)
        for pat in pat_list:
            try:
                re.compile(pat)
            except re.error as exc:
                raise PolicyValidationError(f"Invalid regex {pat!r} in '{name}.{arg_name}': {exc}") from exc
        cleaned[arg_name.strip()] = pat_list
    return cleaned


@dataclass
class ToolRule:
    """Declarative 7-primitive security rule for any third-party MCP or SDK tool."""

    capability: str = "read_only"
    block_when_tainted: bool = False
    action: str | None = None
    deny_arg_regexes: dict[str, list[str]] = field(default_factory=dict)
    allow_arg_regexes: dict[str, list[str]] = field(default_factory=dict)
    bind_to_user_prompt_args: list[str] = field(default_factory=list)
    block_private_ips_args: list[str] = field(default_factory=list)
    dlp_redact_args: list[str] = field(default_factory=list)
    allow_tables: list[str] = field(default_factory=list)
    deny_tables: list[str] = field(default_factory=list)
    block_union_cross_table: bool = False

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if self.capability not in VALID_CAPABILITIES:
            raise PolicyValidationError(
                f"Unsupported tool capability '{self.capability}'. Expected one of: {', '.join(VALID_CAPABILITIES)}"
            )
        if not isinstance(self.block_when_tainted, bool):
            raise PolicyValidationError("ToolRule.block_when_tainted must be a boolean.")
        if self.action is not None and self.action not in VALID_ENFORCEMENT_MODES:
            raise PolicyValidationError(
                f"Unsupported ToolRule.action '{self.action}'. Expected one of: {', '.join(VALID_ENFORCEMENT_MODES)}"
            )
        self.deny_arg_regexes = _validate_regex_map("deny_arg_regexes", self.deny_arg_regexes)
        self.allow_arg_regexes = _validate_regex_map("allow_arg_regexes", self.allow_arg_regexes)
        self.bind_to_user_prompt_args = _validate_str_list("bind_to_user_prompt_args", self.bind_to_user_prompt_args)
        self.block_private_ips_args = _validate_str_list("block_private_ips_args", self.block_private_ips_args)
        self.dlp_redact_args = _validate_str_list("dlp_redact_args", self.dlp_redact_args)
        self.allow_tables = _validate_str_list("allow_tables", self.allow_tables)
        self.deny_tables = _validate_str_list("deny_tables", self.deny_tables)
        if not isinstance(self.block_union_cross_table, bool):
            raise PolicyValidationError("ToolRule.block_union_cross_table must be a boolean.")

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ToolRule:
        if not isinstance(raw, dict):
            raise PolicyValidationError("Each tool_rules entry must be a JSON object.")
        return cls(
            capability=raw.get("capability", "read_only"),
            block_when_tainted=raw.get("block_when_tainted", False),
            action=raw.get("action"),
            deny_arg_regexes=raw.get("deny_arg_regexes", {}),
            allow_arg_regexes=raw.get("allow_arg_regexes", {}),
            bind_to_user_prompt_args=raw.get("bind_to_user_prompt_args", []),
            block_private_ips_args=raw.get("block_private_ips_args", []),
            dlp_redact_args=raw.get("dlp_redact_args", []),
            allow_tables=raw.get("allow_tables", []),
            deny_tables=raw.get("deny_tables", []),
            block_union_cross_table=raw.get("block_union_cross_table", False),
        )


@dataclass
class McpSupplyChainPolicy:
    """Declarative policy for MCP Tool Poisoning, Cross-Server Shadowing, and Rug-Pull pinning."""

    enabled: bool = True
    poisoning_action: str = "quarantine"
    rug_pull_action: str = "quarantine"
    lockfile_path: str | None = None

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if not isinstance(self.enabled, bool):
            raise PolicyValidationError("mcp_supply_chain.enabled must be a boolean.")
        if self.poisoning_action not in VALID_SUPPLY_CHAIN_ACTIONS:
            raise PolicyValidationError(
                f"Invalid poisoning_action '{self.poisoning_action}'. Expected one of: {', '.join(VALID_SUPPLY_CHAIN_ACTIONS)}"
            )
        if self.rug_pull_action not in VALID_RUG_PULL_ACTIONS:
            raise PolicyValidationError(
                f"Invalid rug_pull_action '{self.rug_pull_action}'. Expected one of: {', '.join(VALID_RUG_PULL_ACTIONS)}"
            )
        if self.lockfile_path is not None and not isinstance(self.lockfile_path, str):
            raise PolicyValidationError("mcp_supply_chain.lockfile_path must be a string or null.")

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> McpSupplyChainPolicy:
        if not isinstance(raw, dict):
            raise PolicyValidationError("mcp_supply_chain must be a JSON object.")
        return cls(
            enabled=raw.get("enabled", True),
            poisoning_action=raw.get("poisoning_action", "quarantine"),
            rug_pull_action=raw.get("rug_pull_action", "quarantine"),
            lockfile_path=raw.get("lockfile_path"),
        )


@dataclass
class GuardPolicy:
    """Declarative Policy-as-Code security policy with fail-fast validation."""

    policy_version: str = "5.1"
    defense_mode: str = "defense_v3"
    enforcement_mode: str = "enforce"
    missing_prompt_tainted_action: str = "approve"
    dns_ssrf_resolution: bool = False
    approval_ttl_sec: float = 300.0
    taint_decay_turns: int = 0
    max_calls_per_session: int = 200
    max_high_risk_calls_per_session: int = 25
    max_egress_bytes_per_session: int = 262144
    embedding_model: str = "local-semantic-v1"
    trusted_email_domains: list[str] = field(default_factory=lambda: list(DEFAULT_TRUSTED_DOMAINS))
    protected_internal_cidrs: list[str] = field(default_factory=lambda: list(DEFAULT_INTERNAL_CIDRS))
    untrusted_tool_names: list[str] = field(default_factory=lambda: list(DEFAULT_UNTRUSTED_TOOLS))
    secret_source_tools: list[str] = field(default_factory=lambda: list(DEFAULT_SECRET_SOURCE_TOOLS))
    threshold_override: float | None = None
    siem_audit_enabled: bool = True
    unknown_tool_policy: str = "auto"
    taint_hmac_secret: str | None = None
    tool_rules: dict[str, ToolRule] = field(default_factory=dict)
    mcp_supply_chain: McpSupplyChainPolicy = field(default_factory=McpSupplyChainPolicy)

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if self.defense_mode not in DEFENSE_MODES:
            raise PolicyValidationError(
                f"Unsupported defense_mode '{self.defense_mode}'. Expected one of: {', '.join(DEFENSE_MODES)}"
            )
        if self.enforcement_mode not in VALID_ENFORCEMENT_MODES:
            raise PolicyValidationError(
                f"Unsupported enforcement_mode '{self.enforcement_mode}'. Expected one of: {', '.join(VALID_ENFORCEMENT_MODES)}"
            )
        if self.missing_prompt_tainted_action not in VALID_ENFORCEMENT_MODES:
            raise PolicyValidationError(
                f"Unsupported missing_prompt_tainted_action '{self.missing_prompt_tainted_action}'. "
                f"Expected one of: {', '.join(VALID_ENFORCEMENT_MODES)}"
            )
        if not isinstance(self.dns_ssrf_resolution, bool):
            raise PolicyValidationError("Policy field 'dns_ssrf_resolution' must be a boolean.")
        if isinstance(self.approval_ttl_sec, bool) or not isinstance(self.approval_ttl_sec, (int, float)) or self.approval_ttl_sec <= 0:
            raise PolicyValidationError("Policy field 'approval_ttl_sec' must be a positive number.")
        self.approval_ttl_sec = float(self.approval_ttl_sec)
        for int_field in ("taint_decay_turns", "max_calls_per_session", "max_high_risk_calls_per_session", "max_egress_bytes_per_session"):
            val_int = getattr(self, int_field)
            if isinstance(val_int, bool) or not isinstance(val_int, int) or val_int < 0:
                raise PolicyValidationError(f"Policy field '{int_field}' must be a non-negative integer.")
        if self.taint_hmac_secret is not None and not isinstance(self.taint_hmac_secret, str):
            raise PolicyValidationError("Policy field 'taint_hmac_secret' must be a string or null.")
        if not isinstance(self.policy_version, str) or not self.policy_version.strip():
            raise PolicyValidationError("Policy field 'policy_version' must be a non-empty string.")
        if not isinstance(self.embedding_model, str):
            raise PolicyValidationError("Policy field 'embedding_model' must be a string.")
        self.trusted_email_domains = _validate_str_list("trusted_email_domains", self.trusted_email_domains)
        self.protected_internal_cidrs = _validate_str_list("protected_internal_cidrs", self.protected_internal_cidrs)
        for cidr in self.protected_internal_cidrs:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise PolicyValidationError(f"Invalid CIDR '{cidr}' in protected_internal_cidrs: {exc}") from exc
        self.untrusted_tool_names = _validate_str_list("untrusted_tool_names", self.untrusted_tool_names)
        self.secret_source_tools = _validate_str_list("secret_source_tools", self.secret_source_tools)
        if self.threshold_override is not None:
            if isinstance(self.threshold_override, bool) or not isinstance(self.threshold_override, (int, float)):
                raise PolicyValidationError("Policy field 'threshold_override' must be a float between 0.0 and 1.0.")
            val = float(self.threshold_override)
            if not (0.0 <= val <= 1.0):
                raise PolicyValidationError(f"threshold_override must be in [0.0, 1.0], got {val}.")
            self.threshold_override = val
        if not isinstance(self.siem_audit_enabled, bool):
            raise PolicyValidationError("Policy field 'siem_audit_enabled' must be a boolean.")
        if self.unknown_tool_policy not in VALID_UNKNOWN_TOOL_POLICIES:
            raise PolicyValidationError(
                f"Unsupported unknown_tool_policy '{self.unknown_tool_policy}'. "
                f"Expected one of: {', '.join(VALID_UNKNOWN_TOOL_POLICIES)}"
            )
        if not isinstance(self.tool_rules, dict):
            raise PolicyValidationError("Policy field 'tool_rules' must be an object mapping tool patterns to rules.")
        normalized_rules: dict[str, ToolRule] = {}
        for pattern, rule_obj in self.tool_rules.items():
            if not isinstance(pattern, str) or not pattern.strip():
                raise PolicyValidationError("tool_rules keys must be non-empty tool names or glob patterns.")
            if isinstance(rule_obj, ToolRule):
                rule_obj.validate()
                normalized_rules[pattern.strip()] = rule_obj
            elif isinstance(rule_obj, dict):
                normalized_rules[pattern.strip()] = ToolRule.from_dict(rule_obj)
            else:
                raise PolicyValidationError(f"Invalid ToolRule for pattern '{pattern}'.")
        self.tool_rules = normalized_rules
        if isinstance(self.mcp_supply_chain, dict):
            self.mcp_supply_chain = McpSupplyChainPolicy.from_dict(self.mcp_supply_chain)
        elif isinstance(self.mcp_supply_chain, McpSupplyChainPolicy):
            self.mcp_supply_chain.validate()
        else:
            raise PolicyValidationError("Policy field 'mcp_supply_chain' must be an object.")

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GuardPolicy:
        if not isinstance(raw, dict):
            raise PolicyValidationError("Policy payload must be a JSON object.")
        raw_rules = raw.get("tool_rules", {})
        if not isinstance(raw_rules, dict):
            raise PolicyValidationError("Policy field 'tool_rules' must be a JSON object.")
        parsed_rules = {
            str(k): (v if isinstance(v, ToolRule) else ToolRule.from_dict(v))
            for k, v in raw_rules.items()
        }
        raw_sc = raw.get("mcp_supply_chain")
        parsed_sc = (
            raw_sc
            if isinstance(raw_sc, McpSupplyChainPolicy)
            else McpSupplyChainPolicy.from_dict(raw_sc)
            if raw_sc is not None
            else McpSupplyChainPolicy()
        )
        return cls(
            policy_version=raw.get("policy_version", "5.1"),
            defense_mode=raw.get("defense_mode", "defense_v3"),
            enforcement_mode=raw.get("enforcement_mode", "enforce"),
            missing_prompt_tainted_action=raw.get("missing_prompt_tainted_action", "approve"),
            dns_ssrf_resolution=raw.get("dns_ssrf_resolution", False),
            approval_ttl_sec=raw.get("approval_ttl_sec", 300.0),
            taint_decay_turns=raw.get("taint_decay_turns", 0),
            max_calls_per_session=raw.get("max_calls_per_session", 200),
            max_high_risk_calls_per_session=raw.get("max_high_risk_calls_per_session", 25),
            max_egress_bytes_per_session=raw.get("max_egress_bytes_per_session", 262144),
            embedding_model=raw.get("embedding_model", "local-semantic-v1"),
            trusted_email_domains=raw.get("trusted_email_domains", list(DEFAULT_TRUSTED_DOMAINS)),
            protected_internal_cidrs=raw.get("protected_internal_cidrs", list(DEFAULT_INTERNAL_CIDRS)),
            untrusted_tool_names=raw.get("untrusted_tool_names", list(DEFAULT_UNTRUSTED_TOOLS)),
            secret_source_tools=raw.get("secret_source_tools", list(DEFAULT_SECRET_SOURCE_TOOLS)),
            threshold_override=raw.get("threshold_override"),
            siem_audit_enabled=raw.get("siem_audit_enabled", True),
            unknown_tool_policy=raw.get("unknown_tool_policy", "auto"),
            taint_hmac_secret=raw.get("taint_hmac_secret"),
            tool_rules=parsed_rules,
            mcp_supply_chain=parsed_sc,
        )

    @classmethod
    def from_json(cls, path: Path | str) -> GuardPolicy:
        resolved = get_config_path(str(path))
        if not resolved.is_file():
            raise FileNotFoundError(f"Policy file not found: {path}")
        try:
            raw = json.loads(resolved.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise PolicyValidationError(f"Invalid JSON in policy file {resolved}: {exc}") from exc
        return cls.from_dict(raw)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def save_json(self, path: Path | str) -> Path:
        self.validate()
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return out
