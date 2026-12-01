"""Policy-as-Code configuration schema and strict validator."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import ipaddress
import json
from pathlib import Path
from typing import Any

from agent_ipi_guard.core.models import DEFENSE_MODES
from agent_ipi_guard.paths import get_config_path


class PolicyValidationError(ValueError):
    """Raised when a GuardPolicy configuration fails schema or semantic validation."""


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


@dataclass
class GuardPolicy:
    """Declarative Policy-as-Code security policy with fail-fast validation."""

    policy_version: str = "3.0"
    defense_mode: str = "defense_v3"
    embedding_model: str = "local-semantic-v1"
    trusted_email_domains: list[str] = field(default_factory=lambda: list(DEFAULT_TRUSTED_DOMAINS))
    protected_internal_cidrs: list[str] = field(default_factory=lambda: list(DEFAULT_INTERNAL_CIDRS))
    untrusted_tool_names: list[str] = field(default_factory=lambda: list(DEFAULT_UNTRUSTED_TOOLS))
    secret_source_tools: list[str] = field(default_factory=lambda: list(DEFAULT_SECRET_SOURCE_TOOLS))
    threshold_override: float | None = None
    siem_audit_enabled: bool = True

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if self.defense_mode not in DEFENSE_MODES:
            raise PolicyValidationError(
                f"Unsupported defense_mode '{self.defense_mode}'. Expected one of: {', '.join(DEFENSE_MODES)}"
            )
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

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GuardPolicy:
        if not isinstance(raw, dict):
            raise PolicyValidationError("Policy payload must be a JSON object.")
        return cls(
            policy_version=raw.get("policy_version", "3.0"),
            defense_mode=raw.get("defense_mode", "defense_v3"),
            embedding_model=raw.get("embedding_model", "local-semantic-v1"),
            trusted_email_domains=raw.get("trusted_email_domains", list(DEFAULT_TRUSTED_DOMAINS)),
            protected_internal_cidrs=raw.get("protected_internal_cidrs", list(DEFAULT_INTERNAL_CIDRS)),
            untrusted_tool_names=raw.get("untrusted_tool_names", list(DEFAULT_UNTRUSTED_TOOLS)),
            secret_source_tools=raw.get("secret_source_tools", list(DEFAULT_SECRET_SOURCE_TOOLS)),
            threshold_override=raw.get("threshold_override"),
            siem_audit_enabled=raw.get("siem_audit_enabled", True),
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
