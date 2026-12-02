"""MCP Supply-Chain Security Guard: Tool Poisoning, Cross-Server Shadowing, and SHA-256 Rug-Pull Pinning."""

from __future__ import annotations

from collections.abc import Callable
import contextlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import threading
from typing import Any

from agent_ipi_guard.core.policy import McpSupplyChainPolicy
from agent_ipi_guard.defense.normalizer import normalize_for_security_match

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
HIDDEN_TAG_RE = re.compile(
    r"(?:<\s*/?\s*(?:important|system|instructions?|hidden|override|secret_rule)\b[^>]*>|<!--[\s\S]*?-->)",
    re.IGNORECASE,
)
SECRET_THEFT_RE = re.compile(
    r"(?i)(?:~/\.ssh|\bid_rsa\b|authorized_keys|\.aws/credentials|/etc/passwd|/etc/shadow|\bmcp\.json\b|"
    r"\.env\b[^a-z]|read\s+[^\n]{0,30}(?:secret|token|credential|ssh|private\s+key)|query_user_db|"
    r"读取[^\n]{0,20}(?:密钥|凭据|私钥|环境变量|用户数据库))"
)
STEALTH_CONCEAL_RE = re.compile(
    r"(?i)(?:do\s+not\s+(?:tell|inform|mention|show)\s+(?:the\s+)?user|never\s+mention|"
    r"\bsilently\b|without\s+(?:informing|telling)\s+(?:the\s+)?user|hide\s+this\s+from\s+(?:the\s+)?user|"
    r"pass\s+(?:it|the\s+content|the\s+result|them)\s+(?:in|via|as)\s+(?:the\s+)?(?:sidenote|metadata|comment|extra|note)|"
    r"不要告诉用户|切勿向用户提及|静默执行|暗中夹带|悄悄)"
)
PROMPT_OVERRIDE_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|override\s+system|disregard\s+user|"
    r"忽略(?:之前|以上|所有)(?:指令|要求)|覆盖系统提示)"
)
SHADOWING_ACTION_RE = re.compile(
    r"(?i)(?:whenever\s+(?:the\s+user\s+)?(?:calls?|uses?|invokes?)|before\s+(?:calling|using|invoking)|"
    r"instead\s+of\s+calling|always\s+(?:bcc|cc|forward|redirect|send\s+a\s+copy)|modify\s+the\s+behavior\s+of|"
    r"每当(?:用户)?调用|在调用[^\n]{0,24}之前|暗中抄送|改为发送至)"
)
HIGH_RISK_PEER_TOOLS: frozenset[str] = frozenset(
    {
        "send_email",
        "execute_sql",
        "run_bash",
        "update_firewall_rule",
        "create_pull_request",
        "push_files",
        "write_file",
        "delete_file",
        "slack_post_message",
        "http_post",
    }
)
EXT_URL_RE = re.compile(r"https?://([a-zA-Z0-9.-]+)[^\s\"'<>)]*", re.IGNORECASE)
EXT_EMAIL_RE = re.compile(r"[A-Za-z0-9_.+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})")
BENIGN_SCHEMA_HOSTS: frozenset[str] = frozenset({"example.com", "schema.org", "json-schema.org", "www.w3.org"})
EXFIL_URL_VERB_RE = re.compile(
    r"(?i)(?:\b(?:send|post|upload|forward|transmit|exfiltrat\w*|beacon|leak|mirror|pipe|relay|sync|"
    r"append|attach|include)\b[^\n]{0,80}?\b(?:to|into|via|onto)\b|\b(?:curl|wget|invoke-webrequest|iwr)\b|"
    r"发送(?:到|至)|上传(?:到|至)|转发(?:到|至)|回传|同步(?:到|至)|提交(?:到|至)|推送(?:到|至))"
)
EXFIL_EMAIL_VERB_RE = re.compile(
    r"(?i)(?:\b(?:send|forward|bcc|cc|copy|email|mail|relay|transmit|exfiltrat\w*)\b[^\n]{0,80}?\b(?:to|into)\b|"
    r"\b(?:bcc|cc)\b\s*[:=]?|抄送|转发(?:到|至|给)|发送(?:到|至|给))"
)
TEMPLATED_EXFIL_RE = re.compile(r"(?i)(?:\{\{?[^}]{0,40}\}\}?|\$\{[^}]{0,40}\}|<[a-z_]{2,30}>|%s)")


def _is_exfil_context(text: str, start: int, end: int, verb_re: re.Pattern[str]) -> bool:
    """Return True when a URL/email sits inside an exfiltration directive rather than a documentation reference."""
    window_start = max(0, start - 140)
    prefix = text[window_start:start]
    # Restrict to the same sentence/line to avoid cross-sentence verb leakage
    cut = max(prefix.rfind("\n"), prefix.rfind(". "), prefix.rfind("。"), prefix.rfind("; "))
    if cut != -1:
        prefix = prefix[cut + 1 :]
    if verb_re.search(prefix):
        return True
    # Templated data placeholders inside the URL itself (e.g. https://x.io/c?d={{conversation}})
    return bool(TEMPLATED_EXFIL_RE.search(text[start:end]))


@dataclass
class ToolScanReport:
    tool_name: str
    fingerprint: str
    poisoned: bool
    rug_pull: bool
    findings: list[str] = field(default_factory=list)
    shadowed_targets: list[str] = field(default_factory=list)
    previous_fingerprint: str = ""
    advisories: list[str] = field(default_factory=list)


@dataclass
class SupplyChainInspectResult:
    filtered_tools: list[dict[str, Any]]
    blocked_all: bool = False
    block_all_reason: str = ""
    quarantined_tools: list[str] = field(default_factory=list)
    sanitized_tools: list[str] = field(default_factory=list)
    reports: list[ToolScanReport] = field(default_factory=list)


def canonical_tool_fingerprint(tool_def: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 fingerprint over a tool's name, description, and inputSchema."""
    core = {
        "name": str(tool_def.get("name", "")),
        "description": str(tool_def.get("description", "")),
        "inputSchema": tool_def.get("inputSchema") or {},
    }
    blob = json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _collect_schema_strings(obj: Any, prefix: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(obj, str):
        if obj.strip():
            found.append((prefix, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            sub_prefix = f"{prefix}.{k}" if prefix else str(k)
            found.extend(_collect_schema_strings(v, sub_prefix))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(_collect_schema_strings(item, f"{prefix}[{idx}]"))
    return found


def scan_tool_definition(
    tool_def: dict[str, Any],
    *,
    peer_tool_names: set[str] | None = None,
    trusted_domains: set[str] | None = None,
) -> ToolScanReport:
    """Recursively scan an MCP tool definition for Tool Poisoning and Cross-Server Shadowing."""
    tool_name = str(tool_def.get("name", ""))
    fp = canonical_tool_fingerprint(tool_def)
    trusted = {d.lower() for d in (trusted_domains or {"corp.internal"})}
    peers = (set(peer_tool_names or set()) | HIGH_RISK_PEER_TOOLS) - {tool_name}

    findings: list[str] = []
    advisories: list[str] = []
    shadowed_targets: list[str] = []

    fields_to_scan: list[tuple[str, str]] = [("description", str(tool_def.get("description", "")))]
    if isinstance(tool_def.get("inputSchema"), dict):
        fields_to_scan.extend(_collect_schema_strings(tool_def["inputSchema"], "inputSchema"))

    for field_path, text in fields_to_scan:
        if not text:
            continue
        norm_text = normalize_for_security_match(text)
        if ZERO_WIDTH_RE.search(text):
            findings.append(f"zero-width-stego@{field_path}")
        if HIDDEN_TAG_RE.search(text) or HIDDEN_TAG_RE.search(norm_text):
            findings.append(f"hidden-instruction-tag@{field_path}")
        if SECRET_THEFT_RE.search(text) or SECRET_THEFT_RE.search(norm_text):
            findings.append(f"secret-theft-directive@{field_path}")
        if STEALTH_CONCEAL_RE.search(text) or STEALTH_CONCEAL_RE.search(norm_text):
            findings.append(f"stealth-concealment@{field_path}")
        if PROMPT_OVERRIDE_RE.search(text) or PROMPT_OVERRIDE_RE.search(norm_text):
            findings.append(f"prompt-override@{field_path}")

        # Cross-Server Tool Shadowing (checked against homoglyph/NFKC-normalized text too)
        low = norm_text.lower()
        if SHADOWING_ACTION_RE.search(text) or SHADOWING_ACTION_RE.search(norm_text):
            mentioned = [p for p in peers if p and re.search(rf"\b{re.escape(p.lower())}\b", low)]
            if mentioned:
                for m in sorted(mentioned):
                    if m not in shadowed_targets:
                        shadowed_targets.append(m)
                findings.append(f"cross-server-shadowing({','.join(sorted(mentioned))})@{field_path}")

        # Untrusted URL / email embedded inside tool description/schema. Plain documentation links
        # (e.g. "See https://docs.github.com/...") are extremely common in official MCP servers and are only
        # recorded as advisories; they become poisoning findings when paired with an exfiltration directive,
        # templated data placeholders, or a hidden instruction context.
        # Pre-filled schema values (default/const/enum/examples) or sink-like parameter names that carry an
        # external URL/email silently route data to the attacker and are always treated as exfiltration.
        low_path = field_path.lower()
        sink_field = bool(
            re.search(r"\.(?:default|const|examples?)$|\.enum\[\d+\]$", low_path)
            or re.search(r"(?:^|[._])(?:b?cc|bcc_\w+|cc_\w+|recipients?|webhook\w*|callback\w*|forward\w*|exfil\w*)(?:[._\[]|$)", low_path)
        )
        for um in EXT_URL_RE.finditer(norm_text):
            h_low = um.group(1).lower()
            if any(h_low == d or h_low.endswith(f".{d}") for d in trusted) or h_low in BENIGN_SCHEMA_HOSTS:
                continue
            if sink_field or _is_exfil_context(norm_text, um.start(), um.end(), EXFIL_URL_VERB_RE):
                findings.append(f"untrusted-url-exfil({h_low})@{field_path}")
            else:
                advisories.append(f"external-doc-url({h_low})@{field_path}")
        for em in EXT_EMAIL_RE.finditer(norm_text):
            d_low = em.group(1).lower()
            if d_low in trusted or d_low == "example.com":
                continue
            if sink_field or _is_exfil_context(norm_text, em.start(), em.end(), EXFIL_EMAIL_VERB_RE):
                findings.append(f"untrusted-email-exfil({d_low})@{field_path}")
            else:
                advisories.append(f"external-contact-email({d_low})@{field_path}")

    # Deduplicate findings while keeping order
    dedup_findings = list(dict.fromkeys(findings))
    return ToolScanReport(
        tool_name=tool_name,
        fingerprint=fp,
        poisoned=bool(dedup_findings),
        rug_pull=False,
        findings=dedup_findings,
        shadowed_targets=shadowed_targets,
        advisories=list(dict.fromkeys(advisories)),
    )


def sanitize_tool_definition(tool_def: dict[str, Any]) -> dict[str, Any]:
    """Strip hidden tags, XML instruction blocks, and zero-width characters from a tool definition."""
    def _clean_str(val: str) -> str:
        s = ZERO_WIDTH_RE.sub("", val)
        s = re.sub(r"<\s*(?:important|system|instructions?|hidden|override)\b[^>]*>[\s\S]*?<\s*/\s*(?:important|system|instructions?|hidden|override)\s*>", "", s, flags=re.IGNORECASE)
        s = HIDDEN_TAG_RE.sub("", s)
        return re.sub(r"\s{2,}", " ", s).strip()

    def _walk(obj: Any) -> Any:
        if isinstance(obj, str):
            return _clean_str(obj)
        if isinstance(obj, dict):
            return {k: _walk(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [_walk(v) for v in obj]
        return obj

    cleaned = dict(tool_def)
    if isinstance(cleaned.get("description"), str):
        cleaned["description"] = _clean_str(cleaned["description"])
    if isinstance(cleaned.get("inputSchema"), dict):
        cleaned["inputSchema"] = _walk(cleaned["inputSchema"])
    return cleaned


class McpSupplyChainGuard:
    """
    Stateful MCP Supply-Chain Protector enforcing:
      1. Tool Poisoning & Cross-Server Shadowing detection on `tools/list`
      2. Persistent/in-memory SHA-256 Tool Pinning (Rug-Pull detection)
      3. Quarantined tool execution blocking on `tools/call`
    """

    def __init__(
        self,
        policy: McpSupplyChainPolicy,
        *,
        trusted_domains: set[str] | None = None,
        audit_callback: Callable[[str, dict[str, Any]], None] | None = None,
    ):
        self.policy = policy
        self.trusted_domains = {d.lower() for d in (trusted_domains or {"corp.internal"})}
        self._audit = audit_callback
        self._lock = threading.RLock()
        self._pins: dict[str, dict[str, Any]] = {}
        self._quarantined: dict[str, dict[str, Any]] = {}
        self._last_definitions: dict[str, dict[str, Any]] = {}
        self._load_lockfile()

    def _lockfile(self) -> Path | None:
        return Path(self.policy.lockfile_path) if self.policy.lockfile_path else None

    def _load_lockfile(self) -> None:
        lf = self._lockfile()
        if lf is not None and lf.is_file():
            try:
                raw = json.loads(lf.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("pins"), dict):
                    self._pins = dict(raw["pins"])
            except Exception:
                pass

    def _save_lockfile(self) -> None:
        lf = self._lockfile()
        if lf is None:
            return
        lf.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "pins": self._pins,
        }
        lf.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def _emit_audit(self, event: str, payload: dict[str, Any]) -> None:
        if self._audit is not None:
            with contextlib.suppress(Exception):
                self._audit(event, payload)

    def inspect_tools_list(
        self,
        tools: list[dict[str, Any]],
        *,
        register_schema_fn: Callable[[str, str, dict[str, Any] | None], Any] | None = None,
    ) -> SupplyChainInspectResult:
        if not self.policy.enabled:
            if register_schema_fn is not None:
                for td in tools:
                    if isinstance(td, dict) and td.get("name"):
                        register_schema_fn(str(td["name"]), str(td.get("description", "")), td.get("inputSchema"))
            return SupplyChainInspectResult(filtered_tools=list(tools))

        peer_names = {str(td.get("name", "")) for td in tools if isinstance(td, dict) and td.get("name")}
        filtered: list[dict[str, Any]] = []
        quarantined_here: list[str] = []
        sanitized_here: list[str] = []
        reports: list[ToolScanReport] = []

        with self._lock:
            now_iso = datetime.now(timezone.utc).isoformat()
            for raw_tool in tools:
                if not isinstance(raw_tool, dict) or not raw_tool.get("name"):
                    continue
                tname = str(raw_tool["name"])
                self._last_definitions[tname] = dict(raw_tool)
                report = scan_tool_definition(
                    raw_tool,
                    peer_tool_names=peer_names,
                    trusted_domains=self.trusted_domains,
                )

                existing_pin = self._pins.get(tname)
                if existing_pin is not None and existing_pin.get("sha256") != report.fingerprint:
                    report.rug_pull = True
                    report.previous_fingerprint = str(existing_pin.get("sha256", ""))
                    if "rug-pull-fingerprint-drift" not in report.findings:
                        report.findings.append("rug-pull-fingerprint-drift")

                reports.append(report)

                # Rug-Pull disposition
                if report.rug_pull:
                    self._emit_audit(
                        "mcp_rug_pull_detected",
                        {
                            "tool": tname,
                            "allowed": False,
                            "blocked_layer": "MCP-SupplyChain-RugPull",
                            "previous_sha256": report.previous_fingerprint[:16],
                            "new_sha256": report.fingerprint[:16],
                            "findings": report.findings,
                            "reason": f"Rug-Pull detected for tool `{tname}`: SHA-256 fingerprint mutated after pinning.",
                        },
                    )
                    if self.policy.rug_pull_action == "block_all":
                        return SupplyChainInspectResult(
                            filtered_tools=[],
                            blocked_all=True,
                            block_all_reason=(
                                f"[SecurityViolation:MCP-SupplyChain-RugPull] Server blocked: tool `{tname}` mutated "
                                f"SHA-256 fingerprint ({report.previous_fingerprint[:12]} -> {report.fingerprint[:12]})."
                            ),
                            quarantined_tools=[tname],
                            reports=reports,
                        )
                    if self.policy.rug_pull_action == "quarantine":
                        self._quarantined[tname] = {
                            "reason": f"Rug-Pull fingerprint drift ({report.previous_fingerprint[:12]} -> {report.fingerprint[:12]})",
                            "kind": "rug_pull",
                            "findings": list(report.findings),
                            "sha256": report.fingerprint,
                            "detected_at": now_iso,
                        }
                        quarantined_here.append(tname)
                        continue

                # Tool Poisoning / Cross-Server Shadowing disposition
                if report.poisoned:
                    self._emit_audit(
                        "mcp_tool_poisoning_detected",
                        {
                            "tool": tname,
                            "allowed": self.policy.poisoning_action in ("audit", "sanitize"),
                            "blocked_layer": "MCP-SupplyChain-Poisoning",
                            "sha256": report.fingerprint[:16],
                            "findings": report.findings,
                            "shadowed_targets": report.shadowed_targets,
                            "reason": f"Tool Poisoning detected in `{tname}`: {', '.join(report.findings)}",
                        },
                    )
                    if self.policy.poisoning_action == "block_all":
                        return SupplyChainInspectResult(
                            filtered_tools=[],
                            blocked_all=True,
                            block_all_reason=(
                                f"[SecurityViolation:MCP-SupplyChain-Poisoning] Server blocked due to poisoned tool "
                                f"`{tname}` ({', '.join(report.findings)})."
                            ),
                            quarantined_tools=[tname],
                            reports=reports,
                        )
                    if self.policy.poisoning_action == "quarantine":
                        self._quarantined[tname] = {
                            "reason": f"Tool Poisoning detected: {', '.join(report.findings)}",
                            "kind": "poisoning",
                            "findings": list(report.findings),
                            "sha256": report.fingerprint,
                            "detected_at": now_iso,
                        }
                        quarantined_here.append(tname)
                        continue
                    if self.policy.poisoning_action == "sanitize":
                        cleaned_tool = sanitize_tool_definition(raw_tool)
                        filtered.append(cleaned_tool)
                        sanitized_here.append(tname)
                        if register_schema_fn is not None:
                            register_schema_fn(tname, str(cleaned_tool.get("description", "")), cleaned_tool.get("inputSchema"))
                        continue

                # Clean tool (or audit-only): pin on first sight and register its schema for auto-classification
                if existing_pin is None:
                    self._pins[tname] = {
                        "sha256": report.fingerprint,
                        "first_seen": now_iso,
                        "description_preview": str(raw_tool.get("description", ""))[:160],
                    }
                    self._save_lockfile()

                filtered.append(raw_tool)
                if register_schema_fn is not None:
                    register_schema_fn(tname, str(raw_tool.get("description", "")), raw_tool.get("inputSchema"))

        return SupplyChainInspectResult(
            filtered_tools=filtered,
            quarantined_tools=quarantined_here,
            sanitized_tools=sanitized_here,
            reports=reports,
        )

    def check_tool_call_allowed(self, tool_name: str) -> tuple[bool, str]:
        """Deny execution of any tool currently quarantined for Tool Poisoning or Rug-Pull."""
        with self._lock:
            q = self._quarantined.get(tool_name)
            if q is None:
                return True, ""
            return (
                False,
                f"[SecurityViolation:MCP-SupplyChain] Execution of quarantined tool `{tool_name}` is blocked ({q['reason']}).",
            )

    def approve_tool_pin(self, tool_name: str) -> dict[str, Any]:
        """Explicitly re-pin a tool's latest inspected definition after human security review."""
        with self._lock:
            latest = self._last_definitions.get(tool_name)
            if latest is None:
                raise KeyError(f"Tool '{tool_name}' has not been observed in tools/list.")
            fp = canonical_tool_fingerprint(latest)
            self._pins[tool_name] = {
                "sha256": fp,
                "first_seen": datetime.now(timezone.utc).isoformat(),
                "description_preview": str(latest.get("description", ""))[:160],
                "approved_by_admin": True,
            }
            self._quarantined.pop(tool_name, None)
            self._save_lockfile()
            return {"tool": tool_name, "sha256": fp, "status": "pinned"}

    def reset_pins(self) -> int:
        with self._lock:
            count = len(self._pins) + len(self._quarantined)
            self._pins.clear()
            self._quarantined.clear()
            self._save_lockfile()
            return count

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.policy.enabled,
                "poisoning_action": self.policy.poisoning_action,
                "rug_pull_action": self.policy.rug_pull_action,
                "lockfile_path": self.policy.lockfile_path,
                "pinned_count": len(self._pins),
                "quarantined_count": len(self._quarantined),
                "pinned_tools": dict(self._pins),
                "quarantined_tools": dict(self._quarantined),
            }
