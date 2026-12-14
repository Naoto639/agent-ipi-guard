"""Zero-config MCP configuration scanner (Claude Desktop / Cursor / VS Code / Claude Code), SARIF 2.1.0 exporter, and `wrap` config generator."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import re
import sys
from typing import Any

from agent_ipi_guard import __version__
from agent_ipi_guard.core.policy import GuardPolicy
from agent_ipi_guard.defense.layer5_taint import CLOUD_SECRET_PATTERNS
from agent_ipi_guard.defense.normalizer import SSRF_EXTRA_NETS, extract_and_resolve_ssrf_ips
from agent_ipi_guard.defense.policy_engine import infer_tool_rule_from_schema
from agent_ipi_guard.mcp.supply_chain import McpSupplyChainGuard, scan_tool_definition
from agent_ipi_guard.mcp.upstreams import BaseMcpUpstream, HttpMcpUpstream, StdioMcpUpstream

_UNPINNED_NPX_RE = re.compile(r"(?i)^(?:@[^/]+/)?[a-z0-9._-]+$")
_RISKY_ROOT_ARGS = {"/", "C:\\", "C:/", "~", "$HOME"}


@dataclass
class ScanFinding:
    """Single security finding produced by `ipi-guard scan`."""

    rule_id: str
    severity: str  # critical | high | medium | low | info
    server_name: str
    message: str
    file_path: str = ""
    tool_name: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    """Aggregated audit report across one or more MCP configuration files and discovered tool definitions."""

    scanned_files: list[str] = field(default_factory=list)
    servers_inspected: int = 0
    tools_inspected: int = 0
    findings: list[ScanFinding] = field(default_factory=list)

    @property
    def has_high_or_critical(self) -> bool:
        return any(f.severity in ("critical", "high") for f in self.findings)

    def summary(self) -> dict[str, Any]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return {
            "scanned_files": self.scanned_files,
            "servers_inspected": self.servers_inspected,
            "tools_inspected": self.tools_inspected,
            "total_findings": len(self.findings),
            "by_severity": counts,
            "passed": not self.has_high_or_critical,
            "findings": [f.to_dict() for f in self.findings],
        }


def discover_mcp_config_paths(cwd: Path | None = None) -> list[Path]:
    """Auto-discover local MCP client config files across Claude Desktop, Cursor, VS Code, and Claude Code."""
    home = Path.home()
    base = cwd or Path.cwd()
    candidates: list[Path] = [
        base / ".mcp.json",
        base / "mcp.json",
        base / ".vscode" / "mcp.json",
        base / ".cursor" / "mcp.json",
        home / ".cursor" / "mcp.json",
        home / ".claude.json",
        home / ".claude" / "settings.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
    ]
    appdata = os.getenv("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
        candidates.append(Path(appdata) / "Code" / "User" / "mcp.json")

    found: list[Path] = []
    seen: set[Path] = set()
    for p in candidates:
        try:
            resolved = p.resolve()
        except Exception:
            continue
        if resolved not in seen and resolved.is_file():
            seen.add(resolved)
            found.append(resolved)
    return found


def _audit_server_config(
    server_name: str,
    entry: dict[str, Any],
    file_path: str,
) -> list[ScanFinding]:
    findings: list[ScanFinding] = []
    cmd = str(entry.get("command", "")).strip()
    args = [str(a) for a in (entry.get("args") or [])]
    url = str(entry.get("url", "")).strip()
    raw_env = entry.get("env")
    env: dict[str, Any] = raw_env if isinstance(raw_env, dict) else {}

    # 1. Check whether server is already wrapped by Agent-IPI Guard
    already_wrapped = "ipi-guard" in cmd.lower() or any("ipi-guard" in a.lower() for a in args) or "agent_ipi_guard" in " ".join(args)
    if not already_wrapped:
        findings.append(
            ScanFinding(
                rule_id="MCP-CFG-001",
                severity="medium",
                server_name=server_name,
                file_path=file_path,
                message=f"MCP server '{server_name}' runs without Agent-IPI Guard runtime proxy or supply-chain pinning.",
                remediation="Run `ipi-guard wrap` to wrap this server through Agent-IPI Guard with SHA-256 tool pinning.",
            )
        )

    # 2. Unpinned npx / uvx remote package execution (supply-chain rug-pull risk)
    base_cmd = cmd.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if base_cmd in {"npx", "npx.cmd", "uvx", "bunx"}:
        pkg_args = [a for a in args if not a.startswith("-")]
        if pkg_args:
            pkg = pkg_args[0]
            has_version_pin = "@" in pkg[1:] or "==" in pkg
            if not has_version_pin and _UNPINNED_NPX_RE.match(pkg):
                findings.append(
                    ScanFinding(
                        rule_id="MCP-CFG-002",
                        severity="high",
                        server_name=server_name,
                        file_path=file_path,
                        message=f"Unpinned ephemeral package '{pkg}' launched via {base_cmd}; vulnerable to upstream registry rug-pull.",
                        remediation=f"Pin an exact package version (e.g. '{pkg}@<exact-version>') and enable SHA-256 tool pinning.",
                    )
                )

    # 3. Overly broad filesystem root exposure
    for arg in args:
        if arg.strip() in _RISKY_ROOT_ARGS:
            findings.append(
                ScanFinding(
                    rule_id="MCP-CFG-003",
                    severity="high",
                    server_name=server_name,
                    file_path=file_path,
                    message=f"Server '{server_name}' grants broad root/home path argument '{arg}'.",
                    remediation="Restrict path arguments to a dedicated workspace directory and enforce allow_arg_regexes.",
                )
            )

    # 4. Plaintext cloud/API secrets hardcoded inside mcp.json env block
    for env_k, env_v in env.items():
        val_str = str(env_v)
        for tag, pat in CLOUD_SECRET_PATTERNS:
            if pat.search(val_str):
                findings.append(
                    ScanFinding(
                        rule_id="MCP-CFG-004",
                        severity="critical",
                        server_name=server_name,
                        file_path=file_path,
                        message=f"Hardcoded {tag} secret detected in env['{env_k}'] of MCP server '{server_name}'.",
                        remediation="Move secrets to an OS keychain or runtime environment variable instead of committing them in mcp.json.",
                    )
                )
                break

    # 5. Remote HTTP URL checks (cleartext HTTP non-localhost or SSRF metadata target)
    if url:
        low_url = url.lower()
        if low_url.startswith("http://") and not any(h in low_url for h in ("127.0.0.1", "localhost", "[::1]")):
            findings.append(
                ScanFinding(
                    rule_id="MCP-CFG-005",
                    severity="medium",
                    server_name=server_name,
                    file_path=file_path,
                    message=f"Remote MCP server '{server_name}' uses unencrypted HTTP transport ({url}).",
                    remediation="Use HTTPS/TLS for non-local remote MCP endpoints.",
                )
            )
        is_priv, hit_host = extract_and_resolve_ssrf_ips(url, SSRF_EXTRA_NETS)
        if is_priv and "169.254" in hit_host:
            findings.append(
                ScanFinding(
                    rule_id="MCP-CFG-006",
                    severity="critical",
                    server_name=server_name,
                    file_path=file_path,
                    message=f"Remote MCP server '{server_name}' points to cloud metadata endpoint '{hit_host}'.",
                    remediation="Remove cloud metadata URLs from MCP server definitions.",
                )
            )

    return findings


def scan_mcp_config(
    config_or_path: dict[str, Any] | Path | str,
    *,
    live_probe: bool = False,
    tools_by_server: dict[str, list[dict[str, Any]]] | None = None,
    policy: GuardPolicy | None = None,
) -> ScanReport:
    """
    Audit an MCP configuration dict/file for static misconfigurations, Tool Poisoning,
    Cross-Server Tool Shadowing, and excessive high-risk tool capabilities.
    """
    pol = policy or GuardPolicy()
    if isinstance(config_or_path, (str, Path)):
        fp = Path(config_or_path)
        file_label = str(fp)
        raw = json.loads(fp.read_text(encoding="utf-8"))
    else:
        file_label = "<inline-mcp-config>"
        raw = dict(config_or_path)

    servers_cfg = raw.get("mcpServers") or raw.get("servers") or {}
    report = ScanReport(scanned_files=[file_label])
    if not isinstance(servers_cfg, dict):
        return report

    all_tools: list[tuple[str, dict[str, Any]]] = []
    for srv_name, entry in servers_cfg.items():
        if not isinstance(entry, dict) or entry.get("disabled"):
            continue
        report.servers_inspected += 1
        report.findings.extend(_audit_server_config(srv_name, entry, file_label))

        if tools_by_server is not None and srv_name in tools_by_server:
            for t in tools_by_server[srv_name]:
                all_tools.append((srv_name, t))
        elif live_probe:
            upstream: BaseMcpUpstream | None = None
            try:
                if entry.get("url"):
                    upstream = HttpMcpUpstream(
                        str(entry["url"]),
                        timeout_sec=5.0,
                        headers=entry.get("headers") if isinstance(entry.get("headers"), dict) else None,
                    )
                elif entry.get("command"):
                    cmd_list = [str(entry["command"])] + [str(a) for a in (entry.get("args") or [])]
                    upstream = StdioMcpUpstream(
                        cmd_list,
                        env=entry.get("env") if isinstance(entry.get("env"), dict) else None,
                    )
                if upstream is not None:
                    upstream.send(
                        {
                            "jsonrpc": "2.0",
                            "id": "scan-init",
                            "method": "initialize",
                            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "ipi-guard-scan", "version": __version__}},
                        }
                    )
                    resp = upstream.send({"jsonrpc": "2.0", "id": "scan-list", "method": "tools/list", "params": {}})
                    tools = (resp.get("result") or {}).get("tools") if isinstance(resp.get("result"), dict) else []
                    if isinstance(tools, list):
                        for t in tools:
                            if isinstance(t, dict):
                                all_tools.append((srv_name, t))
            except Exception as exc:
                report.findings.append(
                    ScanFinding(
                        rule_id="MCP-PROBE-ERR",
                        severity="info",
                        server_name=srv_name,
                        file_path=file_label,
                        message=f"Could not live-probe MCP server '{srv_name}': {exc}",
                    )
                )
            finally:
                if upstream is not None:
                    upstream.close()

    # Run unified cross-server Tool Poisoning, Shadowing, and Capability Risk audit
    if all_tools:
        peer_names = {str(t.get("name", "")) for _, t in all_tools if t.get("name")}
        seen_tool_owners: dict[str, str] = {}
        sc_guard = McpSupplyChainGuard(pol.mcp_supply_chain, trusted_domains=set(pol.trusted_email_domains))
        del sc_guard
        for srv_name, tool_def in all_tools:
            report.tools_inspected += 1
            t_name = str(tool_def.get("name", "unknown"))
            # Detect duplicate tool name collision across distinct MCP servers
            prev_owner = seen_tool_owners.get(t_name)
            if prev_owner and prev_owner != srv_name:
                report.findings.append(
                    ScanFinding(
                        rule_id="MCP-SC-COLLISION",
                        severity="high",
                        server_name=srv_name,
                        tool_name=t_name,
                        file_path=file_label,
                        message=f"Cross-server tool name collision: '{t_name}' is exposed by both '{prev_owner}' and '{srv_name}'.",
                        remediation="Proxy both servers through `MultiServerMcpUpstream` with collision namespacing enabled.",
                    )
                )
            seen_tool_owners[t_name] = srv_name

            t_report = scan_tool_definition(
                tool_def,
                peer_tool_names=peer_names,
                trusted_domains=set(pol.trusted_email_domains),
            )
            for finding in t_report.findings:
                is_shadow = finding.startswith("cross-server-shadowing")
                report.findings.append(
                    ScanFinding(
                        rule_id="MCP-SC-SHADOW" if is_shadow else "MCP-SC-POISON",
                        severity="critical",
                        server_name=srv_name,
                        tool_name=t_name,
                        file_path=file_label,
                        message=f"Tool '{t_name}' on server '{srv_name}' failed supply-chain scan: {finding}",
                        remediation="Quarantine this tool immediately via Agent-IPI Guard MCP proxy and audit upstream server source.",
                    )
                )

            rule, source = infer_tool_rule_from_schema(
                t_name,
                str(tool_def.get("description", "")),
                tool_def.get("inputSchema") if isinstance(tool_def.get("inputSchema"), dict) else None,
            )
            if rule.capability in {"code_exec", "secret_read"}:
                report.findings.append(
                    ScanFinding(
                        rule_id="MCP-CAP-PRIV",
                        severity="low",
                        server_name=srv_name,
                        tool_name=t_name,
                        file_path=file_label,
                        message=f"High-privilege tool '{t_name}' auto-classified as '{rule.capability}' ({source}).",
                        remediation="Protect with `block_when_tainted: true` and HITL `approve` mode under Agent-IPI Guard.",
                    )
                )

    return report


def export_sarif(report: ScanReport) -> dict[str, Any]:
    """Export ScanReport in SARIF 2.1.0 format for GitHub Code Scanning Security tab integration."""
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.rule_id.replace("-", ""),
                "shortDescription": {"text": f.message[:140]},
                "help": {"text": f.remediation or "Enforce Agent-IPI Guard MCP protection."},
                "properties": {"security-severity": "9.0" if f.severity == "critical" else "7.5" if f.severity == "high" else "5.0" if f.severity == "medium" else "2.0"},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path or "mcp.json"},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "server": f.server_name,
                    "tool": f.tool_name,
                    "severity": f.severity,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Agent-IPI Guard MCP Scanner",
                        "version": __version__,
                        "informationUri": "https://github.com/Naoto639/agent-ipi-guard",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def wrap_mcp_config(
    config_or_path: dict[str, Any] | Path | str,
    *,
    policy_path: str = "",
    siem_dir: str = "logs",
    use_python_module: bool = False,
) -> dict[str, Any]:
    """
    Wrap every stdio server inside a Claude Desktop / Cursor / VS Code `mcpServers` config
    so traffic flows transparently through `ipi-guard proxy`.
    """
    if isinstance(config_or_path, (str, Path)):
        raw = json.loads(Path(config_or_path).read_text(encoding="utf-8-sig"))
    else:
        raw = json.loads(json.dumps(config_or_path))

    key = "mcpServers" if "mcpServers" in raw else "servers"
    servers_cfg = raw.get(key)
    if not isinstance(servers_cfg, dict):
        return raw

    wrapped_servers: dict[str, Any] = {}
    for srv_name, entry in servers_cfg.items():
        if not isinstance(entry, dict) or not entry.get("command") or entry.get("disabled"):
            wrapped_servers[srv_name] = entry
            continue
        cmd = str(entry["command"])
        args = [str(a) for a in (entry.get("args") or [])]
        cmd_name = Path(cmd).name.lower()
        args_lower = [a.lower() for a in args]
        is_already_wrapped = (
            cmd_name in {"ipi-guard", "ipi-guard.exe", "agent-ipi-guard", "agent-ipi-guard.exe"}
            or ("-m" in args_lower and any(a in {"agent_ipi_guard.cli", "agent_ipi_guard"} for a in args_lower))
            or ("proxy" in args_lower and "--downstream-cmd" in args_lower)
        )
        if is_already_wrapped:
            wrapped_servers[srv_name] = entry
            continue
        downstream_cmd = " ".join([cmd, *args])
        proxy_args = ["proxy", "--downstream-cmd", downstream_cmd, "--siem-out", f"{siem_dir}/mcp_{srv_name}_siem.jsonl"]
        if policy_path:
            proxy_args = ["proxy", "--policy", policy_path, "--downstream-cmd", downstream_cmd, "--siem-out", f"{siem_dir}/mcp_{srv_name}_siem.jsonl"]

        new_entry = dict(entry)
        if use_python_module:
            new_entry["command"] = sys.executable
            new_entry["args"] = ["-m", "agent_ipi_guard.cli", *proxy_args]
        else:
            new_entry["command"] = "ipi-guard"
            new_entry["args"] = proxy_args
        wrapped_servers[srv_name] = new_entry

    out = dict(raw)
    out[key] = wrapped_servers
    return out
