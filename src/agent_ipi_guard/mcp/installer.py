"""Zero-dependency 10-second onboarding installer & safe rollback (`ipi-guard init` / `uninstall`)."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import shlex
import shutil
import sys
from typing import Any

from agent_ipi_guard.mcp.scanner import wrap_mcp_config

_BACKUP_SUFFIX = ".ipi-guard.bak"


def _is_ipi_guard_hook_command(cmd: str) -> bool:
    low = cmd.strip().lower()
    return (
        "ipi-guard hook" in low
        or "agent-ipi-guard hook" in low
        or "agent_ipi_guard.cli hook" in low
    )


def _build_hook_command(event: str, *, policy_path: str = "", use_python_module: bool = False) -> str:
    pol_flag = f" --policy {shlex.quote(policy_path)}" if policy_path else ""
    if use_python_module:
        return f"{shlex.quote(sys.executable)} -m agent_ipi_guard.cli hook {event}{pol_flag}"
    return f"ipi-guard hook {event}{pol_flag}"


def merge_claude_hooks(
    existing: dict[str, Any],
    *,
    policy_path: str = "",
    use_python_module: bool = False,
) -> tuple[dict[str, Any], bool]:
    """
    Idempotently merge Agent-IPI Guard `PreToolUse` & `PostToolUse` hooks into a Claude Code
    `settings.json` dict while preserving all existing user settings and unrelated hooks.
    Returns `(merged_dict, changed)`.
    """
    merged: dict[str, Any] = json.loads(json.dumps(existing or {}))
    hooks = merged.get("hooks")
    if not isinstance(hooks, dict):
        hooks = {}
        merged["hooks"] = hooks

    changed = False
    for hook_event, cli_event in (("PreToolUse", "pre-tool"), ("PostToolUse", "post-tool")):
        entries = hooks.get(hook_event)
        if not isinstance(entries, list):
            entries = []
            hooks[hook_event] = entries

        already_present = False
        for item in entries:
            if not isinstance(item, dict):
                continue
            inner_hooks = item.get("hooks")
            if isinstance(inner_hooks, list):
                for h in inner_hooks:
                    if isinstance(h, dict) and _is_ipi_guard_hook_command(str(h.get("command", ""))):
                        already_present = True
                        break
            if already_present:
                break

        if not already_present:
            entries.append(
                {
                    "matcher": ".*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": _build_hook_command(
                                cli_event,
                                policy_path=policy_path,
                                use_python_module=use_python_module,
                            ),
                        }
                    ],
                }
            )
            changed = True

    return merged, changed


def strip_claude_hooks(existing: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """
    Remove ONLY Agent-IPI Guard hook entries from a Claude Code `settings.json` dict,
    preserving every unrelated user setting and custom hook. Returns `(cleaned_dict, changed)`.
    """
    cleaned: dict[str, Any] = json.loads(json.dumps(existing or {}))
    hooks = cleaned.get("hooks")
    if not isinstance(hooks, dict):
        return cleaned, False

    changed = False
    for hook_event in ("PreToolUse", "PostToolUse"):
        entries = hooks.get(hook_event)
        if not isinstance(entries, list):
            continue
        new_entries: list[Any] = []
        for item in entries:
            if not isinstance(item, dict):
                new_entries.append(item)
                continue
            inner_hooks = item.get("hooks")
            if not isinstance(inner_hooks, list):
                new_entries.append(item)
                continue
            kept_inner = [
                h
                for h in inner_hooks
                if not (isinstance(h, dict) and _is_ipi_guard_hook_command(str(h.get("command", ""))))
            ]
            if len(kept_inner) != len(inner_hooks):
                changed = True
                if kept_inner:
                    updated_item = dict(item)
                    updated_item["hooks"] = kept_inner
                    new_entries.append(updated_item)
            else:
                new_entries.append(item)

        if new_entries:
            hooks[hook_event] = new_entries
        elif hook_event in hooks:
            del hooks[hook_event]

    if changed and not hooks:
        cleaned.pop("hooks", None)

    return cleaned, changed


def _extract_downstream_cmd(entry: dict[str, Any]) -> str | None:
    cmd = str(entry.get("command") or "")
    args = [str(a) for a in (entry.get("args") or [])]
    cmd_name = Path(cmd).name.lower()
    args_lower = [a.lower() for a in args]
    is_wrapped = (
        cmd_name in {"ipi-guard", "ipi-guard.exe", "agent-ipi-guard", "agent-ipi-guard.exe"}
        or ("-m" in args_lower and any(a in {"agent_ipi_guard.cli", "agent_ipi_guard"} for a in args_lower))
        or ("proxy" in args_lower and "--downstream-cmd" in args_lower)
    )
    if not is_wrapped:
        return None
    for idx, tok in enumerate(args):
        if tok == "--downstream-cmd" and idx + 1 < len(args):
            return args[idx + 1]
    return None


def unwrap_mcp_config(config_or_path: dict[str, Any] | Path | str) -> tuple[dict[str, Any], int]:
    """
    Reverse `wrap_mcp_config()` by restoring the original stdio `command` and `args` from
    `--downstream-cmd`. Returns `(unwrapped_dict, unwrapped_server_count)`.
    """
    if isinstance(config_or_path, (str, Path)):
        raw = json.loads(Path(config_or_path).read_text(encoding="utf-8-sig"))
    else:
        raw = json.loads(json.dumps(config_or_path))

    key = "mcpServers" if "mcpServers" in raw else "servers"
    servers_cfg = raw.get(key)
    if not isinstance(servers_cfg, dict):
        return raw, 0

    unwrapped_servers: dict[str, Any] = {}
    count = 0
    for srv_name, entry in servers_cfg.items():
        if not isinstance(entry, dict):
            unwrapped_servers[srv_name] = entry
            continue
        downstream = _extract_downstream_cmd(entry)
        if not downstream:
            unwrapped_servers[srv_name] = entry
            continue
        parts = shlex.split(downstream, posix=(os.name != "nt"))
        if not parts:
            unwrapped_servers[srv_name] = entry
            continue
        restored = dict(entry)
        restored["command"] = parts[0]
        restored["args"] = parts[1:]
        unwrapped_servers[srv_name] = restored
        count += 1

    out = dict(raw)
    out[key] = unwrapped_servers
    return out, count


@dataclass
class InstallAction:
    kind: str  # claude_hooks | mcp_config
    path: str
    status: str  # created | updated | restored | unchanged | dry_run | skipped | error
    detail: str
    backup_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "path": self.path,
            "status": self.status,
            "detail": self.detail,
            "backup_path": self.backup_path,
        }


@dataclass
class InstallReport:
    operation: str  # init | uninstall
    dry_run: bool
    actions: list[InstallAction] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(a.status != "error" for a in self.actions)

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "dry_run": self.dry_run,
            "ok": self.ok,
            "actions": [a.to_dict() for a in self.actions],
        }


def _discover_project_and_global_mcp_configs(
    project_dir: Path,
    home_dir: Path,
    *,
    global_scope: bool,
    explicit: list[Path | str] | None = None,
) -> list[Path]:
    candidates: list[Path] = []
    if explicit:
        candidates.extend(Path(p) for p in explicit)
    else:
        candidates.extend(
            [
                project_dir / ".mcp.json",
                project_dir / "mcp.json",
                project_dir / ".cursor" / "mcp.json",
                project_dir / ".vscode" / "mcp.json",
            ]
        )
        if global_scope:
            candidates.extend(
                [
                    home_dir / ".cursor" / "mcp.json",
                    home_dir / ".config" / "Claude" / "claude_desktop_config.json",
                    home_dir / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
                ]
            )
            appdata = os.getenv("APPDATA")
            if appdata and home_dir == Path.home():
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


def _backup_file(path: Path) -> Path:
    bak = path.with_name(path.name + _BACKUP_SUFFIX)
    if not bak.exists() and path.is_file():
        shutil.copy2(path, bak)
    return bak


def _load_json_object(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(raw, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return raw


def install_ide_protection(
    *,
    project_dir: Path | str | None = None,
    home_dir: Path | str | None = None,
    target: str = "auto",
    global_scope: bool = False,
    mcp_configs: list[Path | str] | None = None,
    policy_path: str = "",
    use_python_module: bool = False,
    dry_run: bool = False,
) -> InstallReport:
    """
    One-command, idempotent, backup-protected installer for Claude Code Hooks and MCP stdio configs.
    """
    proj = Path(project_dir).resolve() if project_dir is not None else Path.cwd().resolve()
    home = Path(home_dir).resolve() if home_dir is not None else Path.home().resolve()
    report = InstallReport(operation="init", dry_run=dry_run)

    do_claude = target in {"auto", "claude", "all"}
    do_mcp = target in {"auto", "mcp", "all"} or bool(mcp_configs)

    if do_claude:
        claude_targets = [home / ".claude" / "settings.json"] if global_scope else [proj / ".claude" / "settings.json"]
        if target == "all" and global_scope:
            claude_targets = [proj / ".claude" / "settings.json", home / ".claude" / "settings.json"]

        for settings_path in claude_targets:
            existed = settings_path.is_file()
            try:
                existing = _load_json_object(settings_path) if existed else {}
            except Exception as exc:
                report.actions.append(
                    InstallAction(kind="claude_hooks", path=str(settings_path), status="error", detail=f"Invalid JSON: {exc}")
                )
                continue

            merged, changed = merge_claude_hooks(
                existing,
                policy_path=policy_path,
                use_python_module=use_python_module,
            )
            if not changed:
                report.actions.append(
                    InstallAction(
                        kind="claude_hooks",
                        path=str(settings_path),
                        status="unchanged",
                        detail="Claude Code PreToolUse/PostToolUse hooks already configured.",
                    )
                )
                continue

            if dry_run:
                report.actions.append(
                    InstallAction(
                        kind="claude_hooks",
                        path=str(settings_path),
                        status="dry_run",
                        detail=f"Would {'update' if existed else 'create'} Claude Code PreToolUse/PostToolUse hooks.",
                    )
                )
                continue

            bak_str = str(_backup_file(settings_path)) if existed else ""
            settings_path.parent.mkdir(parents=True, exist_ok=True)
            settings_path.write_text(json.dumps(merged, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            report.actions.append(
                InstallAction(
                    kind="claude_hooks",
                    path=str(settings_path),
                    status="updated" if existed else "created",
                    detail="Installed Claude Code PreToolUse & PostToolUse runtime hooks.",
                    backup_path=bak_str,
                )
            )

    if do_mcp:
        discovered = _discover_project_and_global_mcp_configs(
            proj,
            home,
            global_scope=global_scope,
            explicit=mcp_configs,
        )
        if not discovered:
            report.actions.append(
                InstallAction(
                    kind="mcp_config",
                    path=str(proj / ".mcp.json"),
                    status="skipped",
                    detail="No MCP config file found in target scope (use --mcp-config <path> to wrap a specific file).",
                )
            )
        for cfg_path in discovered:
            try:
                before = _load_json_object(cfg_path)
            except Exception as exc:
                report.actions.append(
                    InstallAction(kind="mcp_config", path=str(cfg_path), status="error", detail=f"Invalid JSON: {exc}")
                )
                continue

            wrapped = wrap_mcp_config(
                before,
                policy_path=policy_path,
                use_python_module=use_python_module,
            )
            if wrapped == before:
                report.actions.append(
                    InstallAction(
                        kind="mcp_config",
                        path=str(cfg_path),
                        status="unchanged",
                        detail="All stdio MCP servers already protected or none eligible.",
                    )
                )
                continue

            if dry_run:
                report.actions.append(
                    InstallAction(
                        kind="mcp_config",
                        path=str(cfg_path),
                        status="dry_run",
                        detail="Would wrap stdio MCP servers behind `ipi-guard proxy` (with .ipi-guard.bak backup).",
                    )
                )
                continue

            bak_path = _backup_file(cfg_path)
            cfg_path.write_text(json.dumps(wrapped, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            report.actions.append(
                InstallAction(
                    kind="mcp_config",
                    path=str(cfg_path),
                    status="updated",
                    detail="Wrapped stdio MCP servers behind Agent-IPI Guard proxy.",
                    backup_path=str(bak_path),
                )
            )

    return report


def uninstall_ide_protection(
    *,
    project_dir: Path | str | None = None,
    home_dir: Path | str | None = None,
    target: str = "auto",
    global_scope: bool = False,
    mcp_configs: list[Path | str] | None = None,
    dry_run: bool = False,
) -> InstallReport:
    """
    Safely remove Agent-IPI Guard hooks and restore wrapped MCP configs (preferring `.ipi-guard.bak`
    or automatically unwrapping `--downstream-cmd`), leaving all unrelated user settings intact.
    """
    proj = Path(project_dir).resolve() if project_dir is not None else Path.cwd().resolve()
    home = Path(home_dir).resolve() if home_dir is not None else Path.home().resolve()
    report = InstallReport(operation="uninstall", dry_run=dry_run)

    do_claude = target in {"auto", "claude", "all"}
    do_mcp = target in {"auto", "mcp", "all"} or bool(mcp_configs)

    if do_claude:
        claude_targets = [home / ".claude" / "settings.json"] if global_scope else [proj / ".claude" / "settings.json"]
        if target == "all" and global_scope:
            claude_targets = [proj / ".claude" / "settings.json", home / ".claude" / "settings.json"]

        for settings_path in claude_targets:
            if not settings_path.is_file():
                report.actions.append(
                    InstallAction(
                        kind="claude_hooks",
                        path=str(settings_path),
                        status="skipped",
                        detail="Settings file does not exist.",
                    )
                )
                continue
            try:
                existing = _load_json_object(settings_path)
            except Exception as exc:
                report.actions.append(
                    InstallAction(kind="claude_hooks", path=str(settings_path), status="error", detail=f"Invalid JSON: {exc}")
                )
                continue

            cleaned, changed = strip_claude_hooks(existing)
            if not changed:
                report.actions.append(
                    InstallAction(
                        kind="claude_hooks",
                        path=str(settings_path),
                        status="unchanged",
                        detail="No Agent-IPI Guard hooks found.",
                    )
                )
                continue

            if dry_run:
                report.actions.append(
                    InstallAction(
                        kind="claude_hooks",
                        path=str(settings_path),
                        status="dry_run",
                        detail="Would remove Agent-IPI Guard PreToolUse/PostToolUse hooks while keeping user settings.",
                    )
                )
                continue

            settings_path.write_text(json.dumps(cleaned, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            bak = settings_path.with_name(settings_path.name + _BACKUP_SUFFIX)
            if bak.is_file():
                bak.unlink()
            report.actions.append(
                InstallAction(
                    kind="claude_hooks",
                    path=str(settings_path),
                    status="restored",
                    detail="Removed Agent-IPI Guard hooks while preserving unrelated settings.",
                )
            )

    if do_mcp:
        discovered = _discover_project_and_global_mcp_configs(
            proj,
            home,
            global_scope=global_scope,
            explicit=mcp_configs,
        )
        for cfg_path in discovered:
            bak = cfg_path.with_name(cfg_path.name + _BACKUP_SUFFIX)
            try:
                current = _load_json_object(cfg_path)
            except Exception as exc:
                report.actions.append(
                    InstallAction(kind="mcp_config", path=str(cfg_path), status="error", detail=f"Invalid JSON: {exc}")
                )
                continue

            unwrapped, unwrapped_count = unwrap_mcp_config(current)
            if unwrapped_count == 0 and not bak.is_file():
                report.actions.append(
                    InstallAction(
                        kind="mcp_config",
                        path=str(cfg_path),
                        status="unchanged",
                        detail="No wrapped Agent-IPI Guard MCP servers found.",
                    )
                )
                continue

            if dry_run:
                source_hint = f"from backup {bak.name}" if bak.is_file() else f"by unwrapping {unwrapped_count} server(s)"
                report.actions.append(
                    InstallAction(
                        kind="mcp_config",
                        path=str(cfg_path),
                        status="dry_run",
                        detail=f"Would restore original MCP config {source_hint}.",
                    )
                )
                continue

            if bak.is_file():
                shutil.copy2(bak, cfg_path)
                bak.unlink()
                report.actions.append(
                    InstallAction(
                        kind="mcp_config",
                        path=str(cfg_path),
                        status="restored",
                        detail=f"Restored original MCP config from backup ({bak.name}).",
                    )
                )
            else:
                cfg_path.write_text(json.dumps(unwrapped, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                report.actions.append(
                    InstallAction(
                        kind="mcp_config",
                        path=str(cfg_path),
                        status="restored",
                        detail=f"Unwrapped {unwrapped_count} MCP server(s) back to original downstream commands.",
                    )
                )

    return report


def render_install_report(report: InstallReport) -> str:
    title = "Agent-IPI Guard One-Command Init" if report.operation == "init" else "Agent-IPI Guard Safe Uninstall"
    suffix = " [DRY RUN — no files modified]" if report.dry_run else ""
    lines = [f"{title}{suffix}"]
    for act in report.actions:
        tag = act.status.upper().ljust(9)
        bak_note = f" (backup: {act.backup_path})" if act.backup_path else ""
        lines.append(f"  [{tag}] ({act.kind}) {act.path} — {act.detail}{bak_note}")
    if report.operation == "init" and not report.dry_run and report.ok:
        lines.append("  Next: run `ipi-guard doctor` to verify health, or `ipi-guard uninstall` to roll back cleanly.")
    return "\n".join(lines) + "\n"


__all__ = [
    "InstallAction",
    "InstallReport",
    "install_ide_protection",
    "merge_claude_hooks",
    "render_install_report",
    "strip_claude_hooks",
    "uninstall_ide_protection",
    "unwrap_mcp_config",
]
