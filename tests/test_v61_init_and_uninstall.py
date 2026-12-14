"""Tests for zero-dependency `ipi-guard init` and `ipi-guard uninstall` onboarding & rollback."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agent_ipi_guard.cli import main as cli_main
from agent_ipi_guard.mcp.installer import (
    install_ide_protection,
    merge_claude_hooks,
    strip_claude_hooks,
    uninstall_ide_protection,
    unwrap_mcp_config,
)
from agent_ipi_guard.mcp.scanner import wrap_mcp_config


def test_merge_and_strip_claude_hooks_preserve_user_settings_and_idempotency() -> None:
    user_settings = {
        "theme": "dark",
        "permissions": {"allow": ["Read"]},
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [{"type": "command", "command": "my-custom-linter --check"}],
                }
            ]
        },
    }

    merged, changed1 = merge_claude_hooks(user_settings)
    assert changed1 is True
    assert merged["theme"] == "dark"
    assert len(merged["hooks"]["PreToolUse"]) == 2
    assert len(merged["hooks"]["PostToolUse"]) == 1

    # Idempotent second merge
    merged2, changed2 = merge_claude_hooks(merged)
    assert changed2 is False
    assert merged2 == merged

    # Safe strip removes ONLY Agent-IPI Guard hooks and keeps custom hooks & settings
    stripped, strip_changed = strip_claude_hooks(merged2)
    assert strip_changed is True
    assert stripped["theme"] == "dark"
    assert stripped["permissions"] == {"allow": ["Read"]}
    assert len(stripped["hooks"]["PreToolUse"]) == 1
    assert stripped["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == "my-custom-linter --check"
    assert "PostToolUse" not in stripped["hooks"]

    # Second strip is a no-op
    stripped2, strip_changed2 = strip_claude_hooks(stripped)
    assert strip_changed2 is False
    assert stripped2 == stripped


def test_unwrap_mcp_config_reverses_both_cli_and_python_module_wrappers() -> None:
    orig = {
        "mcpServers": {
            "fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]},
            "remote": {"url": "https://mcp.example.com/mcp"},
        }
    }

    wrapped_cli = wrap_mcp_config(orig, use_python_module=False)
    assert wrapped_cli["mcpServers"]["fs"]["command"] == "ipi-guard"
    unwrapped_cli, cnt1 = unwrap_mcp_config(wrapped_cli)
    assert cnt1 == 1
    assert unwrapped_cli["mcpServers"]["fs"]["command"] == "npx"
    assert unwrapped_cli["mcpServers"]["fs"]["args"] == ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]
    assert unwrapped_cli["mcpServers"]["remote"] == orig["mcpServers"]["remote"]

    wrapped_py = wrap_mcp_config(orig, use_python_module=True)
    unwrapped_py, cnt2 = unwrap_mcp_config(wrapped_py)
    assert cnt2 == 1
    assert unwrapped_py["mcpServers"]["fs"]["command"] == "npx"
    assert unwrapped_py["mcpServers"]["fs"]["args"] == ["-y", "@modelcontextprotocol/server-filesystem", "/workspace"]


def test_install_and_uninstall_ide_protection_end_to_end_with_dry_run_and_backups(tmp_path: Path) -> None:
    proj = tmp_path / "workspace"
    home = tmp_path / "fake_home"
    proj.mkdir()
    home.mkdir()

    mcp_file = proj / ".mcp.json"
    orig_mcp = {
        "mcpServers": {
            "docs": {"command": "python", "args": ["docs_mcp.py"]},
        }
    }
    mcp_file.write_text(json.dumps(orig_mcp, indent=2), encoding="utf-8")

    # 1. Dry-run touches nothing on disk
    dry = install_ide_protection(project_dir=proj, home_dir=home, dry_run=True)
    assert dry.ok is True
    assert all(a.status == "dry_run" for a in dry.actions)
    assert not (proj / ".claude" / "settings.json").exists()
    assert json.loads(mcp_file.read_text(encoding="utf-8")) == orig_mcp

    # 2. Real init creates .claude/settings.json and wraps .mcp.json with backup
    res = install_ide_protection(project_dir=proj, home_dir=home)
    assert res.ok is True
    settings_file = proj / ".claude" / "settings.json"
    assert settings_file.is_file()
    wrapped_on_disk = json.loads(mcp_file.read_text(encoding="utf-8"))
    assert wrapped_on_disk["mcpServers"]["docs"]["command"] == "ipi-guard"
    bak_file = proj / ".mcp.json.ipi-guard.bak"
    assert bak_file.is_file()

    # 3. Second init is strictly idempotent
    res2 = install_ide_protection(project_dir=proj, home_dir=home)
    assert res2.ok is True
    assert all(a.status == "unchanged" for a in res2.actions)

    # 4. Uninstall restores .mcp.json from backup and strips hooks cleanly
    un = uninstall_ide_protection(project_dir=proj, home_dir=home)
    assert un.ok is True
    assert json.loads(mcp_file.read_text(encoding="utf-8")) == orig_mcp
    assert not bak_file.exists()
    cleaned_settings = json.loads(settings_file.read_text(encoding="utf-8"))
    assert "hooks" not in cleaned_settings

    # 5. Uninstall works even if backup file was manually deleted (falls back to unwrap)
    install_ide_protection(project_dir=proj, home_dir=home, target="mcp")
    bak_file.unlink()
    un_no_bak = uninstall_ide_protection(project_dir=proj, home_dir=home, target="mcp")
    assert un_no_bak.ok is True
    assert json.loads(mcp_file.read_text(encoding="utf-8")) == orig_mcp

    # 6. Global scope writes only to isolated fake_home when home_dir is passed
    glob_res = install_ide_protection(project_dir=proj, home_dir=home, target="claude", global_scope=True)
    assert glob_res.ok is True
    assert (home / ".claude" / "settings.json").is_file()


def test_cli_init_and_uninstall_commands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    proj = tmp_path / "cli_proj"
    proj.mkdir()
    mcp_file = proj / ".mcp.json"
    mcp_file.write_text(
        json.dumps({"mcpServers": {"local": {"command": "python", "args": ["srv.py"]}}}),
        encoding="utf-8",
    )

    cli_main(["init", "--project-dir", str(proj), "--dry-run", "--json"])
    dry_out = json.loads(capsys.readouterr().out)
    assert dry_out["ok"] is True and dry_out["dry_run"] is True

    cli_main(["init", "--project-dir", str(proj)])
    text_out = capsys.readouterr().out
    assert "One-Command Init" in text_out
    assert (proj / ".claude" / "settings.json").is_file()

    cli_main(["uninstall", "--project-dir", str(proj), "--json"])
    un_out = json.loads(capsys.readouterr().out)
    assert un_out["ok"] is True and un_out["operation"] == "uninstall"
    assert json.loads(mcp_file.read_text(encoding="utf-8"))["mcpServers"]["local"]["command"] == "python"

    # Regression: Windows PowerShell 5.1 UTF-8 BOM JSON files must work seamlessly
    bom_proj = tmp_path / "bom_proj"
    bom_proj.mkdir()
    bom_mcp = bom_proj / ".mcp.json"
    bom_mcp.write_bytes(b"\xef\xbb\xbf" + json.dumps({"mcpServers": {"s": {"command": "python", "args": ["a.py"]}}}).encode("utf-8"))
    res_bom = install_ide_protection(project_dir=bom_proj, home_dir=tmp_path / "h")
    assert res_bom.ok is True
    assert json.loads(bom_mcp.read_text(encoding="utf-8-sig"))["mcpServers"]["s"]["command"] == "ipi-guard"
