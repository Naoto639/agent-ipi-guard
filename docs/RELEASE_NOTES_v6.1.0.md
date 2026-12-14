# Agent-IPI Guard v6.1.0 — 10-Second Onboarding (`ipi-guard init`), Official `mcp 2.x` (`MCPServer`) Support & PyPI Release Kit

**Agent-IPI Guard v6.1.0** keeps **zero third-party core runtime dependencies (`dependencies = []`)** while making setup effortless for Claude Code, Cursor, and official Python `mcp 2.x` (`MCPServer`) / `mcp 1.x` (`FastMCP`) developers.

### Highlights in `v6.1.0`
- **10-Second Onboarding & Safe Rollback**: New `ipi-guard init` and `ipi-guard uninstall` CLI commands (with `--dry-run`, `--global`, `--json`, automatic `.ipi-guard.bak` backups, strict idempotency, and lossless hook/config restoration).
- **Official `mcp 2.x` (`MCPServer`) + `mcp 1.x` (`FastMCP`) Support**: `protect_mcp_server()` now intercepts `@srv.tool()`, programmatic `srv.add_tool()`, and pre-registered tools idempotently across both `mcp>=2.0.0` and `mcp 1.x`, verified live in dual-matrix CI.
- **Cross-Platform Hardening (Linux / macOS / Windows `cp1252`)**: Mandatory UTF-8 MCP stdio handling in `MCPGuardProxy.serve_stdio()` and `StdioMcpUpstream`, fixed `wrap_mcp_config()` path matching inside `agent-ipi-guard`-named directories, and Python 3.10–3.13 Linux/Windows `mypy` strict parity.
- **Live Bilingual Docs & Verified Benchmarks**: Published MkDocs Material site at https://naoto639.github.io/agent-ipi-guard/ alongside the 3-panel empirical benchmark figure (`2,108` official InjecAgent + `810` live 7-model 4-regime runs + `40`-round adaptive PAIR red-teaming).

### Quick Start

```bash
pip install agent-ipi-guard
ipi-guard init --dry-run
ipi-guard init
ipi-guard doctor
```

### Verification Summary
- **Unit & Integration Tests**: `202 passed` (`>= 86%` coverage) across Ubuntu Python `3.10–3.13` & Windows Python `3.12`
- **Static Quality**: `ruff` 0 issues, `mypy --strict` 0 issues across all source modules
- **Zero-Dep Isolated Wheel Smoke**: Verified `--no-deps` installation outside repository (`doctor`, `init --dry-run`, `CaMeLRuntime`, `ConformalIntentRouter`, `Ed25519KeyPair`, RFC 6962 Merkle proofs, 10-invariant `verify_guard_policy`)
- **Upstream Official MCP SDK Matrix**: Verified live against both `mcp 2.x` (`MCPServer`) and `mcp 1.x` (`FastMCP`)
