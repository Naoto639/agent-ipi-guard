# Contributing to Agent-IPI Guard

Thank you for your interest in contributing to **Agent-IPI Guard**!

## Local Development Setup

### 1. Python Backend & Core SDK

```bash
# Create an isolated virtual environment with uv
uv venv .venv --python 3.12
# Install package in editable mode with all optional extras and dev tools
uv pip install --python .venv/bin/python -e ".[all,dev]"
```

On Windows PowerShell:

```powershell
uv venv .venv --python 3.12
uv pip install --python .\.venv\Scripts\python.exe -e ".[all,dev]"
```

### 2. React + TypeScript Control Plane UI

```bash
cd frontend
pnpm install --frozen-lockfile
pnpm dev        # Vite dev server at http://127.0.0.1:5173 (proxies /api & /mcp -> :8765)
pnpm build      # Compiles production bundle directly into src/agent_ipi_guard/server/static/
```

## Mandatory Quality Gates

Before opening a pull request, ensure every check passes cleanly:

```bash
ruff check src/agent_ipi_guard tests examples benchmarks/external
mypy src/agent_ipi_guard
pytest --cov=agent_ipi_guard
cd frontend && pnpm typecheck && pnpm build
```

## Architecture Guidelines

- Keep `agent_ipi_guard.core`, `agent_ipi_guard.defense.gateway`, `agent_ipi_guard.sdk`, and `agent_ipi_guard.mcp.proxy` **zero third-party dependency** so `pip install agent-ipi-guard` remains ultra-lightweight.
- Maintain strict acyclic module layering: `core -> defense -> sdk -> mcp -> benchmark -> server`.
- Any new defense rule or multimodal sanitizer pattern **must** include both an attack regression case and a benign zero-false-positive (`0.0% FPR`) control test.
