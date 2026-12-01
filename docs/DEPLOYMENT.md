# Deployment Guide

## 1. Python SDK (Zero Third-Party Dependencies)

```bash
pip install agent-ipi-guard
```

```python
from agent_ipi_guard import AgentIPIGuard, GuardPolicy

guard = AgentIPIGuard(policy=GuardPolicy.from_json("config/guard_policy.json"))
guard.start_session("Summarize /shared/report.html. Do not send email or query the database.")

@guard.protect_tool("send_email", on_block="raise")
async def send_email(to: str, subject: str, body: str) -> str:
    ...
```

## 2. Transparent MCP Stdio Proxy

Wrap any local stdio MCP server without changing client or server code:

```bash
ipi-guard proxy \
  --policy config/guard_policy.json \
  --downstream-cmd "python examples/demo_enterprise_mcp_server.py" \
  --siem-out logs/mcp_stdio_siem.jsonl
```

## 3. Production Multi-Session MCP HTTP Gateway

Install the `[server]` extra (`pip install "agent-ipi-guard[server]"`):

### Mode A: Multi-Server Multiplexer over Streamable HTTP (`/mcp`) with SQLite Persistence
```bash
ipi-guard gateway \
  --host 0.0.0.0 --port 8787 \
  --mcp-config .mcp.json \
  --store sqlite:///logs/gateway_state.db \
  --api-key "change-me-in-prod" \
  --session-ttl 1800 \
  --max-sessions 2048 \
  --siem-log logs/mcp_http_siem.jsonl
```

### Mode B: Forward to a Single Remote HTTP MCP Server
```bash
ipi-guard gateway \
  --host 0.0.0.0 --port 8787 \
  --upstream http \
  --upstream-url "http://internal-mcp.corp.local:9000/mcp" \
  --store redis://redis.corp.local:6379/0 \
  --api-key "change-me-in-prod"
```

### Mode C: Native Claude Code / Cursor Hooks (Zero Proxy Server)
```bash
# Print ready-to-paste .claude/settings.json hooks config
ipi-guard hook print-config --policy config/presets/dev_filesystem_shell.json
```

## 4. Docker & Docker Compose

```bash
# Build & launch unified control plane + MCP HTTP gateway on port 8765
docker compose up --build -d

# Check health
curl http://127.0.0.1:8765/health
```

## 5. Production Hardening Checklist

1. **Always enable gateway authentication** via `--api-key` or `IPI_GUARD_API_KEY` when binding `--host 0.0.0.0`; centralized fail-closed middleware protects `/mcp*`, `/metrics`, `/api/policy`, `/api/presets`, and `/api/gateway/*` using constant-time `secrets.compare_digest`.
2. **Enable persistent session & HITL approval storage** via `--store sqlite:///...` (zero deps) or `--store redis://...` (`[distributed]` extra) so taint state, one-shot HITL approvals, and budget counters survive restarts and scale across workers.
3. **Scrape Prometheus metrics** on `GET /metrics` and optionally install `agent-ipi-guard[otel]` for OpenTelemetry GenAI/MCP span export.
4. **Propagate taint across multi-agent hops** by configuring `taint_hmac_secret` and forwarding signed `X-IPI-Taint-Context` headers between downstream agent gateways.
