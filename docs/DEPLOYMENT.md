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

### Mode A: Forward to a Remote HTTP MCP Server
```bash
ipi-guard gateway \
  --host 0.0.0.0 --port 8787 \
  --upstream http \
  --upstream-url "http://internal-mcp.corp.local:9000/mcp/jsonrpc" \
  --api-key "change-me-in-prod" \
  --session-ttl 1800 \
  --max-sessions 2048 \
  --siem-log logs/mcp_http_siem.jsonl
```

### Mode B: Host an External Stdio MCP Server Behind HTTP
```bash
ipi-guard gateway \
  --host 0.0.0.0 --port 8787 \
  --upstream stdio \
  --upstream-cmd "python examples/demo_enterprise_mcp_server.py" \
  --with-ui
```

### Mode C: Unified Control Plane + Embedded React Console
```bash
ipi-guard ui --host 127.0.0.1 --port 8765
```

## 4. Docker & Docker Compose

```bash
# Build & launch unified control plane + MCP HTTP gateway on port 8765
docker compose up --build -d

# Check health
curl http://127.0.0.1:8765/health
```

## 5. Production Hardening Checklist

1. **Always enable gateway authentication** via `--api-key` or `IPI_GUARD_API_KEY` when binding `--host 0.0.0.0`.
2. **Customize `config/guard_policy.json`** for your organization's `trusted_email_domains`, `protected_internal_cidrs`, `untrusted_tool_names`, and `secret_source_tools`.
3. **Stream SIEM logs** (`--siem-log`) to a mounted persistent volume ingested by your log collector (Fluent Bit, Vector, Splunk, or Elastic).
4. **Scale horizontally** behind a session-sticky load balancer (routing by `X-Session-Id`) with multiple Uvicorn workers.
