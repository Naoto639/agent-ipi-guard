# Deployment & Production Operations Guide (`v6.0.0`)

## 1. Python SDK (Strictly Zero Core Dependencies)

```bash
pip install agent-ipi-guard
```

```python
from agent_ipi_guard import AgentIPIGuard, GuardPolicy
from agent_ipi_guard.defense.plan_cfi import PlanCommitment, PlanStepSpec

guard = AgentIPIGuard(policy=GuardPolicy.from_json("config/guard_policy.json"))
guard.start_session("Summarize /shared/report.html. Do not send email or query the database.")

# Optional: lock Execution-Plan CFI before any untrusted document enters context
guard.commit_plan(
    PlanCommitment(
        plan_id="report-summary",
        user_prompt_sha256="",
        steps=[PlanStepSpec(tool="read_external_doc", max_calls=2)],
    )
)

@guard.protect_tool("send_email", on_block="raise")
async def send_email(to: str, subject: str, body: str) -> str:
    ...
```

## 2. Transparent Bidirectional MCP Stdio Proxy + OS/Egress Containment

Wrap any local stdio MCP server without changing client or server code. `StdioMcpUpstream` strips host secrets via minimal env allowlisting by default and supports optional `bwrap` / `seatbelt` / native Win32 `WindowsJobObject` containment plus `EgressProxySidecar` DNS-pinned egress filtering:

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

## 4. CI/CD Policy Governance & Cryptographic Audit Gates

Integrate zero-dependency formal policy gates directly into GitHub Actions / GitLab CI:

```bash
# 1. Formally verify 10 safety invariants (Attack-Graph BFS + Regex AST Escape + ReDoS)
ipi-guard policy verify --policy config/guard_policy.json --strict

# 2. Block pull requests that weaken production security posture
ipi-guard policy diff main_policy.json pr_policy.json --fail-on-loosening

# 3. Run seeded 6-axis adaptive mutation fuzzing gate
ipi-guard redteam --policy config/guard_policy.json --fuzz --iterations 300 --seed 42 --min-score 100

# 4. Generate RFC 8032 Ed25519 keypair & verify RFC 6962 Merkle Audit Ledger proofs
ipi-guard keygen --json
ipi-guard audit verify logs/audit_ledger.jsonl --public-key <PUBLIC_KEY_HEX> --prove-index 0
ipi-guard audit consistency logs/audit_yesterday.jsonl logs/audit_today.jsonl
```

## 5. Docker & Docker Compose

```bash
# Build & launch unified control plane + MCP HTTP gateway on port 8765
docker compose up --build -d

# Check health
curl http://127.0.0.1:8765/health
```

## 6. Production Hardening Checklist

1. **Always enable gateway authentication** via `--api-key` or `IPI_GUARD_API_KEY` when binding `--host 0.0.0.0`; centralized fail-closed middleware protects `/mcp*`, `/metrics`, `/api/policy`, `/api/presets`, and `/api/gateway/*` using constant-time `secrets.compare_digest`.
2. **Start in shadow `audit` mode, then graduate via `policy learn` + `policy verify`**: Capture production SIEM logs, run `ipi-guard policy learn --siem logs/siem.jsonl --out config/prod_policy.json --strict`, verify 10/10 invariants, then flip `enforcement_mode: "enforce"`.
3. **Enable persistent session & HITL approval storage** via `--store sqlite:///...` (zero deps) or `--store redis://...` (`[distributed]` extra) so taint state, one-shot HITL approvals, and budget counters survive restarts.
4. **Use Ed25519 asymmetric signing across organizational boundaries**: Distribute only public keys to downstream A2A agents (`DelegationEnvelope`), `SignedMemoryGuard` readers, and third-party auditors (`AuditLedger`).
5. **Scrape Prometheus metrics** on `GET /metrics` and optionally install `agent-ipi-guard[otel]` for OpenTelemetry GenAI/MCP span export.
