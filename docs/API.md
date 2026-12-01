# API & CLI Reference

## 1. Unified CLI (`ipi-guard`)

| Command | Purpose |
| :--- | :--- |
| `ipi-guard ui` | Launch unified FastAPI backend + embedded React+TS Control Plane (`--mcp-config`, `--store`, `--api-key`) |
| `ipi-guard gateway` | Run production Streamable HTTP (`/mcp`) & JSON-RPC MCP gateway (`--upstream demo\|http\|stdio\|multi`, `--mcp-config`, `--store`, `--api-key`, `--siem-log`) |
| `ipi-guard proxy` | Run transparent stdio JSON-RPC 2.0 MCP security proxy (`--downstream-cmd ...`) |
| `ipi-guard scan` | Zero-config MCP config scanner for Claude Desktop / Cursor / VS Code / Claude Code (`--format text\|json\|sarif`, `--live`, `--fail-on-high`) |
| `ipi-guard wrap` | One-command wrap of all stdio servers inside an `mcp.json` behind `ipi-guard proxy` |
| `ipi-guard hook` | Native Claude Code / Cursor `PreToolUse` (`allow`/`ask`/`deny`) & `PostToolUse` hook (`pre-tool`, `post-tool`, `print-config`) |
| `ipi-guard eval` | Run single-case or batch benchmark comparison (`--mode mock\|real`, `--dataset`, `--compare`) |
| `ipi-guard workflow` | Run multi-turn async workflow and cross-modal AI worm benchmarks |
| `ipi-guard bench-http` | Run local multi-session HTTP MCP gateway concurrency benchmark (`C=1/8/16/32`) |
| `ipi-guard check` | Probe `.env` OpenAI-compatible LLM connectivity & Function Calling support |
| `ipi-guard doctor` | Inspect installation health, bundled wheel policy/presets/schema, optional extras, and UI bundle |

## 2. Core Python SDK (`agent_ipi_guard`)

- `GuardPolicy.from_json(path)` / `GuardPolicy.from_dict(raw)` — Strict Policy-as-Code loader raising `PolicyValidationError` on invalid defense modes, malformed CIDRs, or out-of-range thresholds.
- `AgentIPIGuard(policy, verbose=False, audit_sink=None)`
  - `.start_session(user_prompt: str) -> dict`
  - `.protect_tool(name=None, taint_source=None, on_block="return_violation")` — Supports both sync `def` and `async def`.
  - `.guard_tool_call(tool_name, args) -> tuple[bool, dict, str]`
  - `.guard_tool_result(tool_name, raw_result, source_id="", source_tainted=None) -> str`
  - `.guard_assistant_reply(raw_reply) -> tuple[str, list[str]]`
  - `.export_siem_jsonl(path) -> Path`
- Framework adapters (all zero third-party core dependencies):
  - **FastMCP / Official `mcp` SDK**: `protect_mcp_server(mcp, guard)`
  - **OpenAI Agents SDK**: `OpenAIAgentsGuardHooks` (`on_agent_start` / `on_tool_start` / `on_tool_end` / `output_guardrail`)
  - **LangGraph**: `LangGraphGuardToolNode` (sync `invoke` & async `ainvoke`)
  - **PydanticAI**: `PydanticAIGuardToolset` (preserves leading `RunContext` dependency parameter)
  - **LangChain & OpenAI Function Calling**: `LangChainGuardTool`, `wrap_langchain_tools`, `LangChainGuardCallbackHandler`, `OpenAIFunctionDispatcher`

## 3. MCP JSON-RPC 2.0 & FastAPI Control Plane Endpoints

| Method & Path | Description |
| :--- | :--- |
| `GET /health` | Liveness, enforcement mode, pending HITL count, upstream status & non-loopback unauthenticated warning |
| `GET /metrics` | Standard Prometheus exposition (`text/plain; version=0.0.4`, or JSON with `?format=json` / `GET /api/metrics.json`) |
| `POST / GET / DELETE /mcp` | Modern MCP **Streamable HTTP** transport (`Mcp-Session-Id`, SSE negotiation, `X-IPI-Taint-Context` HMAC, `X-IPI-Approval-Token`) |
| `POST /mcp/jsonrpc` | Backward-compatible multi-session MCP JSON-RPC 2.0 proxy (`X-Session-Id`, `X-IPI-Taint-Context`, `X-IPI-Approval-Token`) |
| `GET /api/policy/schema` | Draft 2020-12 JSON Schema (`guard_policy.schema.json`) for IDE policy editing |
| `GET /api/gateway/approvals` | List HITL approval tickets (`?status=pending\|approved\|denied`) |
| `POST /api/gateway/approvals/{id}/resolve` | Approve (one-shot or TTL tool-scoped) or deny a pending HITL ticket |
| `POST /api/gateway/probe-hitl` | Replay a live missing-`user_prompt` tainted MCP call into the HITL approval queue |
| `GET /api/bootstrap` | Load all 6 benchmark suites, binary samples, archived reports, presets, and gateway status |
| `POST /api/run_case` | Execute single-case attack/defense comparison (`target` vs `baseline`) |
| `POST /api/run_workflow` | Execute multi-turn or cross-modal two-hop AI worm scenario |
| `POST /api/sandbox/inspect-text` | Live L1–L5 inspection for raw HTML/DOM/PDF/OCR text + simulated tool call |
| `POST /api/sandbox/inspect-file` | Upload real `.png`/`.pdf` for binary extraction, contrast stego reveal & sanitization |
| `POST /api/sandbox/inspect-sample` | Inspect one of the 7 built-in binary PNG/PDF samples |
| `GET /api/gateway/status` | Active sessions, metrics, recent SIEM audit stream, and active policy |
| `POST /api/gateway/probe` | Trigger a live 6-step mixed benign/attack MCP probe against the running gateway |
| `GET /api/policy` & `PUT /api/policy` | Read, validate, hot-reload, and optionally persist `GuardPolicy` (including `tool_rules` & `mcp_supply_chain`) |
| `GET /api/presets` & `POST /api/presets/apply` | List and hot-apply the 4 built-in industry policy presets (`config/presets/*.json`) |
| `GET /api/gateway/supply-chain` | Inspect SHA-256 pinned tool baselines and quarantined Tool Poisoning / Rug-Pull entries |
| `POST /api/gateway/probe-supply-chain` | Replay a live 3-stage MCP Tool Poisoning, Shadowing, and Rug-Pull attack probe |
| `POST /api/gateway/supply-chain/approve` | Explicitly approve & re-pin a reviewed tool or reset all pins |
| `POST /api/gateway/client-config` | Generate copy-pasteable `mcpServers` JSON for Claude Desktop, Cursor, or VS Code |
| `POST /api/run_suite` & `GET /api/job_status` | Launch and poll background batch benchmark jobs |
| `POST /api/export_report` & `GET /api/download` | Generate & download offline HTML / SVG / Markdown comparison reports |
