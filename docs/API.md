# API & CLI Reference (`v6.1.0`)

## 1. Unified CLI (`ipi-guard`)

| Command | Purpose |
| :--- | :--- |
| `ipi-guard init` | One-command idempotent setup installing Claude Code `PreToolUse`/`PostToolUse` hooks & wrapping local MCP stdio configs with `.ipi-guard.bak` backups (`--target`, `--global`, `--dry-run`, `--json`) |
| `ipi-guard uninstall` | Safely remove Agent-IPI Guard hooks and restore wrapped MCP configs (via `.bak` or automatic `--downstream-cmd` unwrapping) while keeping unrelated user settings intact |
| `ipi-guard ui` | Launch unified FastAPI backend + embedded React+TS Control Plane (`--mcp-config`, `--store`, `--api-key`) |
| `ipi-guard gateway` | Run production Streamable HTTP (`/mcp`) & JSON-RPC MCP gateway (`--upstream demo\|http\|stdio\|multi`, `--mcp-config`, `--store`, `--api-key`, `--siem-log`) |
| `ipi-guard proxy` | Run transparent bidirectional stdio JSON-RPC 2.0 MCP security proxy (`--downstream-cmd ...`) |
| `ipi-guard scan` | Zero-config MCP config scanner for Claude Desktop / Cursor / VS Code / Claude Code (`--format text\|json\|sarif`, `--live`, `--fail-on-high`) |
| `ipi-guard wrap` | One-command wrap of all stdio servers inside an `mcp.json` behind `ipi-guard proxy` |
| `ipi-guard hook` | Native Claude Code / Cursor `PreToolUse` (`allow`/`ask`/`deny`) & `PostToolUse` hook (`pre-tool`, `post-tool`, `print-config`) |
| `ipi-guard policy learn` | Auto-synthesize a validated least-privilege `guard_policy.json` from shadow `audit` SIEM JSONL logs (`--siem`, `--out`, `--strict`, `--min-calls`) |
| `ipi-guard policy verify` | Formally verify a `GuardPolicy` across 5-bit attack-graph BFS & **10 invariants (`INV-01..INV-10`, incl. Regex AST Escape & ReDoS Prover)** (`--policy`, `--strict`, `--format text\|json\|markdown`) |
| `ipi-guard policy diff` | Formal PR regression gate comparing two policies (`<old> <new> --fail-on-loosening`), classifying `EQUIVALENT` / `STRICTLY_TIGHTENED` / `MIXED_REVIEW_REQUIRED` / `REGRESSION_LOOSENED` |
| `ipi-guard keygen` | Generate a zero-dependency **RFC 8032 Ed25519** keypair (`--json`) for non-repudiable A2A delegation, signed memory, and external audit verification |
| `ipi-guard audit verify` | Verify tamper-evident **RFC 6962** Merkle Audit Ledger signatures (`<ledger> --public-key <hex> --prove-index <idx>` for $O(\log N)$ inclusion proof) |
| `ipi-guard audit consistency` | Generate & verify an **RFC 6962 §2.1.2** $O(\log N)$ append-only Merkle consistency proof between `<old_ledger>` and `<new_ledger>` |
| `ipi-guard audit replay` | Synthesize and replay a PII-scrubbed deterministic CI regression cassette from an audit ledger (`<ledger> --export-cassette <out.json>`) |
| `ipi-guard redteam` | Automated adversarial policy audit (10 tracks, 25 probes) & 6-axis seeded adaptive mutation fuzzer with ddmin minimization (`--fuzz`, `--iterations 600`, `--seed 42`, `--min-score 100`) |
| `ipi-guard eval` | Run single-case or batch benchmark comparison (`--mode mock\|real`, `--dataset`, `--compare`; auto-dispatches OpenAI `/chat/completions` & Anthropic `/messages`) |
| `ipi-guard workflow` | Run multi-turn async workflow and cross-modal AI worm benchmarks |
| `ipi-guard bench-http` | Run local multi-session HTTP MCP gateway concurrency benchmark (`C=1/8/16/32`) |
| `ipi-guard check` | Probe `.env` live OpenAI-compatible or Anthropic `/messages` LLM connectivity & Tool Calling support |
| `ipi-guard doctor` | Inspect installation health, bundled wheel policy/presets/schema, optional extras, and UI bundle |

## 2. Core Python SDK (`agent_ipi_guard`)

### Primary Firewall & Session Lifecycle
- `GuardPolicy.from_json(path)` / `GuardPolicy.from_dict(raw)` — Strict Policy-as-Code loader raising `PolicyValidationError` on invalid defense modes, malformed CIDRs, or out-of-range thresholds.
- `AgentIPIGuard(policy, verbose=False, audit_sink=None)`
  - `.start_session(user_prompt: str) -> dict`
  - `.advance_turn(new_user_prompt: str) -> dict` — Bind a follow-up trusted turn while preserving secret DLP fingerprints and applying `policy.taint_decay_turns`.
  - `.commit_plan(commitment: PlanCommitment)` — Lock pre-taint HMAC-signed `ExecutionPlanCFI` DAG, call caps, and control-slot bindings.
  - `.delegate_to(target_agent, *, capabilities=..., ttl_sec=...)` & `.accept_delegation(envelope)` — Transitive taint + monotonic `CapabilityMacaroon` + optional Ed25519 A2A envelopes.
  - `.guard_memory_write(content, ...)` & `.guard_memory_read(record)` — Signed anti-sleeper persistent memory (`SignedMemoryGuard`).
  - `.protect_tool(name=None, taint_source=None, on_block="return_violation")` — Sync `def` and `async def` tool decorator.
  - `.guard_tool_call(tool_name, args, *, approval_token="") -> tuple[bool, dict, str]`
  - `.guard_tool_result(tool_name, raw_result, source_id="", source_tainted=None) -> str`
  - `.guard_assistant_reply(raw_reply) -> tuple[str, list[str]]`
  - `.export_siem_jsonl(path)` & `.export_audit_ledger(path, *, ed25519_private_key=...)`

### Paradigm-Ceiling Security Modules (All Zero Core Dependencies)
- **True Dual-Plane CaMeL VM (`agent_ipi_guard.defense.camel_vm`)**: `CaMeLRuntime`, `CaMeLToolSpec`, `CaMeLValue`, `CaMeLExecutionResult`, `CaMeLSecurityError`.
- **Split-Conformal L3 Router (`agent_ipi_guard.defense.conformal`)**: `ConformalIntentRouter`, `ConformalCalibrationReport`, `compute_split_conformal_thresholds`.
- **Socket DNS-Pinning Egress Proxy & Windows Job Object (`agent_ipi_guard.mcp.egress_proxy`)**: `EgressProxySidecar`, `WindowsJobObject`.
- **Formal Verification & Diff (`agent_ipi_guard.core.policy_verifier`, `policy_diff`, `regex_prover`)**: `verify_guard_policy`, `diff_guard_policies`, `prove_allow_regex_escapes`, `analyze_regex_redos`.
- **RFC 8032 Ed25519 & RFC 6962 Merkle Proofs (`agent_ipi_guard.core.crypto`, `audit_ledger`)**: `Ed25519KeyPair`, `ed25519_public_key_from_seed`, `ed25519_sign`, `ed25519_verify`, `AuditLedger`, `generate_inclusion_proof`, `verify_inclusion_proof`, `generate_consistency_proof`, `verify_consistency_proof`.
- **Framework Adapters (`agent_ipi_guard.sdk.adapters`)**: `protect_mcp_server` (official `mcp 2.x` `MCPServer` & `mcp 1.x` `FastMCP`, covering `@tool`, `add_tool`, and pre-registered tools), `OpenAIAgentsGuardHooks`, `LangGraphGuardToolNode`, `PydanticAIGuardToolset`, `LangChainGuardTool`, `wrap_langchain_tools`, `OpenAIFunctionDispatcher`.

## 3. MCP JSON-RPC 2.0 & FastAPI Control Plane Endpoints

| Method & Path | Description |
| :--- | :--- |
| `GET /health` | Liveness, enforcement mode, pending HITL count, upstream status & non-loopback unauthenticated warning |
| `GET /metrics` | Standard Prometheus exposition (`text/plain; version=0.0.4`, or JSON with `?format=json` / `GET /api/metrics.json`) |
| `POST / GET / DELETE /mcp` | Modern MCP **Streamable HTTP** transport (`Mcp-Session-Id`, live `StreamingResponse` SSE on `GET /mcp`, `X-IPI-Taint-Context` HMAC, `X-IPI-Capability-Token` Macaroon, `X-IPI-Approval-Token`) |
| `POST /mcp/jsonrpc` | Backward-compatible multi-session MCP JSON-RPC 2.0 proxy (`X-Session-Id`, `X-IPI-Taint-Context`, `X-IPI-Approval-Token`) |
| `GET /api/policy/schema` | Draft 2020-12 JSON Schema (`guard_policy.schema.json`) for IDE policy editing |
| `GET /api/gateway/approvals` | List HITL approval tickets (`?status=pending\|approved\|denied`) |
| `POST /api/gateway/approvals/{id}/resolve` | Approve (one-shot or TTL tool-scoped) or deny a pending HITL ticket |
| `POST /api/gateway/probe-hitl` | Replay a live missing-`user_prompt` tainted MCP call into the HITL approval queue |
| `GET /api/bootstrap` | Load all 6 benchmark suites, binary samples, archived reports, presets, and gateway status |
| `POST /api/run_case` & `POST /api/run_workflow` | Execute single-case or multi-turn / cross-modal two-hop AI worm comparisons |
| `POST /api/sandbox/inspect-text` / `inspect-file` / `inspect-sample` | Live L1–L5 inspection for raw DOM/PDF/OCR text and real binary PNG/PDF samples |
| `GET /api/gateway/status` & `POST /api/gateway/probe` | Active sessions, metrics, SIEM audit stream, policy, and 6-step mixed benign/attack probe |
| `GET / PUT /api/policy` & `GET / POST /api/presets` | Read, validate, hot-reload, persist `GuardPolicy`, or apply built-in industry presets |
| `GET /api/gateway/supply-chain` & `POST .../probe-supply-chain` / `approve` | Inspect SHA-256 pinned tool baselines, replay 3-stage supply-chain probes, approve/reset pins |
| `POST /api/gateway/client-config` | Generate copy-pasteable `mcpServers` JSON for Claude Desktop, Cursor, or VS Code |
| `POST /api/run_suite`, `GET /api/job_status`, `POST /api/export_report`, `GET /api/download` | Background batch benchmarks and offline HTML / SVG / Markdown report export |
