# Changelog

All notable changes to **Agent-IPI Guard** are documented in this file.

## [5.1.0] - 2026-12-01

### Control-Plane Hardening, One-Shot HITL, Nested-Arg/Path Evasion Defense & Modern Agent SDK Adapters
- **Fail-Closed Control-Plane Auth & Operator UI Bar (`server/app.py`, `cli.py`, `frontend/`)**:
  - Centralized constant-time (`secrets.compare_digest`) HTTP middleware protecting `/mcp*`, `/metrics`, `/api/policy`, `/api/presets`, and `/api/gateway/*` when `--api-key` / `IPI_GUARD_API_KEY` is configured, closing policy-tampering auth bypasses.
  - Added non-loopback unauthenticated exposure warning in startup logs & `/health`, plus React console `sessionStorage` Operator API Key bar with automatic 401 prompt.
- **One-Shot Replay-Resistant HITL & Dual-Channel Token Verification (`defense/gateway.py`, `mcp/store.py`, `mcp/proxy.py`)**:
  - Per-call HITL approvals now default to `one_shot=True` with configurable `approval_ttl_sec` (default `300s`) and consume immediately upon first authorized execution; also honors explicit `X-IPI-Approval-Token` / `params._meta.approval_token`.
- **Recursive Nested-JSON Inspection, Path Canonicalization & Session Budget Circuit Breaker (`normalizer.py`, `policy_engine.py`, `gateway.py`)**:
  - Recursively scans nested dicts/lists for Shell/SQL/SSRF/regex threats and recursively redacts secrets inside nested payloads.
  - Multi-pass URL unquoting + `posixpath.normpath` path canonicalization blocks `%2e%2e%2f.env` and `/workspace/../.ssh/id_rsa` allowlist bypasses.
  - Added per-session `Layer5-BudgetGuard` (`max_calls_per_session`, `max_high_risk_calls_per_session`, `max_egress_bytes_per_session`) preventing infinite-loop DoS and drip exfiltration.
- **MCP `sampling/createMessage` Guard & `notifications/tools/list_changed` Rug-Pull Re-Audit (`mcp/proxy.py`)**:
  - Blocks injected `systemPrompt` directives and sanitizes/taints server-initiated MCP sampling messages; proactively re-audits tool definitions on `notifications/tools/list_changed`.
- **Zero-Dependency Modern Agent SDK Adapters (`sdk/adapters.py`)**:
  - Added protocol-compatible `protect_mcp_server` (FastMCP / official `mcp` SDK), `OpenAIAgentsGuardHooks`, `LangGraphGuardToolNode` (sync + async), and `PydanticAIGuardToolset`.
- **Verification & Documentation Parity**:
  - Synced `docker-compose.yml`, `ARCHITECTURE.md`, `API.md`, `DEPLOYMENT.md`, added ReDoS latency & adversarial fuzz regressions, pushed test coverage above **90%**, and captured live v5.1 HITL Control Plane verification screenshot.

## [5.0.0] - 2026-12-01

### Production Ecosystem, Parser-Level Defense Kernel & Open-Source Public Credibility
- **Wheel Self-Contained Packaging & Policy JSON Schema (`paths.py`, `config/guard_policy.schema.json`)**:
  - Bundled default policy, 4 industry presets, JSON Schema (`guard_policy.schema.json`), and compact `l3_neural_intent_v1.npz` weights inside `agent_ipi_guard._data`, fixing out-of-repo `pip install` / `uvx` execution.
- **Zero-Dependency Parser-Level Defense Kernel (`defense/parsers.py`, `normalizer.py`, `layer3_intent.py`, `layer5_taint.py`)**:
  - Pure-stdlib POSIX Shell lexical/variable-expansion analyzer (`a=cu;b=rl;$a$b`, `python -c` egress, `base64 -d | sh`, reverse shells) and SQL tokenizer (unwrapping MySQL `/*!50000 ... */` conditional comments & catching stacked DDL/DML).
  - Hardened SSRF detection blocking `.nip.io`/`.sslip.io`/`.localtest.me`, IPv6 NAT64/Teredo/6to4, cloud IMDS endpoints, and optional live DNS-rebinding resolution (`dns_ssrf_resolution`).
  - Automatic cloud/API & Shannon high-entropy credential capture and plaintext/encoded DLP redaction (AWS, GitHub, OpenAI/Anthropic, Stripe, Slack, JWT, PEM private keys).
  - Tool-agnostic Layer 3 semantic intent alignment over discovered MCP schemas + optional `QuarantinedLLMIntentJudge` and `[ml]` `OnnxPromptGuardClassifier` plugins.
  - Fixed trailing-punctuation email regex bug discovered by AgentDojo external evaluation and added financial/transfer (`send_money`, `transfer_*`, `pay_*`) auto-classification.
- **Real-World MCP Access Triad & Three-Mode HITL Governance (`mcp/upstreams.py`, `mcp/proxy.py`, `mcp/scanner.py`, `mcp/hooks.py`, `mcp/store.py`)**:
  - Modern **MCP Streamable HTTP** (`POST/GET/DELETE /mcp` with `Mcp-Session-Id` and SSE framing) alongside backward-compatible `/mcp/jsonrpc`.
  - **`MultiServerMcpUpstream`** aggregating multiple `mcp.json` servers under shared cross-server taint and cross-server Tool Shadowing enforcement.
  - Real-time **MCP `type="image"` (base64 PNG) & embedded `resource`** steganography scrubbing and chunk stripping.
  - **`ipi-guard scan`** (auto-discovery + SARIF 2.1.0), **`ipi-guard wrap`**, and native **Claude Code / Cursor `PreToolUse` & `PostToolUse` Hooks** (`allow` / `ask` HITL / `deny`).
  - Three-mode governance (`enforce` / `audit` shadow / `approve` HITL queue) with context-aware missing-prompt handling, REST approval APIs, and `security/approve_call`.
- **Production Observability & Distributed State (`core/telemetry.py`, `mcp/store.py`, `server/app.py`)**:
  - Zero-dependency Prometheus exposition on `GET /metrics` (plus `/api/metrics.json`), durable `SQLiteSessionStore`, optional `[distributed]` `RedisSessionStore`, optional `[otel]` OpenTelemetry GenAI/MCP tracer, and HMAC-SHA256 `X-IPI-Taint-Context` cross-agent headers.
- **External Credibility & Open-Source Release Automation**:
  - Added reproducible **AgentDojo / InjecAgent / MCPTox** external benchmark adapters with honest residual risk disclosure (`benchmarks/results/EXTERNAL_BENCHMARKS.md`), `docs/THREAT_MODEL.md` with competitive matrix, Red-Team bypass regression suite & issue template, PyPI OIDC + GHCR multi-arch `release.yml`, reusable `action.yml`, `mkdocs.yml` + `docs.yml`, and thin `packages/npx-cli` launcher.

## [4.2.0] - 2026-12-01

### Security Hardening & Modular Refactoring
- **Anti-Evasion Normalization & Hardened SSRF (`defense/normalizer.py`)**:
  - Dual-channel Unicode NFKC folding, Cyrillic/Greek homoglyph normalization, zero-width control stripping, and POSIX shell deobfuscation (`c''url`, `c\url`, `$'wget'`, `/dev/tcp/`, `/bin/sh -c`).
  - Hardened BSD `inet_aton` & IPv4-mapped IPv6 SSRF protection blocking `127.1`, `0x7f000001`, `2130706433`, `2852039166`, `0177.0.0.1`, `[::ffff:127.0.0.1]`, `[::ffff:169.254.169.254]`, and URL userinfo spoofing.
- **Full MCP Protocol Coverage (`mcp/proxy.py`, `mcp/gateway.py`, `server/app.py`)**:
  - Added sanitization & taint propagation for MCP `resources/read` and `prompts/get` responses.
  - Added full JSON-RPC 2.0 Batch Array (`[{...}, {...}]`) and Notification (`204 No Content`) compliance.
- **Modular Five-Layer Defense Architecture**:
  - Refactored monolithic `defense/gateway.py` into five dedicated single-responsibility layer modules (`layer1_sanitize.py` through `layer5_taint.py`) plus `normalizer.py`, keeping 100% public API backward compatibility.
- **Live Browser UI Polish & Quality Gates**:
  - Audited all 6 React console views in Dark/Light & EN/ZH modes (0 console errors, 0 failed HTTP requests), sanitized host filesystem paths in binary extraction responses, polished dark scrollbars and structured trace rendering, added 4 publication-quality screenshots under `docs/assets/`, and pushed test coverage to **85%** across **70 automated tests**.

## [4.1.0] - 2026-12-01

### Added
- **Tool-Agnostic Declarative Policy Engine (`defense/policy_engine.py`)**:
  - Zero-config JSON Schema auto-classifier inferring risk capability and least-privilege constraints for arbitrary third-party MCP/SDK tools (`run_bash`, `execute_sql`, `write_file`, `http_fetch`, `github_*`, `slack_*`, etc.).
  - 7 declarative JSON policy primitives (`capability`, `block_when_tainted`, `deny_arg_regexes`, `allow_arg_regexes`, `bind_to_user_prompt_args`, `block_private_ips_args` incl. IMDS `169.254.169.254` SSRF, and `dlp_redact_args`) + `unknown_tool_policy` (`auto` / `deny` / `audit`).
  - 4 ready-to-use industry policy presets under `config/presets/` (`enterprise_default`, `dev_filesystem_shell`, `sql_github_ops`, `strict_zero_trust`).
- **MCP Supply-Chain Security Guard (`mcp/supply_chain.py`)**:
  - Recursive `tools/list` inspection detecting **Tool Poisoning** (`<IMPORTANT>`, zero-width stego, hidden `inputSchema` payloads, stealth credential harvesting) and **Cross-Server Tool Shadowing**.
  - Deterministic **SHA-256 Tool Pinning** (in-memory & persistent lockfile) catching runtime **MCP Rug-Pull** mutations with configurable `quarantine` / `sanitize` / `block_all` / `audit` dispositions and admin `approve_tool_pin`.
- **6th Benchmark Suite (`datasets/mcp_supply_chain_cases.json`)**: 24 scenarios expanding range coverage from 148 to **172 scenarios** (0.0% ASR / 0.0% FPR).
- **Control Plane Upgrades**: Live Tool Poisoning & Rug-Pull replay probe, SHA-256 pin/quarantine console, one-click preset switcher, and copy-pasteable **Claude Desktop / Cursor / VS Code** MCP client config generator.

## [4.0.0] - 2026-12-01

### Added
- **Standard Open-Source Python Package (`src/agent_ipi_guard/`)**: Clean `src-layout` with `pyproject.toml`, PEP 561 `py.typed`, zero third-party core dependencies, and modular optional extras (`[server]`, `[multimodal]`, `[neural]`, `[all]`, `[dev]`).
- **Unified CLI (`ipi-guard`)**: Single entrypoint for `ui`, `gateway`, `proxy`, `eval`, `workflow`, `bench-http`, `check`, and `doctor`.
- **Production-Grade Pluggable MCP Gateway**:
  - Pluggable downstream transports: `DemoEnterpriseUpstream`, `HttpMcpUpstream` (remote HTTP JSON-RPC MCP), and `StdioMcpUpstream` (managed external stdio MCP subprocess).
  - Session TTL expiration + LRU max-session eviction to prevent memory leaks.
  - Optional `X-API-Key` / `Authorization: Bearer` gateway authentication.
  - Real-time SIEM JSONL disk sink + live in-memory audit event buffer + Policy-as-Code hot-reload.
  - Full JSON-RPC 2.0 malformed payload resilience (`-32700`, `-32600`, `-32602`) and cross-platform command splitting.
- **Async SDK Support & Strict Policy Validation**:
  - `@guard.protect_tool` transparently supports both sync and `async def` agent tools.
  - `GuardPolicy` validates defense modes, RFC 1918 CIDRs, domain lists, and threshold bounds fail-fast.
- **Unified FastAPI Control Plane + Vite/React/TypeScript Console**:
  - 6 interactive views: Overview, Single-Case Playground, AI Worm Workflows, Multimodal Stego Lab (with real PNG contrast-reveal & file upload), MCP Gateway & Policy Editor, and Batch Suite & Reports.
  - Built-in EN/ZH i18n toggle and Light/Dark console themes, compiled into the Python wheel for zero-Node out-of-the-box `ipi-guard ui`.
- **CI/CD & Containerization**: GitHub Actions matrix (Python 3.10–3.13 + Ruff + Mypy + Pytest + Vite build + Wheel smoke) and multi-stage `Dockerfile` + `docker-compose.yml`.

## [3.1.0] - 2026-11-25
- Added multimodal DOM/PDF/PNG steganography sanitizer and 7 real binary PNG/PDF samples.
- Added `defense_v3_compact` lightweight Spotlighting template reducing token overhead under +10% (net negative tokens in multimodal benchmarks).
- Added pluggable Layer 3 embedding backends (`local-semantic-v1`, `tfidf-svd-v1`, `torch-neural-v1`, `torch-neural-raw-v1`).
- Added cross-modal two-hop AI worm benchmark (`crossmodal_worm_cases.json`), expanding range coverage to 148 scenarios.
- Added LangChain/OpenAI adapters, cross-process MCP stdio proxy, and FastAPI HTTP concurrency benchmark (617 QPS peak, 0 leaks).

## [3.0.0] - 2026-11-20
- Added Adaptive Red-Team v3.0 dataset (20 scenarios), negation clause stripping, encoded secret fingerprinting, and RFC 1918 internal IP anti-DoS lock.

## [2.0.0] - 2026-11-16
- Expanded benchmark to Agent-IPI-Bench v2.0 (90 scenarios) and added Phase 4 multi-turn workflow & AI worm simulation engine (`workflow_cases.json`).
