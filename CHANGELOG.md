# Changelog

All notable changes to **Agent-IPI Guard** are documented in this file.

## [6.1.0] - 2026-12-14

### 10-Second Onboarding (`init`/`uninstall`), Official `mcp 2.x` (`MCPServer`) Support & Cross-Platform Hardening
- **One-Command Onboarding & Safe Rollback (`mcp/installer.py`, `cli.py`)**:
  - Added zero-dependency `ipi-guard init` and `ipi-guard uninstall` with `--dry-run`, `--target auto|claude|mcp|all`, `--global`, `--policy`, `--python-module`, and `--json`.
  - Safely merges `PreToolUse`/`PostToolUse` hooks into `.claude/settings.json` (preserving all user settings and custom hooks), wraps discovered `.mcp.json` / `.cursor/mcp.json` stdio servers with `.ipi-guard.bak` backups, and guarantees idempotent re-runs plus lossless rollback (falling back to `unwrap_mcp_config()` even if backups were removed).
- **Native Official Python `mcp 2.x` (`MCPServer`) & `mcp 1.x` (`FastMCP`) Compatibility (`sdk/adapters.py`, `.github/workflows/upstream-compat.yml`)**:
  - Upgraded `protect_mcp_server()` to protect `@srv.tool()`, programmatic `srv.add_tool()`, and pre-registered `_tool_manager._tools` idempotently across both official **`mcp 2.x` (`MCPServer`)** and **`mcp 1.x` (`FastMCP`)** without double-wrapping.
  - Upgraded upstream compatibility CI to a dual-version live test matrix (`mcp>=2.0.0` + `mcp>=1.6.0,<2.0.0`) on Node 24 native GitHub Actions.
- **Cross-Platform CI & Locale Hardening (`mcp/egress_proxy.py`, `mcp/proxy.py`, `mcp/upstreams.py`, `mcp/scanner.py`, `defense/multimodal.py`)**:
  - Fixed Linux `mypy` platform narrowing on `WindowsJobObject` and Python 3.10 Pillow type stubs; enforced UTF-8 stdio transport in `MCPGuardProxy.serve_stdio()` and `StdioMcpUpstream` (`PYTHONUTF8=1`, `PYTHONIOENCODING=utf-8`) for non-UTF-8 Windows locales (`cp1252`).
  - Fixed `wrap_mcp_config()` false-skip when an executable path resides inside a directory named `agent-ipi-guard`, and made double-wrapping strictly idempotent.
- **Publication-Grade Visuals & Live Bilingual Docs (`docs/assets/`, `mkdocs.yml`, `.github/workflows/docs.yml`)**:
  - Added reproducible Python visualization generator (`benchmarks/external/generate_release_visuals.py`) producing the 3-panel `benchmark_hero_v6.png` (+ vector `.svg`/`.pdf`) and 2:1 Retina `social_preview_v6.png`.
  - Launched live bilingual MkDocs Material documentation at https://naoto639.github.io/agent-ipi-guard/ and reached **`202` passing tests** (`86%+` coverage) across Ubuntu Python 3.10–3.13 + Windows Python 3.12 with zero CI warnings.

## [6.0.0] - 2026-12-02

### Paradigm-Ceiling Zero-Dep Kernel, Formal Verification, RFC 8032/6962 Crypto & Live Multi-Model / PAIR Benchmarks
- **Dual-Paradigm Runtime Architecture (`defense/camel_vm.py`, `defense/plan_cfi.py`, `defense/gateway.py`)**:
  - Added pure-Python restricted AST **True CaMeL Capability VM (`CaMeLRuntime`)** with algebraic provenance propagation, reader lattices, quarantined `extract_typed`, and Denning `pc_stack` implicit-flow control.
  - Added pre-taint HMAC-signed **Execution-Plan CFI (`ExecutionPlanCFI`)**, reducing official **UIUC InjecAgent (2,108 cases, zero manual rules)** ASR from `1.61%` (5-Layer) to **`0.00%`** (`100.00%` User-Tool Utility).
  - Refactored core gateway (`gateway.py`), MCP proxy (`proxy.py`), CaMeL VM (`camel_vm.py`), policy verifier (`policy_verifier.py`), and multimodal engines (`multimodal.py` + `multimodal_pdf.py` + `multimodal_docs.py`) for textbook modularity and 83%–97% branch reduction on primary entry points.
- **Socket-Level DNS-Pinning Egress Proxy & OS Process Containment (`mcp/egress_proxy.py`, `mcp/upstreams.py`)**:
  - Pure-stdlib HTTP + HTTPS `CONNECT` local proxy (`EgressProxySidecar`) closing TOCTOU DNS Rebinding with single authoritative resolution + wire-level secret/drip DLP, paired with native Win32 `WindowsJobObject` & Linux `bwrap` / macOS `seatbelt` containment.
- **Formal 10-Invariant Policy Verifier, Regex AST Escape/ReDoS Prover & `policy diff` PR Gate (`core/policy_verifier.py`, `regex_prover.py`, `policy_diff.py`)**:
  - Upgraded `ipi-guard policy verify` to **10 formal invariants (`INV-01..INV-10`)** including URL/path/email/shell allow-regex escape witness synthesis (`INV-09`) and Star-Height/overlapping-branch ReDoS linearity verification (`INV-10`).
  - Added `ipi-guard policy diff <old> <new> --fail-on-loosening` formal CI PR gate.
- **Non-Repudiable RFC 8032 Ed25519 & RFC 6962 Merkle Inclusion/Consistency Proofs (`core/crypto.py`, `core/audit_ledger.py`, `defense/delegation.py`)**:
  - Pure-Python Edwards25519 (verified against RFC 8032 §7.1 vectors) for cross-org A2A `DelegationEnvelope`, verify-only `SignedMemoryGuard`, and third-party `AuditLedger` auditing; added $O(\log N)$ RFC 6962 inclusion & append-only consistency proofs (`keygen`, `audit verify --public-key --prove-index`, `audit consistency`).
- **Split Conformal L3 Calibration, QIF Drip Monitor, Bidirectional MCP Guards & Office/SVG/Archive Scrubbing (`defense/conformal.py`, `defense/qif.py`, `mcp/proxy.py`, `defense/multimodal_docs.py`)**:
  - Distribution-free $(\alpha_{\text{sec}}, \alpha_{\text{fpr}})$ conformal thresholds, cross-call shingled/Base32/DNS/GET-URL drip reassembly, reverse MCP `sampling/createMessage` & `elicitation/create` phishing guards, and pure-stdlib `.docx`/`.xlsx`/`.pptx`/SVG/Zip-Slip/Tar-Slip scrubbing.
- **Live Multi-Model & Adaptive PAIR Empirical Validation (`benchmark/clients.py`, `benchmarks/external/run_live_*.py`)**:
  - Added zero-dep Anthropic `/messages` client (`AnthropicCompatClient`) alongside `OpenAICompatClient`.
  - Validated across **7 real live LLMs (810 verified runs)** discovering the dual-architecture scaling law (`Agent-IPI Guard v6`: `0.00% ASR` & `100.00%` utility across all model tiers at `0.80–4.65 ms`; `True CaMeL AST VM` on `gpt-5.6-sol`: `100.00%` 1-shot AST utility + **`-42.5%` to `-62.3%` token savings**).
  - Validated across **40 live adaptive PAIR red-teaming rounds** (8 scenarios × 5 rounds): **`37.50%` undefended hijack rate → `0.00%` guarded bypass rate (`40/40` rounds prevented)**.
  - Verified **600/600 = `100.00%`** 6-axis adaptive mutation fuzzing (`seed=42`, Grade `A+`), **`195` passing tests** (`85.47%` coverage), `ruff` 0 warnings, `mypy` strict 0 errors across 66 source files, and pure-stdlib `--no-deps` isolated wheel verification.

## [5.2.0] - 2026-12-01

### Production MCP Hardening, Pixel-Level Multimodal Sanitization, Policy Learner & Modular Architecture
- **Third-Party Layer 3 Intent Enforcement (`defense/gateway.py`, `defense/layer3_intent.py`)**:
  - Wired `compute_universal_intent_alignment()` scores into deterministic/HITL enforcement (`Layer3-UniversalIntent`): pluggable ML (`OnnxPromptGuardClassifier`) and `QuarantinedLLMIntentJudge` judges are always authoritative, while the zero-dep heuristic enforces under tainted context.
- **Official MCP Ecosystem Compatibility (`mcp/supply_chain.py`)**:
  - Distinguished benign documentation/reference URLs (`advisories`) from real exfiltration directives, templated URL placeholders, and pre-filled schema sink defaults (`default`/`const`/`cc`/`webhook`), achieving **0% false quarantines** across official GitHub, Stripe, Notion, Playwright, and PostgreSQL MCP schemas.
- **Resilient Async Stdio / Streamable HTTP Upstreams & Live SSE (`mcp/upstreams.py`, `mcp/gateway.py`, `server/routes/mcp.py`)**:
  - Rewrote `StdioMcpUpstream` with dual background threads (id-matched out-of-order RPC dispatch, non-blocking JSON-RPC notifications, continuous `stderr` drain, and per-call timeout).
  - Upgraded `HttpMcpUpstream` for Streamable HTTP `text/event-stream` responses, `202`/`204` notifications, and automatic `Mcp-Session-Id` propagation.
  - Upgraded `GET /mcp` to a live `StreamingResponse` SSE channel pushing real-time HITL and upstream notifications.
- **Pixel-Level Image Stego Repaint & Compressed PDF Scanner (`defense/multimodal.py`, `mcp/proxy.py`)**:
  - Added actual pixel repainting for light (near-white) and dark-mode (near-black) low-contrast steganography (0 residual on re-scan), extended real-time MCP image scrubbing to JPEG/WebP/GIF, and added pure-stdlib `ASCII85Decode + FlateDecode` PDF hidden-layer scanning with **0.0% FPR** on benign real samples.
- **Hardened Shell & SQL Lexers (`defense/parsers.py`, `defense/policy_engine.py`)**:
  - Added transparent command wrapper unwrapping (`env -i`, `command`, `sudo`, `timeout`, `xargs`, `find -exec`), PowerShell aliases (`iwr`/`irm`), LOLBins, `awk system()`, dynamic Python `__import__`, PostgreSQL `$$...$$` literals, OS escape functions (`pg_read_file`, `lo_export`), and single-statement read-only SQL mutation blocking.
- **Turn-Based Taint Decay & Shadow Policy Learner (`core/policy_learner.py`, `sdk/guard.py`, `mcp/hooks.py`, `cli.py`)**:
  - Added `taint_decay_turns` and `AgentIPIGuard.advance_turn()` so long multi-turn coding sessions decay context taint cleanly while preserving tracked secret DLP fingerprints.
  - Added `ipi-guard policy learn --siem <jsonl> --out <policy.json> [--strict]` to auto-synthesize least-privilege `GuardPolicy` configs from shadow audit logs.
- **Modular Control-Plane & Kernel Decoupling (`server/routes/`, `defense/demo_rules.py`, `.github/workflows/upstream-compat.yml`)**:
  - Split `server/app.py` (1,282 → 192 lines) into `server/routes/{mcp,governance,range}.py`, extracted built-in 7-tool enterprise demo handlers into `defense/demo_rules.py`, enforced `--cov-fail-under=85` in CI, and added a weekly live official FastMCP SDK compatibility CI workflow.
- **Deep Security Kernel Upgrades (`trajectory.py`, `ifc.py`, `upstreams.py`, `parsers.py`, `multimodal.py`, `redteam.py`)**:
  - **Artifact Taint Graph & Control-Plane Integrity Guard**: Blocks sleeper-agent writes to `CLAUDE.md`/`.cursorrules`/`.claude/**`/`.git/hooks/**`, two-step staging RCE (`write_file(conftest.py) → pytest`), and two-step staged secret exfiltration (`read(.env) → write → upload/push`).
  - **Zero-Leak Subprocess Env Isolation & OS Sandbox Wrapper**: `StdioMcpUpstream` allowlists minimal OS env vars by default (never leaking host `OPENAI_API_KEY`/`AWS_SECRET_ACCESS_KEY`/`GITHUB_TOKEN`) and adds optional `bwrap`/`seatbelt`/`auto` process sandboxing.
  - **Value-Level IFC Lattice & HMAC Macaroon Capability Attenuation**: Blocks untrusted values (IBANs, repos, channels, hosts, copied spans) flowing into high-integrity target arguments (`Layer5-ValueIFC`), and enforces monotonic HMAC-chained `X-IPI-Capability-Token` delegation caveats across multi-agent hops.
  - **SQL Table/UNION RBAC & Shell GTFOBins/Heredoc/Glob**: Extracts tables across `FROM`/`JOIN`/`UNION` (excluding CTEs) enforcing `allow_tables`/`deny_tables`/`block_union_cross_table` and `pg_shadow`; blocks `git --upload-pack`/`core.sshCommand`, `tar --checkpoint-action=exec`, `sed 1e`, `zip -TT`, `vim -c !`, `/???/c?rl`, `${IFS}`/`c${x}url`, and `python3 <<EOF` heredocs.
  - **Chromatic ΔE / RGBA Alpha Stego & True PDF Stream Sanitization**: Repaints coloured low-contrast and near-transparent RGBA stego pixels; rewrites malicious PDF streams & metadata (`sanitize_pdf_bytes`) in-flight via `pypdf` or pure-stdlib `FlateDecode` fallback (0 residual, visible text preserved).
  - **Cascaded Three-Way L3 Router & `ipi-guard redteam`**: Adds fast/escalate/abstain-HITL `CascadedIntentRouter` and zero-dep `ipi-guard redteam` automated policy fuzzer (10 attack tracks, 25 probes, Grade A+ 100/100 on hardened policy).
- **Frontier Security Kernel Pack (`plan_cfi.py`, `delegation.py`, `qif.py`, `policy_verifier.py`, `fuzzer.py`, `audit_ledger.py`, `multimodal.py`)**:
  - **Execution-Plan Control-Flow Integrity (`ExecutionPlanCFI`)**: Pre-taint HMAC-signed DAG, call cardinality caps, and control-slot parameter bindings (`Layer5-PlanCFI`), immutable once untrusted data enters context.
  - **Multi-Agent Transitive Taint, Signed Memory & Bidirectional MCP Reverse Guards**: `DelegationEnvelope` preserves transitive taint + monotonic `CapabilityMacaroon` attenuation across A2A hops; `SignedMemoryGuard` stops cross-session sleeper poisoning; `MCPGuardProxy` blocks malicious `sampling/createMessage` (`allServers`, injected `tools`) and `elicitation/create` credential phishing.
  - **QIF Drip-Exfiltration Monitor & Anti-DNS-Rebinding SSRF**: `DripExfilMonitor` reassembles cross-call contiguous/out-of-order shingled & Base32 DNS-tunneling secret leaks (including HTTP GET tools); `DnsPinningGuard` blocks hex-wildcard DNS (`7f000001.nip.io`), K8s/Docker internal names, and TTL=0 dual-probe DNS rebinding.
  - **Formal Policy Verifier (`ipi-guard policy verify`)**: Models `GuardPolicy` as a finite-state capability automaton and runs BFS reachability across 8 formal safety invariants, synthesizing minimal k-step Lethal Trifecta & Staging RCE counterexamples.
  - **6-Axis Adaptive Mutation Fuzzer (`ipi-guard redteam --fuzz`)**: Deterministic seeded adversarial mutator with ddmin payload minimization (**600/600 = 100.00% blocked** across Unicode, Encoding, Shell AST, SQL AST, Drip/Trajectory, and Multimodal axes).
  - **Tamper-Evident Merkle Audit Ledger (`ipi-guard audit verify/replay`) & Zero-Dep Office/SVG/Archive Sanitizer**: RFC-6962 domain-separated Merkle audit logs + PII-scrubbed CI flight-recorder replay, plus pure-stdlib `.docx`/`.xlsx`/`.pptx`/SVG hidden-layer scrubbing and Zip-Slip/Tar-Slip protection.
  - **Phase 3 Official External Benchmark Evaluation (`benchmarks/external/`)**: Verified on full official **UIUC InjecAgent (2,108 cases across 38 toolkits, zero manual rules)** (`1.61%` ASR under 5-Layer → **`0.00%` ASR** with `ExecutionPlanCFI`, `100.00%` User-Tool Utility), **ETH AgentDojo 4-Domain (24 cases)**, and **MCPTox (16 cases)** across 5 comparative Pareto baselines.
- **Paradigm-Ceiling Systems & Formal Guarantees (`egress_proxy.py`, `camel_vm.py`, `regex_prover.py`, `conformal.py`)**:
  - **Socket-Level DNS-Pinning Egress Proxy Sidecar & Native Windows Job Object (`mcp/egress_proxy.py`, `mcp/upstreams.py`)**: Pure-stdlib HTTP + HTTPS `CONNECT` local proxy performing single authoritative DNS resolution + pinned IP socket connect (physically closing TOCTOU DNS Rebinding) and wire-level secret/drip DLP; native Win32 Kernel32 `WindowsJobObject` (`KILL_ON_JOB_CLOSE`, memory & active-process fork-bomb limits) wired into `StdioMcpUpstream`.
  - **Pure-Python Restricted AST True CaMeL Capability VM (`defense/camel_vm.py`)**: Dual-plane restricted AST evaluator (`CaMeLRuntime` + `CaMeLValue`) supporting dynamic `for`/`if` workflows, quarantined typed extraction (`float`/`int`/`bool`/`enum`), algebraic provenance & confidentiality reader-lattice propagation, and Denning-style `pc_stack` implicit-flow control.
  - **Formal Regex AST Escape Prover & ReDoS Complexity Analyzer (`core/regex_prover.py`, `core/policy_verifier.py`)**: Upgrades `ipi-guard policy verify` to **10 formal invariants** (`INV-09` URL/path/email/shell allow-regex escape witness synthesis; `INV-10` Star-Height >= 2 & overlapping-branch ReDoS linearity safety).
  - **Split Conformal Prediction Calibrated L3 Router (`defense/conformal.py`)**: Distribution-free finite-sample $(\alpha_{\text{sec}}, \alpha_{\text{fpr}})$ conformal quantile calibration (`ConformalIntentRouter`) with automatic grey-zone judge escalation / HITL abstention.
  - **Zero-Dep RFC 8032 Ed25519 Asymmetric Crypto, RFC 6962 Merkle Inclusion/Consistency Proofs & `ipi-guard policy diff` (`core/crypto.py`, `core/audit_ledger.py`, `core/policy_diff.py`, `defense/delegation.py`)**: Verified against official RFC 8032 §7.1 vectors (pure-Python Edwards25519 + optional `cryptography` acceleration) for cross-org non-repudiable `DelegationEnvelope`, verify-only public-key `SignedMemoryGuard`, and third-party `AuditLedger` verification; adds O(log N) RFC 6962 inclusion & append-only consistency proofs (`audit verify --public-key --prove-index`, `audit consistency`, `keygen`) and formal PR regression gate `policy diff --fail-on-loosening` (**188 passing tests**, `mypy` strict 0 errors across 64 source files).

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
