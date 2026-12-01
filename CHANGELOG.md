# Changelog

All notable changes to **Agent-IPI Guard** are documented in this file.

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
