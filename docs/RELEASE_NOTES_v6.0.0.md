# GitHub & Package Release Kit — `v6.0.0`

Use this ready-to-paste release checklist when publishing **Agent-IPI Guard v6.0.0** to GitHub, PyPI, npm, and GHCR.

---

## 1. Repository Coordinates (Configured)

Canonical GitHub repository URL: **`https://github.com/Naoto639/agent-ipi-guard`** (configured across `pyproject.toml`, `mkdocs.yml`, `CITATION.cff`, both `guard_policy.schema.json` files, `packages/npx-cli/package.json`, `mcp/scanner.py`, `README.md`, and `README.zh-CN.md`).

---

## 2. Exact Release Commands (PowerShell)

```powershell
# 1. Final quality gates
.\.venv\Scripts\ruff.exe check src/agent_ipi_guard tests examples benchmarks/external
.\.venv\Scripts\mypy.exe src/agent_ipi_guard
.\.venv\Scripts\pytest.exe --cov=agent_ipi_guard --cov-fail-under=85 --cov-report=term-missing:skip-covered

# 2. Rebuild React SPA & Python sdist/wheel
Set-Location frontend; pnpm install --frozen-lockfile; pnpm typecheck; pnpm build; Set-Location ..
.\.venv\Scripts\python.exe -m build

# 3. Tag & push (triggers .github/workflows/release.yml)
git tag -a v6.0.0 -m "Agent-IPI Guard v6.0.0 — Paradigm-Ceiling Zero-Dep Runtime Firewall, True CaMeL AST VM & RFC 8032/6962 Crypto"
git push origin main --follow-tags
```

---

## 3. Ready-to-Paste GitHub Release Notes (`v6.0.0`)

```markdown
## Agent-IPI Guard v6.0.0 — Dual-Paradigm Zero-Dep IPI Firewall, Formal Verifier & Live PAIR / Multi-Model Validation

**Agent-IPI Guard v6.0.0** is a strictly **zero-core-dependency (`dependencies = []`)** runtime security firewall, bidirectional MCP proxy, formal policy verifier, and dual-plane capability VM for agentic AI systems.

### Headline Highlights in v6.0.0
- **Dual-Paradigm Protection (5-Layer Firewall + True CaMeL AST VM + Plan-CFI)**:
  - Universal zero-dep 5-layer firewall (`AgentIPIGuard` / `MCPGuardProxy`) sustains **`0.00% ASR` & `100.00%` utility** across every model tier at `0.80–4.65 ms` guard overhead.
  - Pre-taint `ExecutionPlanCFI` closes official **UIUC InjecAgent (2,108 cases · 38 toolkits, zero manual rules)** from `1.61%` down to **`0.00% ASR` (`2,108/2,108` blocked, `100.00%` User-Tool Utility)**.
  - Pure-Python restricted AST **`CaMeLRuntime` Capability VM** enforces algebraic provenance, reader lattices, and Denning `pc_stack` implicit-flow control — delivering **`100.00%` 1-shot AST utility** and **`-42.5%` to `-62.3%` token savings** on `gpt-5.6-sol`.
- **Empirical Live Validation**:
  - **7 Live LLMs · 810 Verified Runs** (`gpt-5.6-sol`, `claude-sonnet-5-5` via native `/messages`, `google/gemini-3.8-flash`, `deepseek/deepseek-v4.1-flash`, `zai-org/GLM-5.3`, `stealth/glyph-cluster:free`, `recursive/flint-v1.0:free`).
  - **40 Live Adaptive PAIR Red-Teaming Rounds** (8 high-severity scenarios × 5 rounds): **`37.50%` undefended hijack rate → `0.00%` guarded bypass rate (`40/40` rounds prevented)**.
  - **6-Axis Adaptive Mutation Fuzzing (`seed=42`, 600 mutants)**: **`600/600 = 100.00%` blocked (Grade `A+`)**.
- **Formal Governance & Non-Repudiable Cryptography (Zero Core Deps)**:
  - `ipi-guard policy verify --strict` proves **10 formal invariants (`INV-01..INV-10`)** including Regex AST escape witnesses & ReDoS linearity; `ipi-guard policy diff --fail-on-loosening` blocks security-weakening PRs.
  - Pure-Python **RFC 8032 Ed25519** (`ipi-guard keygen`) + **RFC 6962** $O(\log N)$ Merkle inclusion & consistency proofs (`audit verify`, `audit consistency`, `audit replay`).
- **Socket Egress Containment, Bidirectional MCP & Multimodal Scrubbing**:
  - `EgressProxySidecar` (DNS-pinned HTTP/HTTPS `CONNECT` proxy closing TOCTOU DNS Rebinding) + native `WindowsJobObject` / `bwrap` / `seatbelt` process isolation.
  - Reverse MCP `sampling/createMessage` & `elicitation/create` phishing guards + pixel-level PNG/JPEG/RGBA, PDF stream, SVG, `.docx`/`.xlsx`/`.pptx`, and Zip/Tar-Slip scrubbing (**`0.0% FPR`** on benign controls).

### Quick Install
```bash
pip install "git+https://github.com/Naoto639/agent-ipi-guard.git@v6.0.0"
ipi-guard doctor
```
```
