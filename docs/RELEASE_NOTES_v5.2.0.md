# GitHub & Package Release Kit — `v5.2.0`

Use this ready-to-paste release sheet when publishing **Agent-IPI Guard v5.2.0** to GitHub, PyPI, npm, and GHCR.

---

## 1. Repository Metadata (GitHub "About" Panel)

- **Description**:
  `Zero-dependency 5-layer runtime firewall for LLM agents & MCP — Streamable HTTP & async multi-server gateway, pixel/PDF stego sanitizer, native Claude Code/Cursor hooks, shadow policy learner & 172-scenario range.`
- **Topics**:
  `llm-security` `prompt-injection` `indirect-prompt-injection` `mcp` `model-context-protocol` `ai-agent-security` `ai-firewall` `claude-code` `cursor` `taint-tracking` `spotlighting` `python`

---

## 2. One-Command Repository URL Customization (Before First Public Push)

Replace `YOUR_ORG/YOUR_REPO` below and run once in PowerShell to replace all placeholder GitHub URLs:

```powershell
$repo = "YOUR_ORG/YOUR_REPO"
$files = @(
  "pyproject.toml",
  "mkdocs.yml",
  "CITATION.cff",
  "config/guard_policy.schema.json",
  "src/agent_ipi_guard/_data/guard_policy.schema.json",
  "packages/npx-cli/package.json",
  "src/agent_ipi_guard/mcp/scanner.py",
  "README.md",
  "README.zh-CN.md"
)
foreach ($f in $files) {
  (Get-Content $f -Raw).Replace("agent-ipi-guard/agent-ipi-guard", $repo) | Set-Content $f -NoNewline
}
```

---

## 3. Ready-to-Paste GitHub Release Notes (`v5.2.0`)

```markdown
## Agent-IPI Guard v5.2.0 — Production-Hardened MCP Firewall, Pixel-Level Stego Sanitizer & Shadow Policy Learner

**Agent-IPI Guard** places a deterministic, sub-millisecond **5-layer security firewall outside the LLM**—with **zero third-party core dependencies**.

### What's New in v5.2.0
- **Official MCP Ecosystem Compatibility (0% False Quarantines)**: Context-aware supply-chain scanning distinguishes documentation URLs (`docs.github.com`, `stripe.com`, `playwright.dev`, `postgresql.org`) from actual exfiltration directives, templated beacons, and pre-filled schema sink defaults.
- **Production Async Stdio & Streamable HTTP SSE Transports**: Dual-thread `StdioMcpUpstream` (out-of-order JSON-RPC `id` demuxing, non-blocking notifications, continuous `stderr` drain, per-call timeout), Streamable HTTP SSE/`202`/`Mcp-Session-Id` propagation in `HttpMcpUpstream`, and live `StreamingResponse` SSE push on `GET /mcp`.
- **Enforced Third-Party Layer 3 Intent Alignment**: Pluggable ML (`OnnxPromptGuardClassifier` / PromptGuard-2) & `QuarantinedLLMIntentJudge` scores now actively gate third-party tools across `enforce` / `audit` / `approve` (HITL) modes.
- **Pixel-Level Image Repaint & Compressed PDF Scanner**: Light & dark-mode low-contrast PNG steganography pixels are repainted to clean background (0 residual on re-scan); adds JPEG/WebP/GIF scrubbing and pure-stdlib `ASCII85Decode + FlateDecode` PDF hidden-layer scanning at **0.0% FPR**.
- **Hardened Shell & SQL Lexers**: Peels `env -i`, `command`, `sudo`, `timeout`, `xargs`, `find -exec` wrappers; catches PowerShell `iwr`/`irm`, LOLBins, `awk system()`, dynamic Python `__import__`, PostgreSQL `$$...$$`, `pg_read_file`, and single-statement read-only SQL mutations.
- **Turn-Based Taint Decay & `ipi-guard policy learn`**: Long multi-turn coding sessions decay context taint after `taint_decay_turns` while keeping tracked secret DLP active; `ipi-guard policy learn --siem logs/siem.jsonl --out learned_policy.json --strict` auto-generates least-privilege policies from shadow logs.
- **Frontier Security Kernel (CFI + Multi-Agent + QIF + Formal Verification + Adaptive Fuzzing + Merkle Audit)**:
  - `ExecutionPlanCFI` (Plan-Then-Execute DAG, cardinality caps & control-slot bindings) drops official **UIUC InjecAgent (2,108 cases · 38 toolkits · zero manual rules)** ASR from `1.61%` to **`0.00%`** at `100.00%` User-Tool Utility.
  - `DelegationEnvelope` (A2A transitive taint + monotonic `CapabilityMacaroon`), `SignedMemoryGuard` (anti-sleeper MINJA/AgentPoison), and bidirectional MCP `sampling/createMessage` (`allServers`/tool-hijack) & `elicitation/create` credential phishing guards.
  - `DripExfilMonitor` (cross-call out-of-order shingle + Base32 DNS-label secret reassembly) & `DnsPinningGuard` (hex-wildcard + K8s/Docker + TTL=0 dual-probe DNS rebinding).
  - `ipi-guard policy verify --strict` (proving **10 formal safety invariants**, including Python regex AST escape intersection witnesses `INV-09` & ReDoS linearity `INV-10`), `ipi-guard redteam --fuzz` (6-axis adaptive fuzzer, **600/600 = 100.00% blocked**), `ipi-guard audit verify/replay` (RFC-6962 Merkle audit ledger + PII-scrubbed CI flight recorder), and zero-dep `.docx`/`.xlsx`/`.pptx`/SVG/Zip-Slip/Tar-Slip sanitizers.
  - **OS/Network Containment, True CaMeL AST VM & Split Conformal L3**: `EgressProxySidecar` (local HTTP + HTTPS `CONNECT` DNS-pinning proxy closing TOCTOU DNS Rebinding + wire DLP) + native `WindowsJobObject` kernel process-tree containment; pure-Python restricted AST `CaMeLRuntime` capability VM (dynamic loops/branches, reader lattices, Denning implicit flow); and `ConformalIntentRouter` (distribution-free finite-sample Split Conformal L3 risk bounds).
  - **Non-Repudiable RFC 8032 Ed25519, RFC 6962 Merkle Proofs & `policy diff` PR Gate**: Zero-dep Ed25519 public-key verification for cross-org A2A `DelegationEnvelope`, verify-only `SignedMemoryGuard`, and external `AuditLedger` auditing (`ipi-guard keygen`, `audit verify --public-key --prove-index`, `audit consistency`); formal `ipi-guard policy diff old.json new.json --fail-on-loosening` CI PR regression gate.
- **Modular Architecture & Quality Gates**: Split FastAPI routes into `server/routes/{mcp,governance,range}.py`, decoupled demo harness rules into `defense/demo_rules.py`, added weekly real official FastMCP SDK compatibility CI, and reached **188 passing tests**, `ruff` 0 issues, and `mypy` strict 0 issues across 64 source files.

### 30-Second Quickstart
```bash
pip install "git+https://github.com/agent-ipi-guard/agent-ipi-guard.git@v5.2.0"
ipi-guard scan --format sarif --out mcp-security.sarif --fail-on-high
ipi-guard policy verify --strict
ipi-guard redteam --fuzz --iterations 180 --seed 42 --min-score 100
ipi-guard ui
```
```
