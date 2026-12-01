# GitHub Release Kit — `v5.1.0`

Use this ready-to-paste release sheet when publishing **Agent-IPI Guard** to GitHub.

---

## 1. Repository Metadata (GitHub "About" Panel)

- **Description**:
  `Zero-dependency 5-layer runtime Indirect Prompt Injection (IPI) firewall, Streamable HTTP & multi-server MCP security gateway, binary PNG/PDF stego sanitizer, native Claude Code/Cursor hooks, and reproducible benchmark range.`
- **Topics**:
  `llm-security` `prompt-injection` `indirect-prompt-injection` `mcp` `model-context-protocol` `ai-agent-security` `ai-firewall` `claude-code` `cursor` `taint-tracking` `spotlighting` `python`

---

## 2. One-Command Repository URL Customization (Before Pushing)

Replace `YOUR_ORG/YOUR_REPO` below and run once in PowerShell to replace all 6 placeholder GitHub URLs across the repo:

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

## 3. Ready-to-Paste GitHub Release Notes (`v5.1.0`)

```markdown
## Agent-IPI Guard v5.1.0 — Feature-Complete, Zero-Dependency Runtime Firewall for LLM Agents & MCP

**Agent-IPI Guard** places a deterministic, sub-millisecond **5-layer security boundary outside the LLM**—with **zero third-party core dependencies** (`pip install` directly from GitHub or this release's `.whl`).

### Highlights
- **Hardened Zero-Dep Defense Kernel**: Pure-stdlib POSIX Shell & SQL lexical analyzers (variable obfuscation, `python -c` egress, MySQL `/*!50000 ... */` comments, stacked queries), recursive nested-JSON scanning & DLP, multi-pass URL/path canonicalization (`%252e%252e%252f`, `/workspace/../.env`), wildcard/NAT64/live-DNS SSRF guard, cloud/high-entropy secret auto-redaction, and per-session `Layer5-BudgetGuard` circuit breaker.
- **Production MCP Streamable HTTP & Multi-Server Multiplexer**: Full `POST/GET/DELETE /mcp` (SSE + `Mcp-Session-Id`), multi-server `mcp.json` cross-server taint & Tool Shadowing protection, live MCP `type="image"` PNG stego chunk stripping, `sampling/createMessage` injection guard, `notifications/tools/list_changed` Rug-Pull re-audit, and fail-closed `secrets.compare_digest` control-plane auth.
- **Three-Mode Governance & One-Shot HITL Approval Queue**: `enforce` / `audit` (shadow) / `approve` (one-shot + 300s TTL anti-replay HITL with dual-channel `X-IPI-Approval-Token` & live React Control Plane queue).
- **Zero-Friction Developer Entrypoints**: `ipi-guard scan` (SARIF 2.1.0 + GitHub Action), `ipi-guard wrap`, native **Claude Code / Cursor `PreToolUse` & `PostToolUse` Hooks** (`allow`/`ask`/`deny`), and zero-dependency adapters for **FastMCP**, **OpenAI Agents SDK**, **LangGraph**, **PydanticAI**, and **LangChain**.
- **Honest External Benchmarks & Threat Model**: Reproducible adapters for **AgentDojo**, **InjecAgent**, and **MCPTox** with transparent out-of-scope residual disclosure (`docs/THREAT_MODEL.md`, `benchmarks/results/EXTERNAL_BENCHMARKS.md`), plus 172 internal scenarios and 116 automated tests (incl. 50 KB ReDoS & fuzz regressions).

### Quick Install (No PyPI Account Needed)
```bash
pip install "git+https://github.com/agent-ipi-guard/agent-ipi-guard.git@v5.1.0"
# Full Control Plane + Multimodal + Neural extras:
pip install "agent-ipi-guard[all] @ git+https://github.com/agent-ipi-guard/agent-ipi-guard.git@v5.1.0"
```
```
