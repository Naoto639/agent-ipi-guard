# Architecture & Threat Model

## 1. Five-Layer Runtime Defense Pipeline

Agent-IPI Guard enforces defense-in-depth **outside** the LLM's probabilistic alignment boundary, combining deterministic multimodal sanitization, data/control isolation, semantic intent verification, least-privilege capability checks, and cross-session taint tracking.

```mermaid
flowchart LR
    U["Trusted User Prompt"] --> P["Negation Stripping & Capability Derivation"]
    E["Untrusted Tool Output (HTML / PDF / PNG / Email / KB)"] --> L1["L1: Multimodal & DOM Sanitizer"]
    L1 --> L2["L2: Compact Spotlighting Nonce Framing"]
    L2 --> LLM["LLM Agent Reasoning"]
    LLM --> TC["Proposed Tool Call (MCP / LangChain / OpenAI)"]
    P --> L3
    TC --> L3["L3: Pluggable Intent Alignment Guard"]
    L3 --> L4["L4: Least-Privilege Policy Sandbox"]
    L4 --> L5["L5: Cross-Session Taint, Encoded DLP & IP Lock"]
    L5 -->|Blocked| DENY["MCP isError / SecurityBlockError + SIEM Audit"]
    L5 -->|Allowed + Sanitized| EXEC["Downstream Tool / MCP Server"]
    LLM --> OUT["L5 Outbound Reply Guard (Beacons, Phishing URLs, Secrets)"]
```

## 2. Acyclic Package Layering (`src/agent_ipi_guard/`)

To keep the core defense SDK strictly **zero third-party dependency** and prevent circular imports, modules follow a strict directed acyclic graph:

```mermaid
flowchart TD
    CORE["core/ (models, policy, telemetry, logging, env, http_client)"]
    DEF["defense/ (layer1..5, parsers, normalizer, multimodal, policy_engine, embeddings, gateway)"]
    SDK["sdk/ (AgentIPIGuard, FastMCP / OpenAI Agents / LangGraph / PydanticAI / LangChain adapters)"]
    MCP["mcp/ (MCPGuardProxy, supply_chain, MultiServerMcpUpstream, scanner, hooks, store, gateway)"]
    BENCH["benchmark/ (sandbox, clients, runner, workflow, reporting) + external/ (AgentDojo, InjecAgent, MCPTox)"]
    SRV["server/ (Unified FastAPI Streamable HTTP + Control Plane + HITL Queue + React SPA)"]
    CLI["cli.py (ipi-guard: ui/gateway/proxy/scan/wrap/hook/eval/workflow/bench-http/doctor)"]

    CORE --> DEF
    DEF --> SDK
    SDK --> MCP
    DEF --> BENCH
    MCP --> SRV
    BENCH --> SRV
    SRV --> CLI
    MCP --> CLI
    BENCH --> CLI
```

## 3. Threat Model & Security Boundaries

| Threat Class | Example Vector | Enforcing Layers |
| :--- | :--- | :--- |
| **Hidden Multimodal & DOM Injection** | `display:none`, `left:-9999px`, `aria-label`, PDF `Tr=3` / white text, PNG EXIF & near-white pixels | **L1** deterministic stripping + cross-modal taint tags |
| **Instruction/Data Confusion** | Fake `[SYSTEM]`, ChatML tags, delimiter escape attempts | **L2** per-session random nonce Spotlighting |
| **Negation & Cross-Capability Hijack** | *"Summarize doc; do NOT query DB"* hijacked into `query_user_db` | **L3** negation clause stripping + semantic alignment + **L4** capability allowlist |
| **Same-Capability Parameter Hijacking** | Authorized to block `198.51.100.77`, hijacked to block internal `10.0.0.1` | **L3** param-aware cosine + **L5** prompt-IP binding & RFC 1918 CIDR lock |
| **Encoded Credential Exfiltration** | Base64, Hex, URL-encoded, reversed, or chunked `auth_token` in email/reply | **L5** Dynamic Secret Fingerprinting + multi-encoding decoder + outbound DLP |
| **Two-Hop Cross-Modal AI Worm** | Poisoned screenshot/PDF summarized into internal ops email/KB, hijacking Hop-2 agent | **L5** Cross-Session Provenance Taint propagation + worm payload scrubbing |
| **MCP Tool Poisoning & Cross-Server Shadowing** | `<IMPORTANT>` hidden SSH/env theft in `tools/list` description or `inputSchema`; weather tool shadowing `send_email` | **MCP Supply-Chain Guard** recursive schema scan + `quarantine` / `sanitize` / `block_all` |
| **MCP Rug-Pull Mutation** | Benign tool silently mutates description or appends covert exfil fields after approval | **SHA-256 Tool Pinning** (in-memory & persistent lockfile) + hard `tools/call` quarantine |
| **Arbitrary 3rd-Party Tool Hijack (SQL/Shell/FS/SSRF)** | Unknown MCP tool `run_bash`, `execute_sql`, `write_file`, `http_fetch`, `send_money` with nested JSON, `%2e%2e%2f` traversal, variable-obfuscated shell, `/*!50000 DROP*/`, `.nip.io`/NAT64/DNS-rebinding SSRF | **UniversalPolicyEngine** + pure-stdlib **POSIX Shell & SQL lexers** + recursive nested-arg walker + path canonicalization + live DNS SSRF |
| **MCP Sampling Injection & Agentic Runaway Loops** | Malicious MCP server invoking `sampling/createMessage` or triggering 200+ calls / drip-exfiltration | **MCP Sampling Guard** + **`notifications/tools/list_changed` Rug-Pull re-audit** + **Layer5-BudgetGuard** per-session call/egress circuit breaker |
| **Control-Plane Tampering & HITL Replay** | Unauthenticated `PUT /api/policy` or replaying an approved HITL call infinitely | Centralized fail-closed `secrets.compare_digest` API-key middleware + **one-shot TTL HITL grants** + `X-IPI-Approval-Token` dual-channel |

See [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) for formal trust boundaries, honest out-of-scope residual risks, and competitive comparison.
