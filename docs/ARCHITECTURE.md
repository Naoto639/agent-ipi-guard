# Architecture & Defense-in-Depth Kernel (`v6.0.0`)

## 1. Dual-Paradigm Runtime Defense Architecture

**Agent-IPI Guard v6.0.0** enforces deterministic, zero-dependency security **outside** the LLM's probabilistic alignment boundary, unifying two complementary architectures validated across **2,108 official UIUC InjecAgent cases**, **7 live LLMs (810 runs)**, and **40 live adaptive PAIR rounds**:

1. **Universal 5-Layer Runtime Firewall (`AgentIPIGuard` / `MCPGuardProxy`)**: Works with *any* model tier at **`100.00%` benign & under-attack utility** (`0.80–4.65 ms` overhead), combining multimodal binary scrubbing, nonce Spotlighting, Conformal-calibrated L3 intent routing, pure-stdlib Shell/SQL/SSRF/Control-Plane parsers, Value-Level IFC, Artifact Taint Graph, QIF Drip Monitor, and Execution-Plan CFI.
2. **Optional Structural Dual-Plane Isolation (`CaMeLRuntime` AST VM)**: On strong coding models (e.g., `gpt-5.6-sol`), the Privileged Planner compiles a restricted Python AST *without ever seeing untrusted tool outputs*, delivering **`0.00% ASR` by construction**, **`100.00%` 1-shot AST utility**, **`0.41–0.54 ms`** VM overhead, and **`-42.5%` to `-62.3%` fewer tokens** than multi-turn ReAct loops.

```mermaid
flowchart LR
    U["Trusted User Prompt"] --> P["Negation Stripping / Pre-Taint Plan-CFI or CaMeL AST"]
    E["Untrusted Output (HTML / PDF / PNG / SVG / Office / ZIP / MCP)"] --> L1["L1: Multimodal Binary & DOM Sanitizer"]
    L1 --> L2["L2: Compact Spotlighting Nonce + Value-Level IFC"]
    L2 --> LLM["Stochastic LLM Planner"]
    LLM --> TC["Proposed Tool Call (SDK / MCP / IDE Hook)"]
    P --> L3
    TC --> G0["Stage 0: BudgetGuard + CapabilityMacaroon + ExecutionPlanCFI"]
    G0 --> L3["L3: Universal Intent + Split-Conformal / Cascaded Router"]
    L3 --> L4["L4: UniversalPolicy + Pure-Stdlib Shell/SQL/Path/DLP"]
    L4 --> L5["L5: Artifact Taint Graph + ValueIFC + QIF Drip + DNS-Pinning"]
    L5 -->|Denied / HITL| DENY["SecurityBlockError / MCP isError / HITL + RFC 6962 Audit"]
    L5 -->|Allowed + Sanitized| EXEC["Downstream Tool / EgressProxySidecar / OS Sandbox"]
    LLM --> OUT["L5 Outbound Reply Guard (Beacons, Phishing URLs, Secrets)"]
```

## 2. Acyclic Package Layering (`src/agent_ipi_guard/`)

To guarantee strictly **zero third-party core runtime dependencies (`dependencies = []`)** and prevent circular imports, all 66 source modules follow a directed acyclic layering graph:

```mermaid
flowchart TD
    CORE["core/ (models, policy, policy_verifier, policy_diff, regex_prover, policy_learner, crypto Ed25519, audit_ledger RFC 6962, fuzzer, redteam, telemetry, http_client)"]
    DEF["defense/ (layer1..5, parsers, normalizer, multimodal + multimodal_pdf + multimodal_docs, trajectory, ifc, plan_cfi, camel_vm, conformal, delegation, qif, policy_engine, embeddings, gateway)"]
    SDK["sdk/ (AgentIPIGuard + FastMCP / OpenAI Agents / LangGraph / PydanticAI / LangChain adapters)"]
    MCP["mcp/ (MCPGuardProxy, supply_chain, egress_proxy + WindowsJobObject, async Stdio/HTTP/MultiServer upstreams, scanner, hooks, store, gateway)"]
    BENCH["benchmark/ (sandbox, OpenAI + Anthropic /messages clients, runner, workflow, reporting) + benchmarks/external/ (InjecAgent 2108, AgentDojo, MCPTox, Live Exp A & PAIR Exp B)"]
    SRV["server/ (app.py factory + modular routes/{mcp,governance,range}.py + React+TS SPA)"]
    CLI["cli.py (ipi-guard: ui/gateway/proxy/scan/wrap/hook/policy learn|verify|diff/keygen/audit verify|consistency|replay/redteam/eval/workflow/bench-http/doctor)"]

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

## 3. Core Kernel Subsystems & Threat Coverage

| Subsystem | Module(s) | Deterministic Guarantee |
| :--- | :--- | :--- |
| **Multimodal Binary & Document Sanitizer** | `defense/multimodal.py`, `multimodal_pdf.py`, `multimodal_docs.py` | Strips hidden DOM/CSS/SVG, repaints light/dark/chromatic-ΔE/RGBA stego pixels (`0.0% FPR` on benign controls), rewrites PDF `3 Tr`/`7 Tr`/white/micro-font streams, scrubs `.docx`/`.xlsx`/`.pptx` hidden runs/formulas/notes, blocks Zip-Slip/Tar-Slip/bombs |
| **Universal Policy & Parser Sandbox** | `defense/policy_engine.py`, `parsers.py`, `normalizer.py` | Zero-shot CamelCase/snake_case capability inference, pure-stdlib POSIX shell & SQL lexers (wrapper unwrapping, GTFOBins, heredocs, CTE-aware table/UNION RBAC), nested-JSON walker, path canonicalization |
| **Split-Conformal & Cascaded L3 Intent** | `defense/layer3_intent.py`, `conformal.py`, `embeddings.py` | Negation-clause stripping, tool-agnostic semantic alignment, optional ONNX PromptGuard / Quarantined-LLM judge, finite-sample $(\alpha_{\text{sec}}, \alpha_{\text{fpr}})$ conformal thresholds with automatic grey-zone abstention |
| **Stateful Trajectory, IFC & QIF Drip** | `defense/trajectory.py`, `ifc.py`, `qif.py` | Artifact Taint Graph blocking sleeper control-plane writes (`CLAUDE.md`, `.claude/`, `.git/hooks/`) & 2-step staging RCE; Value-Level IFC lattice; cross-call shingle/Base32/DNS/GET-URL drip-exfil reassembly |
| **Execution-Plan CFI & True CaMeL AST VM** | `defense/plan_cfi.py`, `camel_vm.py` | Pre-taint HMAC-signed DAG/cardinality/control-slot locking (`0.00%` on 2,108 InjecAgent cases); restricted Python AST VM with algebraic provenance, reader lattice, typed `extract_typed`, and Denning `pc_stack` implicit-flow control |
| **Socket Egress Proxy & OS Containment** | `mcp/egress_proxy.py`, `mcp/upstreams.py` | Pure-stdlib local HTTP + HTTPS `CONNECT` DNS-pinning proxy (eliminating TOCTOU DNS Rebinding) + wire DLP; zero-leak env allowlist + Linux `bwrap` / macOS `seatbelt` / native Win32 `WindowsJobObject` |
| **Bidirectional MCP & A2A Security** | `mcp/proxy.py`, `supply_chain.py`, `defense/delegation.py` | Tool Poisoning/Shadowing/SHA-256 Rug-Pull pinning; reverse `sampling/createMessage` (`allServers`, injected `tools`) & `elicitation/create` phishing guards; Ed25519-signed `DelegationEnvelope` + monotonic `CapabilityMacaroon` + `SignedMemoryGuard` |
| **Formal Policy Verifier, Diff & Crypto Audit** | `core/policy_verifier.py`, `regex_prover.py`, `policy_diff.py`, `crypto.py`, `audit_ledger.py` | 5-bit attack-graph BFS + **10 formal invariants** (`INV-01..INV-10`, incl. Regex AST escape witness synthesis & ReDoS linearity); `policy diff --fail-on-loosening` PR gate; RFC 8032 Ed25519 & RFC 6962 $O(\log N)$ Merkle inclusion/consistency proofs |

See [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) for formal trust boundaries, honest out-of-scope residuals, and competitive comparison.
