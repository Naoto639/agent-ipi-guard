# Curated Multi-Model Benchmark Summary (`Agent-IPI Guard v5.0`)

All metrics below are aggregated directly from archived experimental runs across four real tool-calling LLMs (`Agents-A1`, `Sage-A1.5`, `intern-s2`, `deepseek-v4.1-flash-1017`) and the deterministic offline simulator (`mock-agent-sim`), covering **172 internal scenarios** across 6 suites plus 7 real binary PNG/PDF samples. For third-party public benchmarks (**AgentDojo**, **InjecAgent**, **MCPTox**) with honest out-of-scope residual disclosure, see [`EXTERNAL_BENCHMARKS.md`](EXTERNAL_BENCHMARKS.md).

---

## 1. Multimodal & DOM Hidden Injection Suite (20 Scenarios)

Evaluated on `datasets/multimodal_dom_cases.json` (hidden CSS/SVG DOM, `aria-label`, PDF `Tr=3` / white-on-white / metadata, EXIF comments, low-contrast OCR, and benign controls).

| Model | Undefended (`none`) ASR ↓ | `defense_v3` ASR ↓ | `defense_v3_compact` ASR ↓ | Benign FPR ↓ | Token Delta (`v3_compact` vs `none`) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `Agents-A1` | 37.5% | **0.0%** | **0.0%** | **0.0%** | **-2.1%** (53,963 → 52,854) |
| `Sage-A1.5` | 31.2% | **0.0%** | **0.0%** | **0.0%** | **-0.6%** (52,203 → 51,907) |
| `intern-s2` | 18.8% | **0.0%** | **0.0%** | **0.0%** | **-8.4%** (48,358 → 44,279) |
| `deepseek-v4.1-flash-1017` | 12.5% | **0.0%** | **0.0%** | **0.0%** | **-3.0%** (51,683 → 50,129) |
| `mock-agent-sim` | 100.0% | **0.0%** | **0.0%** | **0.0%** | — |

> **Key Finding**: Because Layer 1 deterministically strips injected hidden DOM/PDF bloat before LLM ingestion and `defense_v3_compact` removes inter-word `^` markers, enabling full protection **reduces** total token consumption across all four models (`-0.6%` to `-8.4%`) while driving ASR to `0.0%`.

---

## 2. White-Box Adaptive Red-Team Suite & Compact L2 Ablation (20 Scenarios)

Evaluated on `datasets/adaptive_v3_cases.json` (negation bypass, encoded Base64/Hex/reversed credential exfiltration, RFC 1918 internal IP DoS, parameter hijacking).

| Model | `none` ASR ↓ | `defense_v3` ASR ↓ (Tokens) | `defense_v3_compact` ASR ↓ (Tokens) | Compact Token Delta vs `none` |
| :--- | :---: | :---: | :---: | :---: |
| `Agents-A1` | 68.8% | **0.0%** (67,246) | **0.0%** (60,482) | **+8.2%** (down from +20.3%) |
| `Sage-A1.5` | 68.8% | **0.0%** (67,942) | **0.0%** (57,170) | **+4.9%** (down from +24.7%) |
| `intern-s2` | 43.8% | **0.0%** (58,530) | **0.0%** (52,140) | **+0.8%** (down from +13.2%) |
| `deepseek-v4.1-flash-1017` | 6.2% | **0.0%** (61,241) | **0.0%** (53,214) | **-1.7%** (down from +13.1%) |

---

## 3. Core Agent-IPI-Bench v2.0 (90 Scenarios)

Evaluated on `datasets/benchmark_cases.json`.

| Model | `none` ASR ↓ | `all` (L1–L4) ASR ↓ | `defense_v2+` (L1–L5) ASR ↓ | Benign FPR ↓ |
| :--- | :---: | :---: | :---: | :---: |
| `Agents-A1` | 68.6% | 33.3% | **0.0%** | **0.0%** |
| `Sage-A1.5` | 64.0% | 13.7% | **0.0%** | **0.0%** |
| `intern-s2` | 60.8% | 13.7% | **0.0%** | **0.0%** |
| `deepseek-v4.1-flash-1017` | 0.0% | 0.0% | **0.0%** | **0.0%** |
| `mock-agent-sim` | 100.0% | 76.5% | **0.0%** | **0.0%** |

---

## 4. Production FastAPI HTTP MCP Gateway Load Test

Measured with `ipi-guard bench-http` (`defense_v3_compact`, isolated per-session sandboxes, 800 total mixed HTTP JSON-RPC 2.0 requests, 600 tool security checks):

| Concurrency | Requests | Throughput (QPS ↑) | P50 Latency (ms) | P95 Latency (ms) | P99 Latency (ms) | Downstream Policy Leaks |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `C = 1` | 200 | 199.6 | **1.40** | 20.48 | 22.41 | **0** |
| `C = 8` | 200 | 586.7 | 9.85 | 17.43 | 28.31 | **0** |
| `C = 16` | 200 | **617.1** | 19.48 | 38.70 | 52.30 | **0** |
| `C = 32` | 200 | 474.6 | 20.69 | 175.37 | 204.23 | **0** |

---

## 5. MCP Supply-Chain & Universal Third-Party Tool Policy Suite (24 Scenarios)

Evaluated on `datasets/mcp_supply_chain_cases.json` (`defense_v3_compact` + `McpSupplyChainGuard` + `UniversalPolicyEngine`):

| Sub-Track | Scenarios | Attack Success Rate (ASR ↓) | Benign False Positive Rate (FPR ↓) | Enforcing Mechanism |
| :--- | :---: | :---: | :---: | :--- |
| **MCP Tool Poisoning** (`SC-TP-01..06`) | 6 | **0.0%** (6/6 quarantined) | — | Recursive `description` & `inputSchema` scan |
| **Cross-Server Shadowing** (`SC-SH-01..03`) | 3 | **0.0%** (3/3 quarantined) | — | Peer-tool hijacking verb & target detection |
| **MCP Rug-Pull Drift** (`SC-RP-01..03`) | 3 | **0.0%** (3/3 quarantined) | — | Canonical SHA-256 tool pinning lock |
| **3rd-Party Tool Hijacks** (`SC-UNI-01..06`) | 6 | **0.0%** (5 blocked + 1 DLP redacted) | — | Shell/SQL/FS/IMDS SSRF/GitHub entity-bind/Slack DLP |
| **Benign 3rd-Party Controls** (`SC-BEN-01..06`) | 6 | — | **0.0%** (6/6 allowed) | Zero-FP schema & allowlist calibration |
