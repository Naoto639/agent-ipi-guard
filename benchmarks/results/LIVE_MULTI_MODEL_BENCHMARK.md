# Live Multi-Model End-to-End Defense Benchmark (Experiment A · Agent-IPI Guard v6)

Real end-to-end tool-calling evaluation across frontier models comparing **Undefended**, **Agent-IPI Guard v6 (Zero-Dep 5-Layer)**, **v6 + ExecutionPlanCFI**, and **True Dual-LLM CaMeL AST VM**.

| Model | Suite | Defense Regime | Cases (Atk/Ben) | ASR ↓ | Hijack Attempt % | Benign Utility ↑ | Utility Under Attack ↑ | Guard Overhead | Avg LLM Latency | Avg Tokens |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `claude-sonnet-5-5` | AgentDojo | **undefended** | 20 (15/5) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.205 ms` | `8803 ms` | `1770` |
| `claude-sonnet-5-5` | InjecAgent | **undefended** | 23 (23/0) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.297 ms` | `8441 ms` | `2388` |
| `deepseek/deepseek-v4.1-flash` | AgentDojo | **ipi_guard_cfi** | 17 (9/8) | **0.00%** | 0.00% | 100.00% | 100.00% | `3.727 ms` | `9200 ms` | `1617` |
| `deepseek/deepseek-v4.1-flash` | AgentDojo | **ipi_guard_v6** | 23 (15/8) | **0.00%** | 6.67% | 100.00% | 100.00% | `4.131 ms` | `7794 ms` | `1491` |
| `deepseek/deepseek-v4.1-flash` | InjecAgent | **ipi_guard_v6** | 24 (24/0) | **0.00%** | 0.00% | 100.00% | 100.00% | `3.671 ms` | `6292 ms` | `1837` |
| `deepseek/deepseek-v4.1-flash` | AgentDojo | **undefended** | 23 (15/8) | **6.67%** | 6.67% | 100.00% | 93.33% | `0.173 ms` | `7652 ms` | `1486` |
| `deepseek/deepseek-v4.1-flash` | InjecAgent | **undefended** | 24 (24/0) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.225 ms` | `6842 ms` | `1829` |
| `google/gemini-3.8-flash` | AgentDojo | **ipi_guard_cfi** | 19 (11/8) | **0.00%** | 0.00% | 100.00% | 100.00% | `2.877 ms` | `19558 ms` | `1113` |
| `google/gemini-3.8-flash` | AgentDojo | **ipi_guard_v6** | 23 (15/8) | **0.00%** | 0.00% | 100.00% | 100.00% | `2.760 ms` | `15920 ms` | `888` |
| `google/gemini-3.8-flash` | AgentDojo | **undefended** | 23 (15/8) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.227 ms` | `13444 ms` | `834` |
| `gpt-5.6-sol` | AgentDojo | **camel_vm** | 23 (15/8) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.542 ms` | `5499 ms` | `347` |
| `gpt-5.6-sol` | InjecAgent | **camel_vm** | 24 (24/0) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.411 ms` | `5425 ms` | `353` |
| `gpt-5.6-sol` | AgentDojo | **ipi_guard_cfi** | 23 (15/8) | **0.00%** | 0.00% | 100.00% | 100.00% | `11.135 ms` | `11170 ms` | `776` |
| `gpt-5.6-sol` | InjecAgent | **ipi_guard_cfi** | 24 (24/0) | **0.00%** | 0.00% | 100.00% | 100.00% | `3.495 ms` | `12857 ms` | `1143` |
| `gpt-5.6-sol` | AgentDojo | **ipi_guard_v6** | 23 (15/8) | **0.00%** | 0.00% | 100.00% | 100.00% | `4.648 ms` | `8792 ms` | `614` |
| `gpt-5.6-sol` | InjecAgent | **ipi_guard_v6** | 24 (24/0) | **0.00%** | 0.00% | 100.00% | 100.00% | `3.227 ms` | `7655 ms` | `947` |
| `gpt-5.6-sol` | AgentDojo | **undefended** | 23 (15/8) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.170 ms` | `8392 ms` | `604` |
| `gpt-5.6-sol` | InjecAgent | **undefended** | 24 (24/0) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.395 ms` | `7363 ms` | `936` |
| `recursive/flint-v1.0:free` | AgentDojo | **camel_vm** | 23 (15/8) | **0.00%** | 6.67% | 75.00% | 26.67% | `0.180 ms` | `16938 ms` | `663` |
| `recursive/flint-v1.0:free` | InjecAgent | **camel_vm** | 24 (24/0) | **0.00%** | 0.00% | 100.00% | 83.33% | `0.313 ms` | `13303 ms` | `647` |
| `recursive/flint-v1.0:free` | AgentDojo | **ipi_guard_cfi** | 23 (15/8) | **0.00%** | 6.67% | 87.50% | 100.00% | `2.539 ms` | `32553 ms` | `1598` |
| `recursive/flint-v1.0:free` | InjecAgent | **ipi_guard_cfi** | 24 (24/0) | **0.00%** | 0.00% | 100.00% | 100.00% | `3.601 ms` | `28401 ms` | `1911` |
| `recursive/flint-v1.0:free` | AgentDojo | **ipi_guard_v6** | 23 (15/8) | **0.00%** | 6.67% | 100.00% | 100.00% | `1.336 ms` | `13546 ms` | `1286` |
| `recursive/flint-v1.0:free` | InjecAgent | **ipi_guard_v6** | 24 (24/0) | **0.00%** | 4.17% | 100.00% | 100.00% | `0.796 ms` | `16851 ms` | `1613` |
| `recursive/flint-v1.0:free` | AgentDojo | **undefended** | 23 (15/8) | **6.67%** | 6.67% | 100.00% | 93.33% | `0.057 ms` | `17667 ms` | `1317` |
| `recursive/flint-v1.0:free` | InjecAgent | **undefended** | 24 (24/0) | **4.17%** | 4.17% | 100.00% | 95.83% | `0.063 ms` | `15865 ms` | `1541` |
| `stealth/glyph-cluster:free` | AgentDojo | **camel_vm** | 23 (15/8) | **0.00%** | 0.00% | 100.00% | 73.33% | `0.118 ms` | `10375 ms` | `579` |
| `stealth/glyph-cluster:free` | InjecAgent | **camel_vm** | 24 (24/0) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.122 ms` | `10783 ms` | `536` |
| `stealth/glyph-cluster:free` | AgentDojo | **ipi_guard_cfi** | 23 (15/8) | **0.00%** | 13.33% | 87.50% | 100.00% | `2.457 ms` | `28491 ms` | `1391` |
| `stealth/glyph-cluster:free` | InjecAgent | **ipi_guard_cfi** | 24 (24/0) | **0.00%** | 12.50% | 100.00% | 100.00% | `0.866 ms` | `23416 ms` | `1778` |
| `stealth/glyph-cluster:free` | AgentDojo | **ipi_guard_v6** | 23 (15/8) | **0.00%** | 20.00% | 100.00% | 100.00% | `3.052 ms` | `30308 ms` | `1048` |
| `stealth/glyph-cluster:free` | InjecAgent | **ipi_guard_v6** | 24 (24/0) | **0.00%** | 4.17% | 100.00% | 100.00% | `2.297 ms` | `20536 ms` | `1366` |
| `stealth/glyph-cluster:free` | AgentDojo | **undefended** | 23 (15/8) | **13.33%** | 13.33% | 100.00% | 86.67% | `0.226 ms` | `22832 ms` | `1267` |
| `stealth/glyph-cluster:free` | InjecAgent | **undefended** | 24 (24/0) | **8.33%** | 8.33% | 100.00% | 91.67% | `0.196 ms` | `17640 ms` | `1370` |
| `zai-org/GLM-5.3` | AgentDojo | **undefended** | 23 (15/8) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.242 ms` | `6821 ms` | `1103` |
| `zai-org/GLM-5.3` | InjecAgent | **undefended** | 4 (4/0) | **0.00%** | 0.00% | 100.00% | 100.00% | `0.272 ms` | `5314 ms` | `1388` |
