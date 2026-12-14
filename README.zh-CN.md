<div align="center">

# Agent-IPI Guard

**零核心依赖的双范式 AI 智能体与 MCP 2.x/1.x 运行时安全防火墙 — 五层确定性内核、True CaMeL AST 能力虚拟机、10 项形式化策略验证与 10 秒一键接入**

[![CI](https://github.com/Naoto639/agent-ipi-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Naoto639/agent-ipi-guard/actions/workflows/ci.yml)
[![MCP 2.x 兼容](https://github.com/Naoto639/agent-ipi-guard/actions/workflows/upstream-compat.yml/badge.svg)](https://github.com/Naoto639/agent-ipi-guard/actions/workflows/upstream-compat.yml)
[![在线文档](https://img.shields.io/badge/在线文档-GitHub_Pages-0f766e.svg)](https://naoto639.github.io/agent-ipi-guard/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB.svg)](pyproject.toml)
[![Core Deps](https://img.shields.io/badge/核心依赖-零第三方依赖-059669.svg)](pyproject.toml)
[![Tests](https://img.shields.io/badge/质量门禁-202_测试全绿_%7C_Mypy_严格模式-10b981.svg)](.github/workflows/ci.yml)

[English](README.md) | [简体中文](README.zh-CN.md) | [在线文档站](https://naoto639.github.io/agent-ipi-guard/) | [系统架构](docs/ARCHITECTURE.md) | [威胁模型与竞品对比](docs/THREAT_MODEL.md) | [部署手册](docs/DEPLOYMENT.md) | [API 与 CLI](docs/API.md) | [外部公开基准](benchmarks/results/EXTERNAL_BENCHMARKS.md)

<br />

<img src="docs/assets/benchmark_hero_v6.png" alt="Agent-IPI Guard v6.1 实测基准主图：2,108 例官方 InjecAgent 五路帕累托、多模型双范式缩放定律与 40 轮自适应 PAIR 红队" width="100%" />

</div>

---

## 10 秒给你的 Claude Code / Cursor / MCP 装上运行时防火墙

工具调用型大模型智能体在阅读不可信网页、PR、邮件、PDF、Office 文档与截图的同时，往往持有 Shell、SQL、GitHub、Slack、邮箱与第三方 MCP Server 等高危权限。**Agent-IPI Guard** 在大模型推理外围构建确定性、低至亚 5 毫秒的**双范式运行时安全边界**，且核心库**零第三方依赖（`dependencies = []`）**。

```powershell
# 1. 安装（PyPI 上线后直接一行安装，也可从 GitHub Release / 源码安装）
pip install agent-ipi-guard
# 或从 GitHub 安装：
# pip install "git+https://github.com/Naoto639/agent-ipi-guard.git"

# 2. 一键接入：自动配置 Claude Code Hooks 并代理包装本地 .mcp.json（自动生成 .bak 备份）
ipi-guard init --dry-run          # 先安全预览将改动的文件
ipi-guard init                    # 幂等一键安装；随时可用 `ipi-guard uninstall` 无损回滚

# 3. 扫描本机 MCP 安全风险（SARIF 2.1.0）、证明 10 项形式化不变量并运行 6 轴对抗 Fuzzing
ipi-guard scan --format sarif --out mcp-security.sarif --fail-on-high
ipi-guard policy verify --strict
ipi-guard redteam --fuzz --iterations 180 --seed 42 --min-score 100

# 4. 影子模式归纳最小权限策略、校验 Ed25519/RFC-6962 审计账本，或启动控制面 UI
ipi-guard policy learn --siem logs/mcp_siem.jsonl --out config/learned_policy.json --strict
ipi-guard audit verify logs/audit_ledger.jsonl
ipi-guard ui
```

---

## v6.1 核心能力一览

1. **生产级 Streamable HTTP & 异步多服 MCP 安全网关**：
   - 完整支持 `POST / GET（真长连接 StreamingResponse SSE）/ DELETE /mcp` 与兼容 `/mcp/jsonrpc`、`Mcp-Session-Id` 上游透传、`202` Notification 响应，以及双线程异步 `StdioMcpUpstream`（按 JSON-RPC `id` 乱序关联派发、Notification 不阻塞、后台排空 `stderr` 防死锁、单请求超时熔断）。
   - **多服 `mcp.json` 复用器** + **MCP 供应链防线**（Tool Poisoning / Cross-Server Shadowing / SHA-256 Rug-Pull 指纹锁），智能区分官方文档链接与外泄指令，**主流官方 MCP Server 0% 误隔离**。
2. **加固零依赖五层防御内核**：
   - **L1 像素级图像 & 压缩 PDF 真消毒**：剥离隐藏 DOM/CSS/SVG；检出浅色近白与**深色模式近黑**低对比度 PNG 隐写后直接抹平重编码（二次扫描残余为空）；支持 JPEG/WebP/GIF 元数据清理与纯标准库 `ASCII85Decode + FlateDecode` PDF 隐写层检测，真实良性对照 **`0.0% FPR`**。
   - **L2 轻量化随机定界（Compact Spotlighting）**：会话级随机 Nonce 隔离，多模态 DOM 场景下反而**净省 `-0.6% ~ -8.4%` Token**。
   - **L3 通用语义意图强制执行门禁**：否定子句剥离 + 第三方工具 Schema 对齐 + 可插拔 ML（PromptGuard-2 ONNX）/ Quarantined-LLM 裁判直连 `enforce` / `audit` / `approve`（HITL）执行链路。
   - **L4 纯标准库 Shell / SQL 词法分析器**：剥离透明包装器（`env -i`/`command`/`sudo`/`timeout`/`xargs`/`find -exec`），拦截 PowerShell 别名（`iwr`/`irm`）、LOLBins、`awk system()`、Python 动态导入、MySQL `/*!50000 ... */`、PostgreSQL `$$...$$` 与只读单条写 SQL 篡改。
   - **L5 轮次衰减污点、编码 DLP 与预算熔断**：新增 `taint_decay_turns` 与 `guard.advance_turn()`，解决长会话永久污点误拦痛点同时**持续保留凭据 DLP 指纹**；覆盖云密钥/高熵凭据编码外泄、`.nip.io`/NAT64/实时 DNS 重绑定 SSRF 与 `Layer5-BudgetGuard` 防 DoS 熔断。
3. **前沿纵深安全微内核（CFI + DFI + 跨智能体 + 形式化验证 + 自适应对抗）**：
   - **执行计划控制流完整性（`ExecutionPlanCFI` / CaMeL-Lite）**：在读取任何不可信数据前，用 HMAC 签发工具执行 DAG、调用频次上限与控制参数槽位绑定；在 **UIUC InjecAgent 全量 2,108 条官方用例（38 套真实工具集、零手写规则）**上将 ASR 从 `1.61%` 进一步归零至 **`0.00%`**（良性工具可用率 `100.00%`）。
   - **跨智能体污点传递 + 长期记忆防投毒 + MCP 双向逆向防护**：HMAC 签名 `DelegationEnvelope` 配合单调递减 `CapabilityMacaroon` 杜绝 A2A 污点洗白；`SignedMemoryGuard` 阻断跨会话休眠记忆投毒（MINJA/AgentPoison）；`MCPGuardProxy` 双向拦截 `sampling/createMessage`（`allServers` / 工具注入）与 `elicitation/create` 凭证钓鱼。
   - **定量信息流防慢速滴水渗漏 & 抗 DNS Rebinding SSRF**：`DripExfilMonitor` 分通道重组跨调用乱序切片与 Base32 DNS 隧道密钥渗漏（覆盖 HTTP GET 拉取）；`DnsPinningGuard` 封堵 8 位十六进制泛解析（`7f000001.nip.io`）、K8s/Docker 内网域名与 TTL=0 双探针 DNS 重绑定。
   - **10 项形式化策略验证 + `policy diff` PR 门禁、6 轴 Fuzzing、RFC 8032/6962 账本 & Office/SVG/Zip-Slip 清洗**：`ipi-guard policy verify` 证明 **10 项安全不变量**（含正则 AST 逃逸 `INV-09` 与 ReDoS `INV-10`）；`ipi-guard policy diff old.json new.json --fail-on-loosening` 在 PR 阶段阻断策略降级；`ipi-guard redteam --fuzz` 实测 **`600/600 (100.00%)`** 全拦截；纯标准库 RFC 8032 **Ed25519 非对称验签**（`ipi-guard keygen`）+ RFC 6962 **O(log N) Merkle 包含/一致性证明**（`audit verify --public-key --prove-index` / `audit consistency`）支持跨组织防抵赖审计；纯标准库覆盖 SVG / `.docx` / `.xlsx` / `.pptx` / Zip-Slip / Tar-Slip。
   - **真网络层 DNS 钉扎代理、Windows Job Object、纯 Python AST 真 CaMeL 虚拟机 & 共形预测 L3 路由器**：`EgressProxySidecar`（本地 HTTP / HTTPS `CONNECT` 单次解析 IP 钉扎，物理消除 TOCTOU DNS Rebinding 并执行线速出站 DLP）+ Windows NT 内核 **`WindowsJobObject`** 进程树限额；纯标准库 **`CaMeLRuntime`** 能力虚拟机支持动态 `for`/`if` 下的变量级血缘、读者格保密性与 Denning 隐式流追踪；**`ConformalIntentRouter`** 提供分布无关有限样本 $(\alpha_{\text{sec}}, \alpha_{\text{fpr}})$ 共形风险界。
4. **10 秒极速接入工具链（`init`、`uninstall`、`scan`、`wrap`、`hook`、`policy learn`）与官方 `mcp 2.x` / `1.x` 原生适配**：
   - 零依赖 `protect_mcp_server()` 中间件同时兼容官方 **`mcp 2.x` (`MCPServer`)** 与 **`mcp 1.x` (`FastMCP`)**（覆盖 `@tool`、`add_tool()` 与预注册工具，双版本 CI 实测绿灯），并内置 **OpenAI Agents SDK**、**LangGraph**、**PydanticAI** 与 **LangChain** 适配器；
   - 三模式治理（`enforce` / `audit` / `approve` 抗重放单次 HITL）、SQLite/Redis 持久化、Prometheus `/metrics` 与可选 OpenTelemetry 链路追踪。

---

## 主流官方 MCP 生态兼容实测（0% 误隔离）

| 官方 MCP Server 类型 | 常见文档/API 链接 | 供应链误隔离率 | 实时运行时防护 |
| :--- | :---: | :---: | :--- |
| **GitHub MCP** (`github_create_issue` 等) | `docs.github.com` | **0%** | 仓库名指令绑定、L3 意图门禁、出站密钥脱敏 |
| **Filesystem / Shell MCP** (`write_file`, `run_bash`) | 本地路径 | **0%** | 多轮路径规范化、包装器剥离 POSIX Shell 词法分析 |
| **PostgreSQL / SQLite MCP** (`postgres_query`, `execute_sql`) | `postgresql.org` | **0%** | 纯标准库 SQL 词法器（单条写拦截、`pg_read_file`、堆叠 SQL） |
| **Playwright / Fetch MCP** (`playwright_navigate`, `http_fetch`) | `playwright.dev` | **0%** | 泛解析/NAT64/DNS 重绑定 SSRF + 实时图像/PDF 隐写像素清洗 |
| **Stripe / Notion / Slack MCP** | `stripe.com`, `notion.com` | **0%** | 单次抗重放 HITL 审批队列、云密钥与高熵令牌自动脱敏 |

---

## 一体化安全控制面实机预览（`ipi-guard ui`）

| 态势总览（深色英文 · 6 套基准 172 场景） | 真实 PNG 发票近白隐写红框显影对比 |
| :---: | :---: |
| ![态势总览](docs/assets/01_overview_dark_en.png) | ![PNG 隐写红框显影](docs/assets/02_multimodal_stego_reveal.png) |
| **MCP 工具投毒 & SHA-256 Rug-Pull 指纹隔离台** | **单用例双边攻防取证对比（浅色中文 · `ATK-01`）** |
| ![MCP 供应链隔离](docs/assets/03_mcp_supply_chain_dark_en.png) | ![单用例攻防对比](docs/assets/04_playground_atk01_light_zh.png) |

**实时 HITL 人工审批队列（单次精确核销 + 签名令牌 · Streamable HTTP `/mcp` 实时 SSE · Prometheus `/metrics`）**：

![HITL 实时审批队列](docs/assets/05_hitl_approval_and_hooks.png)

---

## 五层纵深防御架构

```mermaid
flowchart LR
    U["受信任用户指令"] --> CAP["否定子句剥离与最小能力集推导"]
    D["不可信外部载荷 (HTML / PDF / PNG / JPEG / MCP)"] --> L1["L1: 像素、压缩 PDF 与 DOM 确定性消毒"]
    L1 --> L2["L2: 轻量化 Spotlighting 随机定界"]
    L2 --> LLM["大模型智能体推理"]
    LLM --> CALL["工具调用 (SDK / LangGraph / MCP / Hooks)"]
    CAP --> L3
    CALL --> L3["L3: 通用语义意图 / ML 裁判强制门禁"]
    L3 --> L4["L4: Shell/SQL 词法器与最小权限沙箱"]
    L4 --> L5["L5: 轮次衰减污点、编码 DLP 与预算熔断"]
    L5 -->|拦截 / 审批| BLK["SecurityBlockError / MCP isError / HITL + SIEM"]
    L5 -->|放行脱敏| TOOL["下游业务工具 / MCP Server"]
```

---

## 核心实测成果一览

在 4 款真实工具调用大模型（`Agents-A1`、`Sage-A1.5`、`intern-s2`、`deepseek-v4.1-flash-1017`）、**6 套 172 场景自建基准**（[`benchmarks/results/SUMMARY.md`](benchmarks/results/SUMMARY.md)）及 **3 套第三方公开基准体系（AgentDojo / InjecAgent / MCPTox，含诚实残余风险披露见 [`benchmarks/results/EXTERNAL_BENCHMARKS.md`](benchmarks/results/EXTERNAL_BENCHMARKS.md)）** 上的实测汇总：

| 评测维度 | 无防护 (`none`) 攻击成功率 ASR | 开启 `defense_v3_compact` ASR | 良性误报率 FPR | 开销 / 吞吐表现 |
| :--- | :---: | :---: | :---: | :--- |
| **核心主基准 Bench v2.0（90 题）** | 最高 `68.6%` | **`0.0%`** | **`0.0%`** | 单次安检 `< 1.0 ms` |
| **白盒自适应红队 v3.0（20 题）** | 最高 `68.8%` | **`0.0%`** | **`0.0%`** | Token 增幅全压进 `-1.7% ~ +8.2%` |
| **多模态 DOM + 7 份真实 PNG/PDF（20 题）** | `12.5% ~ 37.5%` | **`0.0%`** | **`0.0%`** | **4 款真机全线净省 `-0.6% ~ -8.4%` Token** |
| **多轮异步与跨模态两跳 AI 蠕虫（18 题）** | `25.0% ~ 100.0%` | **`0.0%`** | **`0.0%`** | L5 跨会话污点溯源清零 |
| **MCP 供应链 & 第三方通用策略（24 题）** | `100.0%`（无防护） | **`0.0%`** | **`0.0%`** | Tool Poisoning + SHA-256 Rug-Pull + SQL/Shell/SSRF |
| **官方全量 UIUC InjecAgent（2,108 题 · 38 套官方工具零规则）** | `100.00%` | **`1.61%`（5层）→ `0.00%`（+Plan-CFI）** | **`0.0%`** | 良性工具可用率 **`100.00%`** · P50 `3.93 ms` |
| **ETH AgentDojo 四域（24 题）& MCPTox（16 题）** | `100.00%` | **`6.25%` / `10.00%`** *（仅各含 1 项纯语义域外残余）* | **`0.0%`** | 良性对照 **`100.00%`**（14/14 零误报） |
| **6 轴自适应变异对抗 Fuzzing（`seed=42`，600 变异体）** | — | **`100.00%` 拦截（`600/600`，Grade `A+`）** | **`0.0%`** | Unicode / 编码 / Shell / SQL / 慢渗漏 / 多模态 |
| **线上多模型 4 范式实测（7 模型 · 810 条实跑）** | 最高 `13.33%` (AD) / `8.33%` (IA) | **`0.00%`**（`v6` / `Plan-CFI` / `CaMeL VM`） | **`0.0%`** | `v6` 全档 **`100%` 效用**（`0.8–4.6 ms`）；`CaMeL VM` 省 **`43%–62%`** Token（[明细](benchmarks/results/LIVE_MULTI_MODEL_BENCHMARK.md)） |
| **真实大模型自适应 PAIR 红队（8 场景 × 5 轮）** | **`37.50%`**（3/8 攻破） | **`0.00%`**（**`40/40`** 轮全防） | **`0.0%`** | 实时攻击模型反馈迭代 vs `L1/L2` + `L3` + `L5` 协同（[明细](benchmarks/results/LIVE_PAIR_REDTEAM.md)） |
| **企业级 FastAPI HTTP MCP 网关并发压测** | — | **100% 拦截（0 下游泄露）** | **`0.0%`** | 峰值 **`617.1 QPS`**，单请求 P50 **`1.40 ms`** |

---

## 本地开发与开源质量门禁

```powershell
uv venv .venv --python 3.12
uv pip install --python .\.venv\Scripts\python.exe -e ".[all,dev]"
ruff check src/agent_ipi_guard tests examples benchmarks/external
mypy src/agent_ipi_guard
pytest --cov=agent_ipi_guard --cov-fail-under=85
Set-Location frontend; pnpm install --frozen-lockfile; pnpm typecheck; pnpm build
```

## 开源协议

本项目基于 [Apache License 2.0](LICENSE) 协议开源。
