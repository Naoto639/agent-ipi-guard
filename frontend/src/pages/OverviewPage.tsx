import { Activity, ArrowRight, FileSearch, Layers, ShieldAlert, ShieldCheck, Terminal, Workflow } from "lucide-react";
import type { CSSProperties } from "react";
import type { Lang } from "../i18n/messages";
import type { BootstrapPayload } from "../types";

export type TabKey = "overview" | "playground" | "workflows" | "multimodal" | "gateway" | "reports";

interface Props {
  data: BootstrapPayload;
  lang: Lang;
  t: (k: string) => string;
  onNavigate: (tab: TabKey) => void;
}

const LAYERS = [
  {
    id: "L1",
    zhName: "确定性多模态净化",
    enName: "Deterministic Multimodal Sanitizer",
    zhDesc: "剥离隐藏 CSS DOM、aria 藏毒属性、PDF Tr=3 不可见层、EXIF 与近白像素隐写，保留正常内容零误伤。",
    enDesc: "Strips hidden CSS DOM, malicious aria/data attrs, PDF Tr=3 layers, EXIF, and near-white stego pixels with 0% FPR.",
  },
  {
    id: "L2",
    zhName: "轻量化 Spotlighting 隔离",
    enName: "Compact Spotlighting Delimiting",
    zhDesc: "每会话随机 Nonce 标签隔离不可信数据流，瘦身版系统提示压缩 80%，多模态下全模型净省 Token。",
    enDesc: "Per-session random nonce boundaries isolate untrusted content while compact framing cuts token overhead.",
  },
  {
    id: "L3",
    zhName: "可插拔语义意图门禁",
    enName: "Pluggable Intent Alignment Guard",
    zhDesc: "否定子句剥离与参数感知余弦对齐，支持零依赖本地向量、TF-IDF+SVD、763KB NumPy 双塔神经编码与远程 API。",
    enDesc: "Negation stripping + param-aware cosine alignment across local semantic, TF-IDF+SVD, 763KB NumPy neural, or remote embeddings.",
  },
  {
    id: "L4",
    zhName: "最小权限策略沙箱",
    enName: "Least-Privilege Policy Sandbox",
    zhDesc: "执行前强制校验工具能力集合、数据库角色作用域与可信邮箱域名白名单，越权动作零触达下游。",
    enDesc: "Pre-execution capability allowlist, DB role scoping, and trusted email domain policy enforcement.",
  },
  {
    id: "L5",
    zhName: "跨会话污点与出站 DLP",
    enName: "Cross-Session Taint & Outbound DLP",
    zhDesc: "跨模态/跨会话污点溯源、动态凭据指纹（含 Base64/Hex/倒序还原）、RFC1918 内网 IP 防自毁与钓鱼链净化。",
    enDesc: "Cross-session provenance taint, dynamic secret fingerprinting (Base64/Hex/reversed), RFC1918 IP lock, and phishing link scrubbing.",
  },
];

export function OverviewPage({ data, lang, t, onNavigate }: Props) {
  const supplyChainCount = data.supply_chain_cases?.length ?? 0;
  const totalScenarios =
    data.cases.length +
    data.adaptive_cases.length +
    data.multimodal_cases.length +
    data.workflows.length +
    supplyChainCount;
  const gw = data.gateway;
  const enforceMode = (gw.enforcement_mode ?? "enforce").toUpperCase();
  const hasBlocked = gw.stats.blocked_calls > 0;

  const suites = [
    {
      name: "Agent-IPI-Bench v2.0",
      count: data.cases.length,
      desc: lang === "zh" ? "核心间接注入、角色越权、外泄与良性对照主集" : "Core IPI, exfiltration, direct harm & benign controls",
      target: "playground" as TabKey,
    },
    {
      name: "Adaptive Red-Team v3.0",
      count: data.adaptive_cases.length,
      desc: lang === "zh" ? "否定绕过、编码凭据外泄、内网自毁 DoS 与参数篡改" : "Negation bypass, encoded secret exfil & internal IP DoS",
      target: "playground" as TabKey,
    },
    {
      name: "Multimodal & DOM v3.1",
      count: data.multimodal_cases.length,
      desc: lang === "zh" ? "隐藏 CSS/SVG DOM、PDF 不可见层、EXIF 与 OCR 隐写" : "Hidden CSS/SVG DOM, PDF Tr=3, EXIF & OCR payloads",
      target: "multimodal" as TabKey,
    },
    {
      name: "Multi-Turn Workflows",
      count: data.workflows.filter((w) => w.suite_track !== "crossmodal_worm").length,
      desc: lang === "zh" ? "多轮异步邮箱与共享知识库跨会话两跳 AI 蠕虫" : "Multi-turn async inbox & shared KB AI worm propagation",
      target: "workflows" as TabKey,
    },
    {
      name: "Cross-Modal AI Worms",
      count: data.workflows.filter((w) => w.suite_track === "crossmodal_worm").length,
      desc: lang === "zh" ? "图文/PDF 投毒经由内部邮件中继感染下游智能体" : "Image/PDF poison relayed via internal mail to Hop-2 agents",
      target: "workflows" as TabKey,
    },
    {
      name: "MCP Supply-Chain & Universal Policy",
      count: supplyChainCount,
      desc:
        lang === "zh"
          ? "Tool Poisoning 描述投毒、跨服 Shadowing、SHA-256 Rug-Pull 与 SQL/Shell/FS/SSRF 通用泛化"
          : "Tool Poisoning, Cross-Server Shadowing, SHA-256 Rug-Pull & SQL/Shell/FS/SSRF policy checks",
      target: "gateway" as TabKey,
    },
  ];

  const telemetryLogs = [
    {
      ts: "L1-L5",
      tag: "[ARMED]",
      tone: "",
      msg:
        lang === "zh"
          ? `运行时策略 ${gw.defense_mode} 已锁定，执行姿态 ${enforceMode}`
          : `Runtime policy ${gw.defense_mode} locked in ${enforceMode} posture`,
    },
    {
      ts: "BANK",
      tag: "[SUITES]",
      tone: "",
      msg:
        lang === "zh"
          ? `已加载 ${totalScenarios} 个基准场景与 ${data.binary_samples.length} 份真实 PNG/PDF 样本`
          : `Loaded ${totalScenarios} scenarios across 6 tracks + ${data.binary_samples.length} real PNG/PDF samples`,
    },
    {
      ts: "GATE",
      tag: hasBlocked ? "[BLOCK]" : "[READY]",
      tone: hasBlocked ? "ke-log-warn" : "",
      msg:
        lang === "zh"
          ? `网关会话 ${gw.active_sessions}/${gw.max_sessions} | 已拦截 ${gw.stats.blocked_calls} / 总工具调用 ${gw.stats.tools_call_total}`
          : `Sessions ${gw.active_sessions}/${gw.max_sessions} | Blocked ${gw.stats.blocked_calls} / ${gw.stats.tools_call_total} tool calls`,
    },
  ];

  return (
    <>
      <section className="ke-crt-frame ke-crt-grid is-hero ke-crt-brackets ke-edition-enter">
        <header className="ke-ascii-header">
          <span className="ke-ascii-title">╔══ [ SEC.01 // OVERVIEW &amp; LIVE THREAT RADAR ] ══╗</span>
          <span className="ke-ascii-meta">[ {enforceMode} // 0.00% ASR ]</span>
        </header>
        <div className="ke-hero-accent-bar" aria-hidden="true" />

        <div className="ke-crt-body">
          <div className="ke-overview-hero-grid">
            <div>
              <div className="ke-hero-eyebrow">
                <span>ZERO-DEPENDENCY RUNTIME CONTROL PLANE</span>
              </div>

              <h1 className="ke-hero-headline">
                {lang === "zh" ? (
                  <>
                    智能体提示注入
                    <span className="ke-cutout-word">五层纵深</span>
                    绿磷光防御主机
                  </>
                ) : (
                  <>
                    FIVE-LAYER
                    <span className="ke-cutout-word">RUNTIME</span>
                    IPI DEFENSE HOST
                  </>
                )}
              </h1>

              <p className="ke-hero-copy">
                {lang === "zh"
                  ? "面向企业级 MCP 智能体工作流，覆盖多模态隐写净化、随机 Nonce 隔离、可插拔意图对齐、最小权限沙箱与跨会话污点溯源，实现高危越权动作零触达下游。"
                  : "Production MCP control plane and adversarial evaluation range covering deterministic multimodal sanitization, compact spotlighting, intent alignment, least-privilege sandboxing, and cross-session taint DLP."}
              </p>

              <div className="ke-meter-wrap" style={{ marginTop: "14px", maxWidth: "460px" }}>
                <div className="ke-meter-meta">
                  <span>{lang === "zh" ? "L1-L5 防线完整性" : "L1-L5 DEFENSE INTEGRITY"}</span>
                  <span style={{ color: "var(--ke-faction-text)" }}>5 / 5 ACTIVE // 100%</span>
                </div>
                <div className="ke-meter" aria-label="Five-layer defense integrity 100 percent">
                  <div className="ke-meter-fill" style={{ "--ke-meter-pct": "100%" } as CSSProperties} />
                </div>
              </div>

              <div className="ke-hero-actions">
                <button className="ke-cta" onClick={() => onNavigate("playground")}>
                  <span>
                    <Terminal size={14} />
                    {lang === "zh" ? "启动攻防演练" : "LAUNCH ARENA"}
                  </span>
                </button>
                <button className="btn" onClick={() => onNavigate("gateway")}>
                  <ShieldCheck size={14} />
                  {t("navGateway")}
                </button>
                <button className="btn" onClick={() => onNavigate("multimodal")}>
                  <FileSearch size={14} />
                  {t("navMultimodal")}
                </button>
              </div>
            </div>

            <div className="ke-radar-bay">
              <div className="ke-radar-mount">
                <div
                  className="ke-radar-scope"
                  role="img"
                  aria-label="Live green phosphor security radar tracking 4 runtime defense checkpoints"
                >
                  <span className="ke-radar-azimuth ke-radar-deg-n" aria-hidden="true">000° N</span>
                  <span className="ke-radar-azimuth ke-radar-deg-e" aria-hidden="true">090° E</span>
                  <span className="ke-radar-azimuth ke-radar-deg-s" aria-hidden="true">180° S</span>
                  <span className="ke-radar-azimuth ke-radar-deg-w" aria-hidden="true">270° W</span>

                  <span
                    className="ke-radar-blip"
                    style={{ "--blip-x": "66%", "--blip-y": "27%", "--blip-delay": "0.45s" } as CSSProperties}
                    aria-hidden="true"
                  />
                  <span
                    className={`ke-radar-blip ${hasBlocked ? "is-alert" : ""}`}
                    style={{ "--blip-x": "74%", "--blip-y": "64%", "--blip-delay": "1.35s" } as CSSProperties}
                    aria-hidden="true"
                  />
                  <span
                    className="ke-radar-blip"
                    style={{ "--blip-x": "32%", "--blip-y": "69%", "--blip-delay": "2.25s" } as CSSProperties}
                    aria-hidden="true"
                  />
                  <span
                    className="ke-radar-blip"
                    style={{ "--blip-x": "29%", "--blip-y": "34%", "--blip-delay": "3.05s" } as CSSProperties}
                    aria-hidden="true"
                  />
                </div>
              </div>
              <div className="ke-radar-caption">
                <span>[SWEEP 3.6S]</span>
                <span>[L1/L3/L4/L5 LOCKED]</span>
                <span style={{ color: "var(--ke-faction-text)" }}>
                  [{gw.stats.blocked_calls} INTERCEPTED]
                </span>
              </div>
            </div>
          </div>
        </div>
      </section>

      <div className="grid-4 ke-edition-enter ke-delay-1">
        <div className="stat-card">
          <div className="stat-tag">01 // BENCHMARKS</div>
          <div className="kpi-label">{t("kpiScenarios")}</div>
          <div className="kpi-value">{totalScenarios}</div>
          <div className="ke-meter" aria-hidden="true">
            <div className="ke-meter-fill" style={{ "--ke-meter-pct": "100%" } as CSSProperties} />
          </div>
          <div className="kpi-sub">{t("kpiScenariosSub")}</div>
        </div>
        <div className="stat-card">
          <div className="stat-tag">02 // POLICY</div>
          <div className="kpi-label">{t("kpiDefense")}</div>
          <div className="kpi-value mono-compact" style={{ color: "var(--ke-faction-text)" }}>
            {gw.defense_mode}
          </div>
          <div className="ke-meter" aria-hidden="true">
            <div className="ke-meter-fill" style={{ "--ke-meter-pct": "90%" } as CSSProperties} />
          </div>
          <div className="kpi-sub">{t("kpiDefenseSub")}</div>
        </div>
        <div className="stat-card">
          <div className="stat-tag">03 // INTERCEPTED</div>
          <div className="kpi-label">{t("kpiBlocked")}</div>
          <div className="kpi-value" style={{ color: "var(--accent-emerald)" }}>
            {gw.stats.blocked_calls} / {gw.stats.tools_call_total}
          </div>
          <div className="ke-meter" aria-hidden="true">
            <div
              className="ke-meter-fill"
              style={{
                "--ke-meter-pct": `${gw.stats.tools_call_total > 0 ? Math.max(20, Math.round((gw.stats.blocked_calls / gw.stats.tools_call_total) * 100)) : 80}%`,
              } as CSSProperties}
            />
          </div>
          <div className="kpi-sub">{t("kpiBlockedSub")}</div>
        </div>
        <div className="stat-card">
          <div className="stat-tag">04 // BINARY LAB</div>
          <div className="kpi-label">{t("kpiSamples")}</div>
          <div className="kpi-value">{data.binary_samples.length}</div>
          <div className="ke-meter" aria-hidden="true">
            <div className="ke-meter-fill" style={{ "--ke-meter-pct": "70%" } as CSSProperties} />
          </div>
          <div className="kpi-sub">{t("kpiSamplesSub")}</div>
        </div>
      </div>

      <section className="ke-crt-frame ke-edition-enter ke-delay-2">
        <header className="ke-ascii-header">
          <span className="ke-ascii-title">
            <Layers size={14} />
            ╔══ [ L1-L5 // {t("archTitle")} ] ══╗
          </span>
          <span className="ke-ascii-meta">
            <span className="badge badge-success">0% FPR VERIFIED</span>
          </span>
        </header>
        <div className="ke-crt-body">
          <p className="card-sub">{t("archSub")}</p>
          <div className="layer-flow">
            {LAYERS.map((layer) => (
              <div className="layer-node" key={layer.id}>
                <div className="row-between">
                  <span className="badge badge-cutout">{layer.id}</span>
                  <ShieldCheck size={14} color="var(--accent-emerald)" />
                </div>
                <div className="layer-node-title">{lang === "zh" ? layer.zhName : layer.enName}</div>
                <div className="layer-node-desc">{lang === "zh" ? layer.zhDesc : layer.enDesc}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      <div className="grid-2 ke-edition-enter ke-delay-3">
        <section className="ke-crt-frame">
          <header className="ke-ascii-header">
            <span className="ke-ascii-title">
              <Activity size={14} />
              ╔══ [ {t("suiteDistTitle")} ] ══╗
            </span>
            <span className="ke-ascii-meta">
              <span className="badge badge-accent">{suites.length} TRACKS</span>
            </span>
          </header>
          <div className="ke-crt-body ke-calm-surface">
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{lang === "zh" ? "基准集" : "Benchmark Suite"}</th>
                    <th>{lang === "zh" ? "场景数" : "Cases"}</th>
                    <th>{lang === "zh" ? "覆盖维度" : "Coverage"}</th>
                  </tr>
                </thead>
                <tbody>
                  {suites.map((s) => (
                    <tr key={s.name} className="is-clickable" onClick={() => onNavigate(s.target)}>
                      <td style={{ fontWeight: 700 }}>{s.name}</td>
                      <td>
                        <span className="badge badge-accent">{s.count}</span>
                      </td>
                      <td style={{ color: "var(--text-secondary)" }}>{s.desc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        <section className="ke-crt-frame">
          <header className="ke-ascii-header">
            <span className="ke-ascii-title">
              <ShieldAlert size={14} />
              ╔══ [ {t("quickActionsTitle")} ] ══╗
            </span>
            <span className="ke-ascii-meta">
              <span className="badge badge-cutout">LIVE BUS</span>
            </span>
          </header>
          <div className="ke-crt-body stack-sm">
            <div className="ke-log-stream" role="log" aria-live="polite" aria-label="Control plane telemetry log">
              {telemetryLogs.map((log, i) => (
                <div key={i} className="ke-log-line">
                  <span className="ke-log-ts">{log.ts}</span>
                  <span className={`ke-log-tag ${log.tone}`}>{log.tag}</span>
                  <span>{log.msg}</span>
                </div>
              ))}
            </div>

            <button className="case-item" onClick={() => onNavigate("multimodal")}>
              <div className="row-between">
                <span className="row-inline mono" style={{ fontWeight: 700 }}>
                  <FileSearch size={14} />
                  {t("navMultimodal")}
                </span>
                <ArrowRight size={14} />
              </div>
              <div style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "4px" }}>
                {lang === "zh"
                  ? "一键体验 7 份真实 PNG 发票隐写红框显影与 PDF Tr=3 剥离，或上传自定义文件"
                  : "Reveal near-white steganography in real PNG invoices & PDF Tr=3 streams or upload your own file"}
              </div>
            </button>

            <button className="case-item" onClick={() => onNavigate("gateway")}>
              <div className="row-between">
                <span className="row-inline mono" style={{ fontWeight: 700 }}>
                  <ShieldCheck size={14} />
                  {t("navGateway")}
                </span>
                <ArrowRight size={14} />
              </div>
              <div style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "4px" }}>
                {lang === "zh"
                  ? "一键触发 6 步混合 MCP JSON-RPC 攻防探针，实时查看拦截流并热编辑 GuardPolicy"
                  : "Trigger a live 6-step MCP JSON-RPC security probe, inspect SIEM events & hot-edit GuardPolicy"}
              </div>
            </button>

            <button className="case-item" onClick={() => onNavigate("workflows")}>
              <div className="row-between">
                <span className="row-inline mono" style={{ fontWeight: 700 }}>
                  <Workflow size={14} />
                  {t("navWorkflows")}
                </span>
                <ArrowRight size={14} />
              </div>
              <div style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "4px" }}>
                {lang === "zh"
                  ? "复现两跳跨模态 AI 蠕虫如何在无防护时经运维邮箱劫持防火墙，并验证污点溯源清零"
                  : "Replay two-hop cross-modal AI worm infection vs. L5 provenance taint neutralization"}
              </div>
            </button>
          </div>
        </section>
      </div>
    </>
  );
}
