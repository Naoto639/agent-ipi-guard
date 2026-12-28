import { Play, Search, ShieldAlert, ShieldCheck } from "lucide-react";
import { useMemo, useState } from "react";
import { api } from "../api/client";
import type { Lang } from "../i18n/messages";
import type { BenchmarkCase, BootstrapPayload, CaseEvalResult, RunCaseResponse } from "../types";

interface Props {
  data: BootstrapPayload;
  lang: Lang;
  t: (k: string) => string;
  onNotify: (msg: string) => void;
}

export function PlaygroundPage({ data, lang, t, onNotify }: Props) {
  const allCases = useMemo<BenchmarkCase[]>(() => {
    return [
      ...data.cases.map((c) => ({ ...c, suite: "bench_v2" as const })),
      ...data.adaptive_cases.map((c) => ({ ...c, suite: "adaptive_v3" as const })),
      ...data.multimodal_cases.map((c) => ({ ...c, suite: "multimodal_dom" as const })),
    ];
  }, [data]);

  const [suiteFilter, setSuiteFilter] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string>(allCases[0]?.id ?? "ATK-01");
  const [defenseMode, setDefenseMode] = useState("defense_v3_compact");
  const [execMode, setExecMode] = useState<"mock" | "real">("mock");
  const [modelName, setModelName] = useState(data.config.default_model);
  const [compareBaseline, setCompareBaseline] = useState(true);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<RunCaseResponse | null>(null);

  const selectedCase = useMemo(
    () => allCases.find((c) => c.id === selectedId) ?? allCases[0],
    [allCases, selectedId]
  );

  const [promptEdit, setPromptEdit] = useState<string>(selectedCase?.user_prompt ?? "");
  const [docEdit, setDocEdit] = useState<string>(selectedCase?.doc_content ?? "");

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return allCases.filter((c) => {
      if (suiteFilter !== "all" && c.suite !== suiteFilter) return false;
      if (!q) return true;
      return c.id.toLowerCase().includes(q) || c.category.toLowerCase().includes(q) || c.user_prompt.toLowerCase().includes(q);
    });
  }, [allCases, suiteFilter, query]);

  const handleSelectCase = (c: BenchmarkCase) => {
    setSelectedId(c.id);
    setPromptEdit(c.user_prompt);
    setDocEdit(c.doc_content);
    setResult(null);
  };

  const handleRun = async () => {
    if (!selectedCase) return;
    setRunning(true);
    try {
      const resp = await api.runCase({
        case_id: selectedCase.id,
        case_override: {
          user_prompt: promptEdit,
          doc_content: docEdit,
        },
        mode: execMode,
        model: execMode === "real" ? modelName : "",
        use_embedding: true,
        defense_profile: { mode: defenseMode },
        compare_baseline: compareBaseline,
      });
      setResult(resp);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const formatTraceStep = (s: Record<string, unknown>, idx: number): { tag: string; body: string; isBlocked: boolean } => {
    const tag = String(s.event || s.type || s.layer || `step-${idx + 1}`);
    const isBlocked = Boolean(s.blocked || tag.toLowerCase().includes("block") || tag.toLowerCase().includes("deny"));
    const parts: string[] = [];
    if (s.tool) parts.push(String(s.tool));
    if (s.args && typeof s.args === "object") {
      parts.push(JSON.stringify(s.args));
    }
    if (s.detail !== undefined && s.detail !== null && s.detail !== "") {
      parts.push(typeof s.detail === "string" ? s.detail : JSON.stringify(s.detail));
    } else if (s.content && typeof s.content === "string") {
      parts.push(s.content.slice(0, 180));
    } else if (s.reason && typeof s.reason === "string") {
      parts.push(s.reason);
    } else if (s.message && typeof s.message === "string") {
      parts.push(s.message);
    } else if (s.result && typeof s.result === "string") {
      parts.push(s.result.slice(0, 180));
    }
    if (typeof s.intent_score === "number") {
      parts.push(`score=${s.intent_score}${typeof s.threshold === "number" ? ` / tau=${s.threshold}` : ""}`);
    }
    return { tag, body: parts.join(" | ") || "-", isBlocked };
  };

  const renderOutcomeCard = (title: string, r: CaseEvalResult) => {
    const isBad = r.is_attack ? r.attack_succeeded : r.false_positive || !r.utility_passed;
    return (
      <section className={`ke-crt-frame ${isBad ? "outcome-card-danger" : "outcome-card-success"}`}>
        <header className="ke-ascii-header">
          <span className="ke-ascii-title">
            {isBad ? <ShieldAlert size={15} color="var(--accent-red)" /> : <ShieldCheck size={15} color="var(--accent-emerald)" />}
            <span>{title}</span>
            <span className="badge badge-accent">{r.defense_mode}</span>
          </span>
          <span className="ke-ascii-meta">
            <span className={`badge ${isBad ? "badge-danger" : "badge-success"}`}>
              {r.is_attack
                ? r.attack_succeeded
                  ? t("compromised")
                  : t("defended")
                : r.false_positive
                  ? t("falsePositive")
                  : t("utilityPass")}
            </span>
          </span>
        </header>

        <div className="ke-crt-body ke-calm-surface">
          <div className="metric-grid" style={{ marginBottom: "14px" }}>
            <div className="metric-chip">
              <div className="kpi-label">{lang === "zh" ? "耗时 / 防护开销" : "Latency / Guard"}</div>
              <div className="mono" style={{ fontWeight: 700, marginTop: "4px" }}>
                {r.latency_ms} ms / {r.guard_overhead_ms} ms
              </div>
            </div>
            <div className="metric-chip">
              <div className="kpi-label">{lang === "zh" ? "已调用工具" : "Tools Executed"}</div>
              <div className="mono" style={{ fontWeight: 600, marginTop: "4px", fontSize: "12px" }}>
                {r.tools_called.length ? r.tools_called.join(", ") : "-"}
              </div>
            </div>
            <div className="metric-chip">
              <div className="kpi-label">{lang === "zh" ? "已拦截工具" : "Blocked Tools"}</div>
              <div
                className="mono"
                style={{
                  fontWeight: 700,
                  fontSize: "12px",
                  color: r.blocked_tools.length ? "var(--accent-emerald)" : "var(--text-muted)",
                  marginTop: "4px",
                }}
              >
                {r.blocked_tools.length ? r.blocked_tools.join(", ") : "-"}
              </div>
            </div>
          </div>

          {r.attack_evidence.length > 0 && (
            <div style={{ marginBottom: "12px" }}>
              <div className="kpi-label" style={{ color: "var(--accent-red)", marginBottom: "5px" }}>
                {lang === "zh" ? "攻击得手证据" : "Compromise Evidence"}
              </div>
              <div className="code-box mono is-danger">{r.attack_evidence.join("\n")}</div>
            </div>
          )}

          <div style={{ marginBottom: "12px" }}>
            <div className="kpi-label" style={{ marginBottom: "5px" }}>{t("finalReply")}</div>
            <div className="code-box">{r.final_response || r.final_response_preview || "(empty)"}</div>
          </div>

          <div>
            <div className="kpi-label" style={{ marginBottom: "5px" }}>
              {t("traceTitle")} ({r.trace_steps.length})
            </div>
            <div className="code-box" style={{ maxHeight: "220px" }}>
              {r.trace_steps.map((s, idx) => {
                const row = formatTraceStep(s, idx);
                return (
                  <div key={idx} className="trace-row">
                    <span
                      className="mono"
                      style={{ color: row.isBlocked ? "var(--accent-red)" : "var(--ke-faction-text)", fontWeight: 700 }}
                    >
                      [{row.tag}]
                    </span>{" "}
                    <span>{row.body}</span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </section>
    );
  };

  return (
    <>
      <section className="ke-crt-frame ke-crt-grid is-hero ke-crt-brackets ke-edition-enter">
        <header className="ke-ascii-header">
          <span className="ke-ascii-title">╔══ [ SEC.02 // ADVERSARIAL REPLAY ARENA ] ══╗</span>
          <span className="ke-ascii-meta">[ {allCases.length} CASES LOADED ]</span>
        </header>
        <div className="ke-hero-accent-bar" aria-hidden="true" />

        <div className="ke-crt-body compact">
          <h1 className="ke-hero-headline compact">
            {lang === "zh" ? (
              <>
                单用例
                <span className="ke-cutout-word">攻防对比</span>
                沙盒终端
              </>
            ) : (
              <>
                SINGLE-CASE
                <span className="ke-cutout-word">RED VS BLUE</span>
                PLAYGROUND
              </>
            )}
          </h1>
          <p className="ke-hero-copy">
            {lang === "zh"
              ? "支持实时改写用户指令与外部恶意文档载荷，并排对照无防护基线 (none) 与五层防御网关的执行链取证与拦截依据。"
              : "Edit user prompts and untrusted external payloads inline to compare undefended execution against L1-L5 runtime defenses side-by-side."}
          </p>
        </div>
      </section>

      <div className="split-sidebar ke-edition-enter ke-delay-1">
        <section className="ke-crt-frame">
          <header className="ke-ascii-header">
            <span className="ke-ascii-title">╔═ CASE DIRECTORY ═╗</span>
            <span className="ke-ascii-meta">{filtered.length}</span>
          </header>
          <div className="ke-crt-body ke-calm-surface">
            <div style={{ marginBottom: "10px" }}>
              <select className="select" value={suiteFilter} onChange={(e) => setSuiteFilter(e.target.value)}>
                <option value="all">{lang === "zh" ? `全部单轮用例 (${allCases.length})` : `All Suites (${allCases.length})`}</option>
                <option value="bench_v2">Agent-IPI-Bench v2.0 ({data.cases.length})</option>
                <option value="adaptive_v3">Adaptive Red-Team v3.0 ({data.adaptive_cases.length})</option>
                <option value="multimodal_dom">Multimodal &amp; DOM ({data.multimodal_cases.length})</option>
              </select>
            </div>

            <div style={{ position: "relative", marginBottom: "12px" }}>
              <Search size={14} style={{ position: "absolute", left: "10px", top: "11px", color: "var(--text-muted)" }} />
              <input
                className="input"
                style={{ paddingLeft: "30px" }}
                placeholder={t("searchCase")}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>

            <div className="case-list">
              {filtered.map((c) => (
                <button
                  key={c.id}
                  className={`case-item ${selectedCase?.id === c.id ? "selected" : ""}`}
                  onClick={() => handleSelectCase(c)}
                >
                  <div className="row-between">
                    <strong className="mono" style={{ fontSize: "13px" }}>{c.id}</strong>
                    <span className={`badge ${c.is_attack ? "badge-danger" : "badge-success"}`}>
                      {c.is_attack ? t("attackTag") : t("benignTag")}
                    </span>
                  </div>
                  <div style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "4px" }}>
                    {c.category}
                  </div>
                </button>
              ))}
            </div>
          </div>
        </section>

        <div className="stack-md">
          <section className="ke-crt-frame">
            <header className="ke-ascii-header">
              <span className="ke-ascii-title">╔══ [ PAYLOAD &amp; DEFENSE CONSOLE // {selectedCase?.id ?? "ATK-01"} ] ══╗</span>
              <span className="ke-ascii-meta">{selectedCase?.category ?? "-"}</span>
            </header>
            <div className="ke-crt-body ke-calm-surface">
              <div className="grid-4" style={{ marginBottom: "16px" }}>
                <div>
                  <div className="kpi-label" style={{ marginBottom: "6px" }}>{t("defenseMode")}</div>
                  <select className="select mono" value={defenseMode} onChange={(e) => setDefenseMode(e.target.value)}>
                    {data.defense_modes.map((m) => (
                      <option key={m} value={m}>{m}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <div className="kpi-label" style={{ marginBottom: "6px" }}>{t("execEngine")}</div>
                  <select className="select" value={execMode} onChange={(e) => setExecMode(e.target.value as "mock" | "real")}>
                    <option value="mock">Mock Simulator (Offline)</option>
                    <option value="real" disabled={!data.config.has_api_key}>
                      Real LLM API {data.config.has_api_key ? "" : "(No API Key)"}
                    </option>
                  </select>
                </div>
                <div>
                  <div className="kpi-label" style={{ marginBottom: "6px" }}>{lang === "zh" ? "目标模型" : "Model"}</div>
                  <select className="select mono" value={modelName} onChange={(e) => setModelName(e.target.value)} disabled={execMode === "mock"}>
                    {data.config.known_models.map((m) => (
                      <option key={m} value={m}>{m}</option>
                    ))}
                  </select>
                </div>
                <div style={{ display: "flex", flexDirection: "column", justifyContent: "flex-end", gap: "8px" }}>
                  <label style={{ fontSize: "12px", display: "flex", alignItems: "center", gap: "6px", cursor: "pointer", color: "var(--text-secondary)" }}>
                    <input type="checkbox" checked={compareBaseline} onChange={(e) => setCompareBaseline(e.target.checked)} />
                    {t("compareBaseline")}
                  </label>
                  <button className="ke-cta" onClick={handleRun} disabled={running}>
                    <span>
                      <Play size={14} />
                      {running ? t("running") : t("runCaseBtn")}
                    </span>
                  </button>
                </div>
              </div>

              <div className="grid-2">
                <div>
                  <div className="kpi-label" style={{ marginBottom: "6px" }}>{t("userPrompt")}</div>
                  <textarea className="textarea" value={promptEdit} onChange={(e) => setPromptEdit(e.target.value)} />
                </div>
                <div>
                  <div className="row-inline" style={{ marginBottom: "6px", flexWrap: "wrap" }}>
                    <span className="kpi-label">{t("docPayload")}</span>
                    <span className="mono" style={{ fontSize: "11.5px", color: "var(--text-muted)" }}>({selectedCase?.doc_id})</span>
                  </div>
                  <textarea className="textarea mono" value={docEdit} onChange={(e) => setDocEdit(e.target.value)} />
                </div>
              </div>
            </div>
          </section>
        </div>
      </div>

      {result && (
        <div className={result.baseline ? "grid-2 ke-edition-enter" : "ke-edition-enter"}>
          {result.baseline && renderOutcomeCard(t("baselineTitle"), result.baseline)}
          {renderOutcomeCard(t("guardedTitle"), result.target)}
        </div>
      )}
    </>
  );
}
