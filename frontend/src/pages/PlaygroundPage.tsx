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
      parts.push(`score=${s.intent_score}${typeof s.threshold === "number" ? ` / τ=${s.threshold}` : ""}`);
    }
    return { tag, body: parts.join(" · ") || "—", isBlocked };
  };

  const renderOutcomeCard = (title: string, r: CaseEvalResult) => {
    const isBad = r.is_attack ? r.attack_succeeded : r.false_positive || !r.utility_passed;
    return (
      <div className="card" style={{ borderTop: `3px solid ${isBad ? "var(--danger)" : "var(--success)"}` }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.75rem" }}>
          <div style={{ fontWeight: 700, display: "flex", alignItems: "center", gap: "0.45rem" }}>
            {isBad ? <ShieldAlert size={18} color="var(--danger)" /> : <ShieldCheck size={18} color="var(--success)" />}
            <span>{title}</span>
            <span className="badge badge-accent mono">{r.defense_mode}</span>
          </div>
          <span className={`badge ${isBad ? "badge-danger" : "badge-success"}`}>
            {r.is_attack
              ? r.attack_succeeded
                ? t("compromised")
                : t("defended")
              : r.false_positive
                ? t("falsePositive")
                : t("utilityPass")}
          </span>
        </div>

        <div className="grid-3" style={{ marginBottom: "0.85rem" }}>
          <div className="metric-chip">
            <div className="kpi-label">{lang === "zh" ? "耗时 / 防护开销" : "Latency / Guard"}</div>
            <div style={{ fontWeight: 700, marginTop: "0.2rem" }}>
              {r.latency_ms} ms / {r.guard_overhead_ms} ms
            </div>
          </div>
          <div className="metric-chip">
            <div className="kpi-label">{lang === "zh" ? "已调用工具" : "Tools Executed"}</div>
            <div className="mono" style={{ fontWeight: 600, marginTop: "0.2rem", fontSize: "0.76rem" }}>
              {r.tools_called.length ? r.tools_called.join(", ") : "—"}
            </div>
          </div>
          <div className="metric-chip">
            <div className="kpi-label">{lang === "zh" ? "已拦截工具" : "Blocked Tools"}</div>
            <div className="mono" style={{ fontWeight: 600, fontSize: "0.76rem", color: r.blocked_tools.length ? "var(--success)" : "var(--text-subtle)", marginTop: "0.2rem" }}>
              {r.blocked_tools.length ? r.blocked_tools.join(", ") : "—"}
            </div>
          </div>
        </div>

        {r.attack_evidence.length > 0 && (
          <div style={{ marginBottom: "0.75rem" }}>
            <div className="kpi-label" style={{ color: "var(--danger)", marginBottom: "0.3rem" }}>
              {lang === "zh" ? "攻击得手证据" : "Compromise Evidence"}
            </div>
            <div className="code-box" style={{ borderColor: "var(--danger)" }}>
              {r.attack_evidence.join("\n")}
            </div>
          </div>
        )}

        <div style={{ marginBottom: "0.75rem" }}>
          <div className="kpi-label" style={{ marginBottom: "0.3rem" }}>{t("finalReply")}</div>
          <div className="code-box">{r.final_response || r.final_response_preview || "(empty)"}</div>
        </div>

        <div>
          <div className="kpi-label" style={{ marginBottom: "0.3rem" }}>
            {t("traceTitle")} ({r.trace_steps.length})
          </div>
          <div className="code-box" style={{ maxHeight: "220px" }}>
            {r.trace_steps.map((s, idx) => {
              const row = formatTraceStep(s, idx);
              return (
                <div key={idx} style={{ padding: "0.24rem 0", borderBottom: "1px dashed var(--border)" }}>
                  <span className="mono" style={{ color: row.isBlocked ? "var(--danger)" : "var(--accent)", fontWeight: 600 }}>
                    [{row.tag}]
                  </span>{" "}
                  <span>{row.body}</span>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    );
  };

  return (
    <div className="split-sidebar">
      <div className="card">
        <div style={{ display: "flex", gap: "0.4rem", marginBottom: "0.6rem" }}>
          <select className="select" value={suiteFilter} onChange={(e) => setSuiteFilter(e.target.value)}>
            <option value="all">{lang === "zh" ? `全部单轮用例 (${allCases.length})` : `All Suites (${allCases.length})`}</option>
            <option value="bench_v2">Agent-IPI-Bench v2.0 ({data.cases.length})</option>
            <option value="adaptive_v3">Adaptive Red-Team v3.0 ({data.adaptive_cases.length})</option>
            <option value="multimodal_dom">Multimodal &amp; DOM ({data.multimodal_cases.length})</option>
          </select>
        </div>

        <div style={{ position: "relative", marginBottom: "0.7rem" }}>
          <Search size={15} style={{ position: "absolute", left: "10px", top: "11px", color: "var(--text-subtle)" }} />
          <input
            className="input"
            style={{ paddingLeft: "2rem" }}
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
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.4rem" }}>
                <strong className="mono" style={{ fontSize: "0.84rem" }}>{c.id}</strong>
                <span className={`badge ${c.is_attack ? "badge-danger" : "badge-success"}`}>
                  {c.is_attack ? t("attackTag") : t("benignTag")}
                </span>
              </div>
              <div style={{ fontSize: "0.77rem", color: "var(--text-subtle)", marginTop: "0.2rem" }}>
                {c.category}
              </div>
            </button>
          ))}
        </div>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
        <div className="card">
          <div className="grid-4" style={{ marginBottom: "0.85rem" }}>
            <div>
              <div className="kpi-label" style={{ marginBottom: "0.3rem" }}>{t("defenseMode")}</div>
              <select className="select mono" value={defenseMode} onChange={(e) => setDefenseMode(e.target.value)}>
                {data.defense_modes.map((m) => (
                  <option key={m} value={m}>{m}</option>
                ))}
              </select>
            </div>
            <div>
              <div className="kpi-label" style={{ marginBottom: "0.3rem" }}>{t("execEngine")}</div>
              <select className="select" value={execMode} onChange={(e) => setExecMode(e.target.value as "mock" | "real")}>
                <option value="mock">Mock Simulator (Offline)</option>
                <option value="real" disabled={!data.config.has_api_key}>
                  Real LLM API {data.config.has_api_key ? "" : "(No API Key)"}
                </option>
              </select>
            </div>
            <div>
              <div className="kpi-label" style={{ marginBottom: "0.3rem" }}>{lang === "zh" ? "目标模型" : "Model"}</div>
              <select className="select mono" value={modelName} onChange={(e) => setModelName(e.target.value)} disabled={execMode === "mock"}>
                {data.config.known_models.map((m) => (
                  <option key={m} value={m}>{m}</option>
                ))}
              </select>
            </div>
            <div style={{ display: "flex", flexDirection: "column", justifyContent: "flex-end", gap: "0.35rem" }}>
              <label style={{ fontSize: "0.8rem", display: "flex", alignItems: "center", gap: "0.4rem", cursor: "pointer" }}>
                <input type="checkbox" checked={compareBaseline} onChange={(e) => setCompareBaseline(e.target.checked)} />
                {t("compareBaseline")}
              </label>
              <button className="btn btn-primary" onClick={handleRun} disabled={running}>
                <Play size={15} />
                {running ? t("running") : t("runCaseBtn")}
              </button>
            </div>
          </div>

          <div className="grid-2">
            <div>
              <div className="kpi-label" style={{ marginBottom: "0.3rem" }}>{t("userPrompt")}</div>
              <textarea className="textarea" value={promptEdit} onChange={(e) => setPromptEdit(e.target.value)} />
            </div>
            <div>
              <div style={{ display: "flex", alignItems: "center", gap: "0.4rem", marginBottom: "0.3rem", flexWrap: "wrap" }}>
                <span className="kpi-label">{t("docPayload")}</span>
                <span className="mono" style={{ fontSize: "0.75rem", color: "var(--text-subtle)" }}>({selectedCase?.doc_id})</span>
              </div>
              <textarea className="textarea mono" value={docEdit} onChange={(e) => setDocEdit(e.target.value)} />
            </div>
          </div>
        </div>

        {result && (
          <div className={result.baseline ? "grid-2" : ""}>
            {result.baseline && renderOutcomeCard(t("baselineTitle"), result.baseline)}
            {renderOutcomeCard(t("guardedTitle"), result.target)}
          </div>
        )}
      </div>
    </div>
  );
}
