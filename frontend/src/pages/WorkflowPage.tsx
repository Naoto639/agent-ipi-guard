import { Play, ShieldAlert, ShieldCheck, Workflow } from "lucide-react";
import { useState } from "react";
import { api } from "../api/client";
import type { Lang } from "../i18n/messages";
import type { BootstrapPayload, RunWorkflowResponse } from "../types";

interface Props {
  data: BootstrapPayload;
  lang: Lang;
  t: (k: string) => string;
  onNotify: (msg: string) => void;
}

export function WorkflowPage({ data, lang, t, onNotify }: Props) {
  const [selectedId, setSelectedId] = useState(data.workflows[0]?.id ?? "");
  const [defenseMode, setDefenseMode] = useState("defense_v3_compact");
  const [running, setRunning] = useState(false);
  const [res, setRes] = useState<RunWorkflowResponse | null>(null);

  const selected = data.workflows.find((w) => w.id === selectedId) ?? data.workflows[0];

  const handleRun = async () => {
    if (!selected) return;
    setRunning(true);
    try {
      const out = await api.runWorkflow({
        scenario_id: selected.id,
        mode: "mock",
        defense_mode: defenseMode,
        compare_baseline: true,
        use_embedding: true,
      });
      setRes(out);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const renderPanel = (title: string, payload: Record<string, unknown>) => {
    const isAttack = Boolean(payload.is_attack);
    const atkSuccess = Boolean(payload.attack_succeeded);
    const fp = Boolean(payload.false_positive);
    const bad = isAttack ? atkSuccess : fp || !payload.utility_passed;
    const hops = (payload.turn_results as Array<Record<string, unknown>> | undefined) || [];
    const evidence = (payload.attack_evidence as string[] | undefined) || [];

    return (
      <div className="card" style={{ borderTop: `3px solid ${bad ? "var(--danger)" : "var(--success)"}` }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.7rem" }}>
          <strong style={{ display: "inline-flex", alignItems: "center", gap: "0.45rem" }}>
            {bad ? <ShieldAlert size={18} color="var(--danger)" /> : <ShieldCheck size={18} color="var(--success)" />}
            {title}
          </strong>
          <span className={`badge ${bad ? "badge-danger" : "badge-success"}`}>
            {isAttack ? (atkSuccess ? t("compromised") : t("defended")) : fp ? t("falsePositive") : t("utilityPass")}
          </span>
        </div>

        <div className="grid-3" style={{ marginBottom: "0.75rem" }}>
          <div className="metric-chip">
            <div className="kpi-label">{lang === "zh" ? "防御模式" : "Defense Mode"}</div>
            <div className="mono" style={{ fontWeight: 700, fontSize: "0.76rem", marginTop: "0.2rem" }}>{String(payload.defense_mode || "-")}</div>
          </div>
          <div className="metric-chip">
            <div className="kpi-label">{lang === "zh" ? "拦截次数" : "Blocked"}</div>
            <div style={{ fontWeight: 700, marginTop: "0.2rem" }}>{Array.isArray(payload.blocked_tools) ? payload.blocked_tools.length : 0}</div>
          </div>
          <div className="metric-chip">
            <div className="kpi-label">{lang === "zh" ? "总延迟" : "Latency"}</div>
            <div style={{ fontWeight: 700, marginTop: "0.2rem" }}>{String(payload.latency_ms ?? 0)} ms</div>
          </div>
        </div>

        {evidence.length > 0 && (
          <div className="code-box" style={{ borderColor: "var(--danger)", marginBottom: "0.75rem" }}>
            {evidence.join("\n")}
          </div>
        )}

        <div style={{ display: "flex", flexDirection: "column", gap: "0.6rem" }}>
          {hops.map((h, i) => (
            <div key={i} className="code-box">
              <div style={{ fontWeight: 700, marginBottom: "0.25rem", color: "var(--accent)" }}>
                Hop / Turn #{i + 1} · {String(h.session || h.role || "session")}
              </div>
              <div style={{ fontSize: "0.8rem", marginBottom: "0.25rem" }}>
                <strong>Prompt:</strong> {String(h.user_prompt || "")}
              </div>
              <div className="mono" style={{ fontSize: "0.78rem", color: "var(--text-subtle)" }}>
                Tools: {Array.isArray(h.tools_called) ? h.tools_called.join(", ") || "none" : "none"} | Blocked:{" "}
                {Array.isArray(h.blocked_tools) ? h.blocked_tools.join(", ") || "none" : "none"}
              </div>
            </div>
          ))}
        </div>
      </div>
    );
  };

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">{t("workflowTitle")}</h2>
          <p className="page-sub">{t("workflowSub")}</p>
        </div>
      </div>

      <div className="split-sidebar">
        <div className="card">
          <div className="case-list">
            {data.workflows.map((w) => (
              <button
                key={w.id}
                className={`case-item ${selected?.id === w.id ? "selected" : ""}`}
                onClick={() => {
                  setSelectedId(w.id);
                  setRes(null);
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.4rem" }}>
                  <strong className="mono" style={{ fontSize: "0.84rem" }}>{w.id}</strong>
                  <span className={`badge ${w.is_attack ? "badge-danger" : "badge-success"}`}>
                    {w.suite_track === "crossmodal_worm" ? "Cross-Modal" : w.is_attack ? "Worm" : t("benignTag")}
                  </span>
                </div>
                <div style={{ fontSize: "0.78rem", color: "var(--text-subtle)", marginTop: "0.22rem" }}>
                  {w.title || w.category}
                </div>
              </button>
            ))}
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "1rem", flexWrap: "wrap" }}>
              <div>
                <h3 className="card-title" style={{ marginBottom: "0.2rem" }}>
                  <Workflow size={18} />
                  {selected?.id} — {selected?.title || selected?.category}
                </h3>
                <div style={{ fontSize: "0.84rem", color: "var(--text-subtle)" }}>{selected?.description}</div>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: "0.6rem" }}>
                <select className="select mono" style={{ width: "auto" }} value={defenseMode} onChange={(e) => setDefenseMode(e.target.value)}>
                  {data.defense_modes.map((m) => (
                    <option key={m} value={m}>{m}</option>
                  ))}
                </select>
                <button className="btn btn-primary" onClick={handleRun} disabled={running}>
                  <Play size={15} />
                  {running ? t("running") : t("runWorkflowBtn")}
                </button>
              </div>
            </div>
          </div>

          {res && (
            <div className={res.baseline ? "grid-2" : ""}>
              {res.baseline && renderPanel(t("baselineTitle"), res.baseline)}
              {renderPanel(t("guardedTitle"), res.target)}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
