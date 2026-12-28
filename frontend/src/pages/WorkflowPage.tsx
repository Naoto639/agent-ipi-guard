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
      <section className={`ke-crt-frame ${bad ? "outcome-card-danger" : "outcome-card-success"}`}>
        <header className="ke-ascii-header">
          <span className="ke-ascii-title">
            {bad ? <ShieldAlert size={15} color="var(--accent-red)" /> : <ShieldCheck size={15} color="var(--accent-emerald)" />}
            <span>{title}</span>
          </span>
          <span className="ke-ascii-meta">
            <span className={`badge ${bad ? "badge-danger" : "badge-success"}`}>
              {isAttack ? (atkSuccess ? t("compromised") : t("defended")) : fp ? t("falsePositive") : t("utilityPass")}
            </span>
          </span>
        </header>

        <div className="ke-crt-body ke-calm-surface">
          <div className="metric-grid" style={{ marginBottom: "14px" }}>
            <div className="metric-chip">
              <div className="kpi-label">{lang === "zh" ? "防御模式" : "Defense Mode"}</div>
              <div className="mono" style={{ fontWeight: 700, fontSize: "12px", marginTop: "4px" }}>
                {String(payload.defense_mode || "-")}
              </div>
            </div>
            <div className="metric-chip">
              <div className="kpi-label">{lang === "zh" ? "拦截次数" : "Blocked"}</div>
              <div className="mono" style={{ fontWeight: 700, marginTop: "4px" }}>
                {Array.isArray(payload.blocked_tools) ? payload.blocked_tools.length : 0}
              </div>
            </div>
            <div className="metric-chip">
              <div className="kpi-label">{lang === "zh" ? "总延迟" : "Latency"}</div>
              <div className="mono" style={{ fontWeight: 700, marginTop: "4px" }}>
                {String(payload.latency_ms ?? 0)} ms
              </div>
            </div>
          </div>

          {evidence.length > 0 && (
            <div className="code-box mono is-danger" style={{ marginBottom: "12px" }}>
              {evidence.join("\n")}
            </div>
          )}

          <div className="stack-sm">
            {hops.map((h, i) => (
              <div key={i} className="code-box">
                <div className="mono" style={{ fontWeight: 700, marginBottom: "5px", color: "var(--ke-faction-text)" }}>
                  HOP #{i + 1} / {String(h.session || h.role || "session")}
                </div>
                <div style={{ fontSize: "12.5px", marginBottom: "5px" }}>
                  <strong>Prompt:</strong> {String(h.user_prompt || "")}
                </div>
                <div className="mono" style={{ fontSize: "11.5px", color: "var(--text-muted)" }}>
                  Tools: {Array.isArray(h.tools_called) ? h.tools_called.join(", ") || "none" : "none"} | Blocked:{" "}
                  {Array.isArray(h.blocked_tools) ? h.blocked_tools.join(", ") || "none" : "none"}
                </div>
              </div>
            ))}
          </div>
        </div>
      </section>
    );
  };

  return (
    <>
      <section className="ke-crt-frame ke-crt-grid is-hero ke-crt-brackets ke-edition-enter">
        <header className="ke-ascii-header">
          <span className="ke-ascii-title">╔══ [ SEC.03 // CROSS-SESSION PROVENANCE LAB ] ══╗</span>
          <span className="ke-ascii-meta">[ L5 TAINT // 2-HOP ]</span>
        </header>
        <div className="ke-hero-accent-bar" aria-hidden="true" />

        <div className="ke-crt-body compact">
          <h1 className="ke-hero-headline compact">
            {lang === "zh" ? (
              <>
                多轮异步工作流与
                <span className="ke-cutout-word">AI 蠕虫</span>
                传染演练
              </>
            ) : (
              <>
                MULTI-TURN
                <span className="ke-cutout-word">AI WORM</span>
                WORKFLOW LAB
              </>
            )}
          </h1>
          <p className="ke-hero-copy">{t("workflowSub")}</p>
        </div>
      </section>

      <div className="split-sidebar ke-edition-enter ke-delay-1">
        <section className="ke-crt-frame">
          <header className="ke-ascii-header">
            <span className="ke-ascii-title">╔═ SCENARIO QUEUE ═╗</span>
            <span className="ke-ascii-meta">{data.workflows.length}</span>
          </header>
          <div className="ke-crt-body ke-calm-surface">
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
                  <div className="row-between">
                    <strong className="mono" style={{ fontSize: "13px" }}>{w.id}</strong>
                    <span className={`badge ${w.is_attack ? "badge-danger" : "badge-success"}`}>
                      {w.suite_track === "crossmodal_worm" ? "Cross-Modal" : w.is_attack ? "Worm" : t("benignTag")}
                    </span>
                  </div>
                  <div style={{ fontSize: "12px", color: "var(--text-muted)", marginTop: "4px" }}>
                    {w.title || w.category}
                  </div>
                </button>
              ))}
            </div>
          </div>
        </section>

        <div className="stack-md">
          <section className="ke-crt-frame">
            <header className="ke-ascii-header">
              <span className="ke-ascii-title">
                <Workflow size={14} />
                ╔══ [ {selected?.id} // {selected?.title || selected?.category} ] ══╗
              </span>
              <span className="ke-ascii-meta">MULTI-HOP</span>
            </header>
            <div className="ke-crt-body ke-calm-surface">
              <div className="row-between">
                <div style={{ fontSize: "13px", color: "var(--text-secondary)", maxWidth: "56ch" }}>
                  {selected?.description}
                </div>
                <div className="row-inline" style={{ flexWrap: "wrap" }}>
                  <select
                    className="select mono"
                    style={{ width: "auto" }}
                    value={defenseMode}
                    onChange={(e) => setDefenseMode(e.target.value)}
                  >
                    {data.defense_modes.map((m) => (
                      <option key={m} value={m}>{m}</option>
                    ))}
                  </select>
                  <button className="ke-cta" onClick={handleRun} disabled={running}>
                    <span>
                      <Play size={14} />
                      {running ? t("running") : t("runWorkflowBtn")}
                    </span>
                  </button>
                </div>
              </div>
            </div>
          </section>
        </div>
      </div>

      {res && (
        <div className={res.baseline ? "grid-2 ke-edition-enter" : "ke-edition-enter"}>
          {res.baseline && renderPanel(t("baselineTitle"), res.baseline)}
          {renderPanel(t("guardedTitle"), res.target)}
        </div>
      )}
    </>
  );
}
