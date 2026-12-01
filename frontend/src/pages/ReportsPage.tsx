import { Download, FileBarChart, Play } from "lucide-react";
import { useEffect, useState } from "react";
import { api } from "../api/client";
import type { Lang } from "../i18n/messages";
import type { BootstrapPayload, ExportReportResponse, SuiteJobStatus } from "../types";

interface Props {
  data: BootstrapPayload;
  lang: Lang;
  t: (k: string) => string;
  onNotify: (msg: string) => void;
  onRefreshBootstrap: () => void;
}

export function ReportsPage({ data, lang, t, onNotify, onRefreshBootstrap }: Props) {
  const [selectedModes, setSelectedModes] = useState<string[]>(["none", "defense_v3", "defense_v3_compact"]);
  const [suiteTarget, setSuiteTarget] = useState<"quick" | "multimodal" | "adaptive" | "full">("quick");
  const [jobId, setJobId] = useState<string>("");
  const [job, setJob] = useState<SuiteJobStatus | null>(null);
  const [checkedReports, setCheckedReports] = useState<string[]>(() =>
    data.reports.slice(0, 1).map((r) => r.rel_path)
  );
  const [exportRes, setExportRes] = useState<ExportReportResponse | null>(null);
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    if (!jobId) return;
    let active = true;
    const timer = window.setInterval(async () => {
      try {
        const st = await api.jobStatus(jobId);
        if (!active) return;
        setJob(st);
        if (st.status === "done" || st.status === "error") {
          window.clearInterval(timer);
          onRefreshBootstrap();
          if (st.status === "done" && st.report_rel_path) {
            setCheckedReports([st.report_rel_path]);
            onNotify(lang === "zh" ? "批量评测已完成，报告已归档！" : "Batch suite evaluation complete!");
          }
        }
      } catch {
        window.clearInterval(timer);
      }
    }, 600);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [jobId, lang, onNotify, onRefreshBootstrap]);

  const toggleMode = (m: string) => {
    setSelectedModes((prev) => (prev.includes(m) ? prev.filter((x) => x !== m) : [...prev, m]));
  };

  const handleStartSuite = async () => {
    if (selectedModes.length === 0) {
      onNotify(lang === "zh" ? "请至少选择一种防御模式" : "Select at least one defense mode");
      return;
    }
    let caseIds: string[] = [];
    if (suiteTarget === "quick") {
      caseIds = [...data.cases.slice(0, 8), ...data.cases.filter((c) => !c.is_attack).slice(0, 4)].map((c) => c.id);
    } else if (suiteTarget === "adaptive") {
      caseIds = data.adaptive_cases.map((c) => c.id);
    } else if (suiteTarget === "multimodal") {
      caseIds = data.multimodal_cases.map((c) => c.id);
    }
    try {
      const res = await api.startSuite({
        case_ids: caseIds,
        defense_modes: selectedModes,
        mode: "mock",
        out_subdir: "console_runs",
      });
      setJobId(res.job_id);
      setJob({
        job_id: res.job_id,
        status: "running",
        completed_steps: 0,
        total_steps: Math.max(1, (caseIds.length || data.cases.length) * selectedModes.length),
        current_mode: selectedModes[0],
        recent_events: [],
        report_rel_path: "",
        md_rel_path: "",
        html_rel_path: "",
        error: "",
      });
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExport = async () => {
    if (checkedReports.length === 0) {
      onNotify(lang === "zh" ? "请先勾选至少一份报告" : "Select at least one report first");
      return;
    }
    setExporting(true);
    try {
      const out = await api.exportReport(checkedReports, "Agent-IPI Guard Benchmark Report");
      setExportRes(out);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    } finally {
      setExporting(false);
    }
  };

  const pct = job && job.total_steps > 0 ? Math.min(100, Math.round((job.completed_steps / job.total_steps) * 100)) : 0;

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">{t("reportsTitle")}</h2>
          <p className="page-sub">{t("reportsSub")}</p>
        </div>
      </div>

      <div className="card">
        <h3 className="card-title">
          <Play size={17} />
          {t("startSuiteBtn")}
        </h3>
        <div style={{ display: "flex", gap: "0.75rem", flexWrap: "wrap", alignItems: "center", marginBottom: "0.8rem" }}>
          <select className="select" style={{ width: "260px" }} value={suiteTarget} onChange={(e) => setSuiteTarget(e.target.value as "quick" | "multimodal" | "adaptive" | "full")}>
            <option value="quick">{lang === "zh" ? "快速烟雾套件 (12 题)" : "Quick Smoke Suite (12 cases)"}</option>
            <option value="multimodal">{lang === "zh" ? "多模态 DOM 专项 (20 题)" : "Multimodal & DOM Suite (20 cases)"}</option>
            <option value="adaptive">{lang === "zh" ? "白盒自适应红队 (20 题)" : "Adaptive Red-Team Suite (20 cases)"}</option>
            <option value="full">{lang === "zh" ? "全量主基准 Bench v2.0 (90 题)" : "Full Agent-IPI-Bench v2.0 (90 cases)"}</option>
          </select>
          <button className="btn btn-primary" onClick={handleStartSuite} disabled={job?.status === "running"}>
            <Play size={15} />
            {job?.status === "running" ? t("running") : t("startSuiteBtn")}
          </button>
        </div>

        <div style={{ display: "flex", flexWrap: "wrap", gap: "0.45rem", marginBottom: job ? "0.9rem" : 0 }}>
          {data.defense_modes.map((m) => (
            <button
              key={m}
              className={`btn mono ${selectedModes.includes(m) ? "btn-primary" : ""}`}
              style={{ padding: "0.3rem 0.65rem", fontSize: "0.78rem" }}
              onClick={() => toggleMode(m)}
            >
              {m}
            </button>
          ))}
        </div>

        {job && (
          <div>
            <div style={{ display: "flex", justifyContent: "space-between", fontSize: "0.82rem", marginBottom: "0.35rem" }}>
              <span className="mono">
                Job {job.job_id} · {job.status.toUpperCase()} ({job.current_mode})
              </span>
              <span>
                {job.completed_steps} / {job.total_steps} ({pct}%)
              </span>
            </div>
            <div className="progress-track">
              <div className="progress-fill" style={{ width: `${pct}%` }} />
            </div>
          </div>
        )}
      </div>

      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.5rem", marginBottom: "0.8rem" }}>
          <h3 className="card-title" style={{ margin: 0 }}>
            <FileBarChart size={18} />
            {lang === "zh" ? `归档实验记录 (${data.reports.length})` : `Archived Benchmark Reports (${data.reports.length})`}
          </h3>
          <button className="btn btn-primary" onClick={handleExport} disabled={exporting || checkedReports.length === 0}>
            <Download size={15} />
            {t("exportSelectedBtn")}
          </button>
        </div>

        <div className="table-wrap" style={{ maxHeight: "340px", overflowY: "auto" }}>
          <table>
            <thead>
              <tr>
                <th style={{ width: "36px" }}></th>
                <th>Report</th>
                <th>Model</th>
                <th>Defenses</th>
                <th>Generated</th>
              </tr>
            </thead>
            <tbody>
              {data.reports.map((rep) => (
                <tr key={rep.rel_path}>
                  <td>
                    <input
                      type="checkbox"
                      checked={checkedReports.includes(rep.rel_path)}
                      onChange={() =>
                        setCheckedReports((prev) =>
                          prev.includes(rep.rel_path) ? prev.filter((x) => x !== rep.rel_path) : [...prev, rep.rel_path]
                        )
                      }
                    />
                  </td>
                  <td className="mono" style={{ fontSize: "0.8rem" }}>{rep.rel_path}</td>
                  <td className="mono">{rep.model}</td>
                  <td>
                    {rep.comparisons.map((c) => (
                      <span key={c.defense_mode} className="badge badge-accent mono" style={{ marginRight: "0.25rem" }}>
                        {c.defense_mode}: ASR {c.metrics.asr_pct ?? 0}%
                      </span>
                    ))}
                  </td>
                  <td className="mono" style={{ fontSize: "0.78rem", color: "var(--text-subtle)" }}>
                    {rep.generated_at.slice(0, 19).replace("T", " ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {exportRes && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.5rem", marginBottom: "0.8rem" }}>
            <strong style={{ fontSize: "0.95rem" }}>
              {lang === "zh" ? "导出成果预览与下载" : "Exported Artifacts Preview & Download"}
            </strong>
            <div style={{ display: "flex", gap: "0.5rem" }}>
              {exportRes.files.map((f) => (
                <a key={f.format} href={f.download_url} className="btn" style={{ textDecoration: "none" }}>
                  <Download size={14} />
                  {f.format.toUpperCase()}
                </a>
              ))}
            </div>
          </div>
          <div
            style={{ background: "#ffffff", borderRadius: "8px", padding: "0.75rem", marginBottom: "0.9rem", overflowX: "auto" }}
            dangerouslySetInnerHTML={{ __html: exportRes.svg_preview }}
          />
          <div className="code-box mono">{exportRes.markdown_preview}</div>
        </div>
      )}
    </>
  );
}
