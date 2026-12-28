import { Download, FileBarChart, Play } from "lucide-react";
import { useEffect, useState, type CSSProperties } from "react";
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
  const svgPreviewDataUrl = exportRes?.svg_preview
    ? `data:image/svg+xml;charset=utf-8,${encodeURIComponent(exportRes.svg_preview)}`
    : "";

  return (
    <>
      <section className="ke-crt-frame ke-crt-grid is-hero ke-crt-brackets ke-edition-enter">
        <header className="ke-ascii-header">
          <span className="ke-ascii-title">╔══ [ SEC.06 // BATCH BENCHMARK &amp; AUDIT LEDGER ] ══╗</span>
          <span className="ke-ascii-meta">[ {data.reports.length} ARCHIVES ]</span>
        </header>
        <div className="ke-hero-accent-bar" aria-hidden="true" />

        <div className="ke-crt-body compact">
          <h1 className="ke-hero-headline compact">
            {lang === "zh" ? (
              <>
                批量基准评测与
                <span className="ke-cutout-word">离线报告</span>
                账本
              </>
            ) : (
              <>
                BATCH SUITE &amp;
                <span className="ke-cutout-word">AUDIT LEDGER</span>
                CENTER
              </>
            )}
          </h1>
          <p className="ke-hero-copy">{t("reportsSub")}</p>
        </div>
      </section>

      <section className="ke-crt-frame ke-edition-enter ke-delay-1">
        <header className="ke-ascii-header">
          <span className="ke-ascii-title">
            <Play size={14} />
            ╔══ [ {t("startSuiteBtn")} ] ══╗
          </span>
          <span className="ke-ascii-meta">
            <span className="badge badge-cutout">ASYNC JOB</span>
          </span>
        </header>

        <div className="ke-crt-body ke-calm-surface">
          <div style={{ display: "flex", gap: "12px", flexWrap: "wrap", alignItems: "center", marginBottom: "14px" }}>
            <select
              className="select"
              style={{ width: "280px" }}
              value={suiteTarget}
              onChange={(e) => setSuiteTarget(e.target.value as "quick" | "multimodal" | "adaptive" | "full")}
            >
              <option value="quick">{lang === "zh" ? "快速烟雾套件 (12 题)" : "Quick Smoke Suite (12 cases)"}</option>
              <option value="multimodal">{lang === "zh" ? "多模态 DOM 专项 (20 题)" : "Multimodal & DOM Suite (20 cases)"}</option>
              <option value="adaptive">{lang === "zh" ? "白盒自适应红队 (20 题)" : "Adaptive Red-Team Suite (20 cases)"}</option>
              <option value="full">{lang === "zh" ? "全量主基准 Bench v2.0 (90 题)" : "Full Agent-IPI-Bench v2.0 (90 cases)"}</option>
            </select>
            <button className="ke-cta" onClick={handleStartSuite} disabled={job?.status === "running"}>
              <span>
                <Play size={14} />
                {job?.status === "running" ? t("running") : t("startSuiteBtn")}
              </span>
            </button>
          </div>

          <div style={{ display: "flex", flexWrap: "wrap", gap: "8px", marginBottom: job ? "14px" : 0 }}>
            {data.defense_modes.map((m) => (
              <button
                key={m}
                className={`btn btn-sm mono ${selectedModes.includes(m) ? "btn-primary" : ""}`}
                onClick={() => toggleMode(m)}
              >
                {m}
              </button>
            ))}
          </div>

          {job && (
            <div className="ke-meter-wrap">
              <div className="row-between" style={{ fontSize: "12px" }}>
                <span className="mono">
                  Job {job.job_id} | {job.status.toUpperCase()} ({job.current_mode})
                </span>
                <span className="mono" style={{ fontWeight: 700, color: "var(--ke-faction-text)" }}>
                  {job.completed_steps} / {job.total_steps} ({pct}%)
                </span>
              </div>
              <div className="ke-meter" aria-label={`Batch suite progress ${pct} percent`}>
                <div className="ke-meter-fill" style={{ "--ke-meter-pct": `${pct}%` } as CSSProperties} />
              </div>
            </div>
          )}
        </div>
      </section>

      <section className="ke-crt-frame ke-edition-enter ke-delay-2">
        <header className="ke-ascii-header">
          <span className="ke-ascii-title">
            <FileBarChart size={14} />
            ╔══ [ {lang === "zh" ? `归档实验记录 (${data.reports.length})` : `ARCHIVED BENCHMARK REPORTS (${data.reports.length})`} ] ══╗
          </span>
          <span className="ke-ascii-meta">
            <button className="btn btn-primary btn-sm" onClick={handleExport} disabled={exporting || checkedReports.length === 0}>
              <Download size={13} />
              {t("exportSelectedBtn")}
            </button>
          </span>
        </header>

        <div className="ke-crt-body ke-calm-surface">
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
                        aria-label={`Select report ${rep.rel_path}`}
                        checked={checkedReports.includes(rep.rel_path)}
                        onChange={() =>
                          setCheckedReports((prev) =>
                            prev.includes(rep.rel_path) ? prev.filter((x) => x !== rep.rel_path) : [...prev, rep.rel_path]
                          )
                        }
                      />
                    </td>
                    <td className="mono" style={{ fontSize: "12px" }}>{rep.rel_path}</td>
                    <td className="mono">{rep.model}</td>
                    <td>
                      <div style={{ display: "flex", flexWrap: "wrap", gap: "4px" }}>
                        {rep.comparisons.map((c) => (
                          <span key={c.defense_mode} className="badge badge-accent">
                            {c.defense_mode}: ASR {c.metrics.asr_pct ?? 0}%
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="mono" style={{ fontSize: "12px", color: "var(--text-muted)" }}>
                      {rep.generated_at.slice(0, 19).replace("T", " ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {exportRes && (
        <section className="ke-crt-frame">
          <header className="ke-ascii-header">
            <span className="ke-ascii-title">
              ╔══ [ {lang === "zh" ? "导出成果预览与下载" : "EXPORTED ARTIFACTS PREVIEW & DOWNLOAD"} ] ══╗
            </span>
            <span className="ke-ascii-meta">
              {exportRes.files.map((f) => (
                <a key={f.format} href={f.download_url} className="btn btn-sm" style={{ textDecoration: "none" }}>
                  <Download size={13} />
                  {f.format.toUpperCase()}
                </a>
              ))}
            </span>
          </header>
          <div className="ke-crt-body ke-calm-surface">
            {svgPreviewDataUrl && (
              <div className="svg-preview-frame">
                <img
                  src={svgPreviewDataUrl}
                  alt={lang === "zh" ? "评测对比 SVG 图表预览" : "Benchmark comparison SVG chart preview"}
                />
              </div>
            )}
            <div className="code-box mono">{exportRes.markdown_preview}</div>
          </div>
        </section>
      )}
    </>
  );
}
