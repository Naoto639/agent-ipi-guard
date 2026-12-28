import {
  Activity,
  FileBarChart,
  FileSearch,
  Globe,
  KeyRound,
  Moon,
  Shield,
  ShieldCheck,
  Sun,
  Terminal,
  Workflow,
  X,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState, type CSSProperties } from "react";
import { api, getOperatorApiKey, setOperatorApiKey } from "./api/client";
import { MESSAGES, type Lang } from "./i18n/messages";
import { GatewayConsolePage } from "./pages/GatewayConsolePage";
import { MultimodalLabPage } from "./pages/MultimodalLabPage";
import { OverviewPage, type TabKey } from "./pages/OverviewPage";
import { PlaygroundPage } from "./pages/PlaygroundPage";
import { ReportsPage } from "./pages/ReportsPage";
import { WorkflowPage } from "./pages/WorkflowPage";
import type { BootstrapPayload } from "./types";

const THEME_STORAGE = "ipi_guard_theme_v2";

const SCENE_META: Record<TabKey, { scene: string; watermark: string; idx: string; cmd: string }> = {
  overview: { scene: "overview", watermark: "SEC.01 // RADAR", idx: "[01]", cmd: "ipi-guard status --layers L1-L5 --radar live" },
  playground: { scene: "arena", watermark: "SEC.02 // ARENA", idx: "[02]", cmd: "ipi-guard eval --compare-baseline --defense defense_v3_compact" },
  workflows: { scene: "worm", watermark: "SEC.03 // WORM", idx: "[03]", cmd: "ipi-guard worm --verify-l5-taint --hops 2" },
  multimodal: { scene: "prism", watermark: "SEC.04 // OPTIC", idx: "[04]", cmd: "ipi-guard inspect --stego-reveal --pdf-tr3" },
  gateway: { scene: "blueprint", watermark: "SEC.05 // GATEWAY", idx: "[05]", cmd: "ipi-guard gateway --streamable-http --hitl --pin-lock" },
  reports: { scene: "workspace", watermark: "SEC.06 // AUDIT", idx: "[06]", cmd: "ipi-guard suite --export html,svg,md" },
};

function readInitialTheme(): "dark" | "light" {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // ignore storage errors
  }
  return "dark";
}

export function App() {
  const [tab, setTab] = useState<TabKey>("overview");
  const [lang, setLang] = useState<Lang>(() => (navigator.language.startsWith("zh") ? "zh" : "en"));
  const [theme, setTheme] = useState<"dark" | "light">(readInitialTheme);
  const [data, setData] = useState<BootstrapPayload | null>(null);
  const [error, setError] = useState<string>("");
  const [toast, setToast] = useState<string>("");
  const [showAuthModal, setShowAuthModal] = useState<boolean>(false);
  const [apiKeyInput, setApiKeyInput] = useState<string>(() => getOperatorApiKey());

  const authTriggerRef = useRef<HTMLButtonElement | null>(null);
  const authDialogRef = useRef<HTMLDivElement | null>(null);
  const authInputRef = useRef<HTMLInputElement | null>(null);

  const t = useCallback((key: string) => MESSAGES[lang][key] ?? key, [lang]);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => setToast(""), 3800);
  }, []);

  const fetchBootstrap = useCallback(async () => {
    try {
      const payload = await api.bootstrap();
      setData(payload);
      setError("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    document.documentElement.setAttribute("data-palette", "green");
    document.documentElement.setAttribute("data-layout", "edition");
    document.documentElement.setAttribute("data-density", "auto");
    document.documentElement.setAttribute("data-intensity", "l2");
    try {
      window.localStorage.setItem(THEME_STORAGE, theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  useEffect(() => {
    void fetchBootstrap();
    const onAuthRequired = () => setShowAuthModal(true);
    window.addEventListener("ipi-guard-auth-required", onAuthRequired);
    return () => window.removeEventListener("ipi-guard-auth-required", onAuthRequired);
  }, [fetchBootstrap]);

  const closeAuthModal = useCallback(() => {
    setShowAuthModal(false);
    window.requestAnimationFrame(() => authTriggerRef.current?.focus());
  }, []);

  useEffect(() => {
    if (!showAuthModal) return;
    authInputRef.current?.focus();

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        closeAuthModal();
        return;
      }
      if (e.key === "Tab" && authDialogRef.current) {
        const focusables = authDialogRef.current.querySelectorAll<HTMLElement>(
          'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])'
        );
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [showAuthModal, closeAuthModal]);

  const handleApplyApiKey = () => {
    setOperatorApiKey(apiKeyInput);
    closeAuthModal();
    notify(
      lang === "zh"
        ? "已更新控制台 Operator API Key（仅存本标签页 sessionStorage）"
        : "Updated Operator API Key (sessionStorage only)"
    );
    void fetchBootstrap();
  };

  const navItems: Array<{ key: TabKey; label: string; icon: typeof Shield }> = [
    { key: "overview", label: t("navOverview"), icon: Activity },
    { key: "playground", label: t("navPlayground"), icon: Terminal },
    { key: "workflows", label: t("navWorkflows"), icon: Workflow },
    { key: "multimodal", label: t("navMultimodal"), icon: FileSearch },
    { key: "gateway", label: t("navGateway"), icon: ShieldCheck },
    { key: "reports", label: t("navReports"), icon: FileBarChart },
  ];

  const activeMeta = SCENE_META[tab];
  const gw = data?.gateway;
  const totalCalls = gw?.stats.tools_call_total ?? 0;
  const blockedCalls = gw?.stats.blocked_calls ?? 0;
  const shieldFillPct = totalCalls > 0 ? Math.max(20, Math.min(100, Math.round((blockedCalls / totalCalls) * 100))) : 100;

  return (
    <div className="ke-app-root">
      <header className="ke-utilbar">
        <div className="ke-util-left">
          <div className="ke-util-brand-mini">
            <span className={`ke-led-dot ${error ? "is-error" : ""}`} aria-hidden="true" />
            <span>{t("brandTitle")}</span>
          </div>
          <span className="ke-version-tag mono">[v{data?.version ?? "6.1.0"}]</span>
          <span className={`ke-status-chip ${error ? "is-error" : ""}`}>
            <span className={`ke-led-dot ${error ? "is-error" : ""}`} aria-hidden="true" />
            {error ? (lang === "zh" ? "网关连接异常" : "GATEWAY ERROR") : t("gatewayOnline")}
          </span>
        </div>

        <div className="ke-util-right">
          <span className="ke-version-tag mono">
            [{(gw?.enforcement_mode ?? "enforce").toUpperCase()} // L1-L5]
          </span>
          <button
            ref={authTriggerRef}
            className={`ke-util-btn ${apiKeyInput ? "is-active" : ""}`}
            onClick={() => setShowAuthModal(true)}
            title={lang === "zh" ? "配置控制台 API Key" : "Configure Operator API Key"}
          >
            <KeyRound size={13} />
            {apiKeyInput ? "AUTH" : "KEY"}
          </button>
          <button
            className="ke-util-btn"
            onClick={() => setLang((prev) => (prev === "zh" ? "en" : "zh"))}
            title="Switch Language"
          >
            <Globe size={13} />
            {lang === "zh" ? "EN" : "中文"}
          </button>
          <button
            className="ke-util-btn"
            onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
            title="Toggle Theme"
          >
            {theme === "dark" ? <Sun size={13} /> : <Moon size={13} />}
            {theme === "dark" ? t("themeLight") : t("themeDark")}
          </button>
        </div>
      </header>

      <div className="ke-stage" data-scene={activeMeta.scene}>
        <div className="ke-edition-stage" aria-hidden="true">
          <div className="ke-motif-radar" />
          <svg
            className="ke-stage-svg-oscilloscope"
            viewBox="0 0 1200 120"
            preserveAspectRatio="none"
            fill="none"
            xmlns="http://www.w3.org/2000/svg"
          >
            <line x1="0" y1="60" x2="1200" y2="60" stroke="var(--ke-faction)" strokeWidth="0.8" strokeDasharray="6 6" opacity="0.5" />
            <polyline
              points="0,60 110,60 135,28 158,92 180,14 204,104 226,60 390,60 412,38 434,82 456,60 660,60 688,20 712,98 738,40 760,60 980,60 1005,32 1030,86 1054,60 1200,60"
              stroke="var(--ke-faction-text)"
              strokeWidth="1.6"
              strokeLinejoin="miter"
            />
          </svg>
        </div>
        <div className="ke-stage-watermark" aria-hidden="true">
          {activeMeta.watermark}
        </div>

        <div className="ke-shell ke-shell-grid">
          <aside className="ke-nav-rail">
            <div className="ke-brand-lockup">
              <div className="ke-ascii-header">
                <span className="ke-ascii-title">╔═ SYS.BUS // L1-L5 ═╗</span>
              </div>
              <div className="ke-brand-body">
                <div className="ke-brand-title">
                  <Shield size={18} color="var(--ke-faction)" />
                  <span>{t("brandTitle")}</span>
                </div>
                <div className="ke-brand-desc">{t("brandSub")}</div>
              </div>
            </div>

            <nav className="ke-nav-list" role="tablist" aria-label="Control Plane Sections">
              {navItems.map((item) => {
                const Icon = item.icon;
                const meta = SCENE_META[item.key];
                const selected = tab === item.key;
                return (
                  <button
                    key={item.key}
                    id={`tab-${item.key}`}
                    role="tab"
                    aria-selected={selected}
                    aria-controls={`panel-${item.key}`}
                    className="ke-nav-item"
                    onClick={() => setTab(item.key)}
                  >
                    <span className="ke-nav-cursor" aria-hidden="true" />
                    <span className="ke-nav-label">
                      <Icon size={14} />
                      <span>{item.label}</span>
                    </span>
                    <span className="ke-nav-idx">{meta.idx}</span>
                  </button>
                );
              })}
            </nav>

            <div className="ke-crt-frame ke-rail-telemetry-wrap">
              <div className="ke-ascii-header">
                <span className="ke-ascii-title">╔═ BUS TELEMETRY ═╗</span>
                <span className="ke-ascii-meta">LIVE</span>
              </div>
              <div className="ke-rail-telemetry-body">
                <div className="ke-rail-row">
                  <span className="ke-rail-key">{lang === "zh" ? "防线策略" : "DEFENSE"}</span>
                  <span className="ke-rail-val">{gw?.defense_mode ?? "defense_v3_compact"}</span>
                </div>
                <div className="ke-rail-row">
                  <span className="ke-rail-key">{lang === "zh" ? "执行模式" : "ENFORCE"}</span>
                  <span className="ke-rail-val" style={{ color: "var(--ke-faction-text)" }}>
                    {(gw?.enforcement_mode ?? "enforce").toUpperCase()}
                  </span>
                </div>
                <div className="ke-rail-row">
                  <span className="ke-rail-key">{lang === "zh" ? "拦截计数" : "BLOCKED"}</span>
                  <span className="ke-rail-val" style={{ color: "var(--accent-emerald)" }}>
                    {gw ? `${gw.stats.blocked_calls} / ${gw.stats.tools_call_total}` : "0 / 0"}
                  </span>
                </div>
                <div className="ke-rail-row">
                  <span className="ke-rail-key">{lang === "zh" ? "活跃会话" : "SESSIONS"}</span>
                  <span className="ke-rail-val">{gw ? `${gw.active_sessions} / ${gw.max_sessions}` : "0 / 0"}</span>
                </div>

                <div className="ke-meter-wrap" style={{ marginTop: "4px" }}>
                  <div className="ke-meter-meta">
                    <span>{lang === "zh" ? "防护矩阵" : "SHIELD MATRIX"}</span>
                    <span>{shieldFillPct}%</span>
                  </div>
                  <div className="ke-meter" aria-label={`Shield matrix ${shieldFillPct} percent`}>
                    <div
                      className="ke-meter-fill"
                      style={{ "--ke-meter-pct": `${shieldFillPct}%` } as CSSProperties}
                    />
                  </div>
                </div>

                <div className="ke-sparkline" role="img" aria-label="Runtime guard pulse waveform">
                  <div className="ke-sparkline-head">
                    <span>OSC // GUARD</span>
                    <span style={{ color: "var(--ke-faction-text)" }}>0.00% ASR</span>
                  </div>
                  <svg viewBox="0 0 180 26" fill="none" aria-hidden="true">
                    <polyline points="0,18 22,18 22,10 46,10 46,15 72,15 72,5 98,5 98,13 128,13 128,7 154,7 154,14 180,14" />
                  </svg>
                </div>
              </div>
            </div>
          </aside>

          <main
            className="ke-workspace"
            role="tabpanel"
            id={`panel-${tab}`}
            aria-labelledby={`tab-${tab}`}
          >
            {error && (
              <div className="ke-crt-frame outcome-card-danger">
                <div className="ke-ascii-header">
                  <span className="ke-ascii-title" style={{ color: "var(--accent-red)" }}>
                    ╔══ [ FAULT // API CONNECTION ERROR ] ══╗
                  </span>
                  <button className="btn btn-sm" onClick={() => void fetchBootstrap()}>
                    {lang === "zh" ? "重试连接" : "Retry"}
                  </button>
                </div>
                <div className="ke-crt-body ke-calm-surface">
                  <div className="mono" style={{ fontSize: "12.5px", color: "var(--text-secondary)" }}>
                    {error}
                  </div>
                </div>
              </div>
            )}

            {!data ? (
              <div className="ke-crt-frame ke-crt-grid" style={{ textAlign: "center", padding: "3rem 1.5rem" }}>
                <div style={{ display: "flex", justifyContent: "center", marginBottom: "14px" }}>
                  <div className="ke-loader" role="status" aria-label="Initializing control plane" />
                </div>
                <div className="ke-display" style={{ fontSize: "20px", color: "var(--ke-faction-text)" }}>
                  INITIALIZING PHOSPHOR CONTROL PLANE
                </div>
                <div className="mono" style={{ marginTop: "8px", fontSize: "12.5px", color: "var(--text-muted)" }}>
                  Loading Agent-IPI Guard five-layer defense telemetry...
                </div>
              </div>
            ) : (
              <div key={tab} className="stack-md">
                {tab === "overview" && <OverviewPage data={data} lang={lang} t={t} onNavigate={setTab} />}
                {tab === "playground" && <PlaygroundPage data={data} lang={lang} t={t} onNotify={notify} />}
                {tab === "workflows" && <WorkflowPage data={data} lang={lang} t={t} onNotify={notify} />}
                {tab === "multimodal" && <MultimodalLabPage data={data} lang={lang} t={t} onNotify={notify} />}
                {tab === "gateway" && (
                  <GatewayConsolePage
                    data={data}
                    lang={lang}
                    t={t}
                    onNotify={notify}
                    onGatewayUpdated={() => void fetchBootstrap()}
                  />
                )}
                {tab === "reports" && (
                  <ReportsPage
                    data={data}
                    lang={lang}
                    t={t}
                    onNotify={notify}
                    onRefreshBootstrap={() => void fetchBootstrap()}
                  />
                )}
              </div>
            )}

            <footer className="ke-cmd-dock" aria-label="Control plane command telemetry">
              <span className="ke-cmd-prompt">{activeMeta.cmd}</span>
              <span className="ke-cmd-led">
                {activeMeta.watermark} | {gw ? `${gw.stats.blocked_calls} BLOCKED` : "STANDBY"} | ZERO-DEP CORE
              </span>
            </footer>
          </main>
        </div>
      </div>

      {showAuthModal && (
        <div
          className="ke-modal-backdrop"
          onClick={(e) => {
            if (e.target === e.currentTarget) closeAuthModal();
          }}
        >
          <div
            ref={authDialogRef}
            className="ke-modal ke-calm-surface"
            role="dialog"
            aria-modal="true"
            aria-labelledby="auth-modal-title"
            tabIndex={-1}
          >
            <div className="ke-modal-head">
              <h2 id="auth-modal-title" className="ke-modal-title">
                <KeyRound size={16} />
                {lang === "zh" ? "控制台 Operator API Key" : "Operator API Key"}
              </h2>
              <button
                className="btn btn-sm"
                onClick={closeAuthModal}
                aria-label={lang === "zh" ? "关闭弹窗" : "Close modal"}
              >
                <X size={14} />
              </button>
            </div>
            <div className="ke-modal-body">
              <p style={{ margin: 0, fontSize: "13px", lineHeight: 1.55, color: "var(--text-secondary)" }}>
                {lang === "zh"
                  ? "用于访问受保护的网关管理与策略热更新接口。凭据仅保存在当前标签页 sessionStorage，不会写入持久磁盘。"
                  : "Used to authenticate protected gateway administration and policy hot-reload endpoints. Stored only in this tab sessionStorage."}
              </p>
              <div>
                <label
                  htmlFor="operator-api-key-input"
                  className="kpi-label"
                  style={{ display: "block", marginBottom: "6px" }}
                >
                  X-API-Key / Bearer Token
                </label>
                <input
                  id="operator-api-key-input"
                  ref={authInputRef}
                  className="input mono"
                  type="password"
                  autoComplete="new-password"
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") handleApplyApiKey();
                  }}
                  placeholder="Enter operator token..."
                />
              </div>
              <div className="row-between" style={{ justifyContent: "flex-end" }}>
                <button className="btn" onClick={closeAuthModal}>
                  {lang === "zh" ? "取消" : "Cancel"}
                </button>
                <button className="btn btn-primary" onClick={handleApplyApiKey}>
                  {lang === "zh" ? "保存并重连" : "Save & Reconnect"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {toast && (
        <div className="toast" role="status" aria-live="polite">
          {toast}
        </div>
      )}
    </div>
  );
}
