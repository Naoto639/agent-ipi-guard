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
import { useCallback, useEffect, useRef, useState } from "react";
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

const SCENE_META: Record<TabKey, { scene: string; watermark: string; idx: string }> = {
  overview: { scene: "overview", watermark: "01 // RANGE", idx: "01" },
  playground: { scene: "arena", watermark: "02 // ARENA", idx: "02" },
  workflows: { scene: "worm", watermark: "03 // WORM", idx: "03" },
  multimodal: { scene: "prism", watermark: "04 // OPTIC", idx: "04" },
  gateway: { scene: "blueprint", watermark: "05 // GATEWAY", idx: "05" },
  reports: { scene: "workspace", watermark: "06 // AUDIT", idx: "06" },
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
    document.documentElement.setAttribute("data-palette", "red-black");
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

  return (
    <div className="ke-app-root">
      <header className="ke-utilbar">
        <div className="ke-util-left">
          <div className="ke-util-brand-mini">
            <span className="ke-util-slash" aria-hidden="true" />
            <span>{t("brandTitle")}</span>
          </div>
          <span className="ke-version-tag mono">v{data?.version ?? "6.1.0"}</span>
          <span className={`ke-status-chip ${error ? "is-error" : ""}`}>
            <span className="ke-status-diamond" aria-hidden="true" />
            {error ? (lang === "zh" ? "网关连接异常" : "GATEWAY ERROR") : t("gatewayOnline")}
          </span>
        </div>

        <div className="ke-util-right">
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
        <div className="ke-stage-plane-a" aria-hidden="true" />
        <div className="ke-stage-plane-b" aria-hidden="true" />
        <div className="ke-stage-horizon" aria-hidden="true" />
        <div className="ke-stage-watermark" aria-hidden="true">
          {activeMeta.watermark}
        </div>
        <div className="ke-motif-halftone" aria-hidden="true" />
        <div className="ke-margin-rail" aria-hidden="true">
          AGENT-IPI GUARD // FIVE-LAYER RUNTIME DEFENSE // {activeMeta.watermark}
        </div>

        <div className="ke-shell-grid">
          <aside className="ke-nav-rail">
            <div className="ke-brand-lockup">
              <div className="ke-brand-kicker">
                <span>CONTROL PLANE</span>
                <span>L1-L5</span>
              </div>
              <div className="ke-brand-title">
                <Shield size={20} style={{ verticalAlign: "-2px", marginRight: "6px" }} />
                {t("brandTitle")}
              </div>
              <div className="ke-brand-desc">{t("brandSub")}</div>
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
                    <span className="ke-nav-wipe" aria-hidden="true" />
                    <span className="ke-nav-cursor" aria-hidden="true" />
                    <span className="ke-nav-label">
                      <Icon size={15} />
                      <span>{item.label}</span>
                    </span>
                    <span className="ke-nav-idx">{meta.idx}</span>
                  </button>
                );
              })}
            </nav>

            <div className="ke-rail-telemetry">
              <div className="ke-rail-row">
                <span className="ke-rail-key">{lang === "zh" ? "防线策略" : "DEFENSE"}</span>
                <span className="ke-rail-val">{gw?.defense_mode ?? "defense_v3_compact"}</span>
              </div>
              <div className="ke-rail-row">
                <span className="ke-rail-key">{lang === "zh" ? "执行模式" : "ENFORCE"}</span>
                <span className="ke-rail-val">{(gw?.enforcement_mode ?? "enforce").toUpperCase()}</span>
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
            </div>
          </aside>

          <main
            className="ke-workspace"
            role="tabpanel"
            id={`panel-${tab}`}
            aria-labelledby={`tab-${tab}`}
          >
            {error && (
              <div className="card outcome-card-danger">
                <div className="row-between">
                  <strong className="mono" style={{ color: "var(--accent-red)" }}>
                    API CONNECTION ERROR
                  </strong>
                  <button className="btn btn-sm" onClick={() => void fetchBootstrap()}>
                    {lang === "zh" ? "重试连接" : "Retry"}
                  </button>
                </div>
                <div className="mono" style={{ marginTop: "8px", fontSize: "12.5px", color: "var(--text-secondary)" }}>
                  {error}
                </div>
              </div>
            )}

            {!data ? (
              <div className="card" style={{ textAlign: "center", padding: "3.2rem 1.5rem" }}>
                <div className="ke-display" style={{ fontSize: "22px", color: "var(--ke-faction-text)" }}>
                  INITIALIZING CONTROL PLANE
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
            className="ke-modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="auth-modal-title"
            tabIndex={-1}
          >
            <div className="ke-modal-head">
              <h2 id="auth-modal-title" className="ke-modal-title">
                <KeyRound size={17} />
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
