import {
  Activity,
  FileBarChart,
  FileSearch,
  Globe,
  Moon,
  Shield,
  ShieldCheck,
  Sun,
  Terminal,
  Workflow,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api } from "./api/client";
import { MESSAGES, type Lang } from "./i18n/messages";
import { GatewayConsolePage } from "./pages/GatewayConsolePage";
import { MultimodalLabPage } from "./pages/MultimodalLabPage";
import { OverviewPage, type TabKey } from "./pages/OverviewPage";
import { PlaygroundPage } from "./pages/PlaygroundPage";
import { ReportsPage } from "./pages/ReportsPage";
import { WorkflowPage } from "./pages/WorkflowPage";
import type { BootstrapPayload } from "./types";

export function App() {
  const [tab, setTab] = useState<TabKey>("overview");
  const [lang, setLang] = useState<Lang>(() => (navigator.language.startsWith("zh") ? "zh" : "en"));
  const [theme, setTheme] = useState<"light" | "dark">("light");
  const [data, setData] = useState<BootstrapPayload | null>(null);
  const [error, setError] = useState<string>("");
  const [toast, setToast] = useState<string>("");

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
  }, [theme]);

  useEffect(() => {
    void fetchBootstrap();
  }, [fetchBootstrap]);

  const navItems: Array<{ key: TabKey; label: string; icon: typeof Shield }> = [
    { key: "overview", label: t("navOverview"), icon: Activity },
    { key: "playground", label: t("navPlayground"), icon: Terminal },
    { key: "workflows", label: t("navWorkflows"), icon: Workflow },
    { key: "multimodal", label: t("navMultimodal"), icon: FileSearch },
    { key: "gateway", label: t("navGateway"), icon: ShieldCheck },
    { key: "reports", label: t("navReports"), icon: FileBarChart },
  ];

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <div className="brand-name">
              <span>{t("brandTitle")}</span>
              <span className="version-pill mono">v{data?.version ?? "4.0.0"}</span>
            </div>
            <div className="brand-sub">{t("brandSub")}</div>
          </div>
        </div>

        <nav className="nav-tabs" role="tablist">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.key}
                role="tab"
                aria-selected={tab === item.key}
                className={`nav-btn ${tab === item.key ? "active" : ""}`}
                onClick={() => setTab(item.key)}
              >
                <Icon size={15} />
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="topbar-right">
          <span className="status-pill">
            <span className="status-dot" />
            {t("gatewayOnline")}
          </span>
          <button
            className="icon-btn"
            onClick={() => setLang((prev) => (prev === "zh" ? "en" : "zh"))}
            title="Switch Language"
          >
            <Globe size={14} />
            {lang === "zh" ? "EN" : "中文"}
          </button>
          <button
            className="icon-btn"
            onClick={() => setTheme((prev) => (prev === "light" ? "dark" : "light"))}
            title="Toggle Theme"
          >
            {theme === "light" ? <Moon size={14} /> : <Sun size={14} />}
            {theme === "light" ? t("themeDark") : t("themeLight")}
          </button>
        </div>
      </header>

      <main className="main-content">
        {error && (
          <div className="card" style={{ borderColor: "var(--danger)", color: "var(--danger)" }}>
            <strong>API Error:</strong> {error}
          </div>
        )}
        {!data ? (
          <div className="card" style={{ textAlign: "center", padding: "3rem", color: "var(--text-subtle)" }}>
            Loading Agent-IPI Guard Control Plane...
          </div>
        ) : (
          <>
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
          </>
        )}
      </main>

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
