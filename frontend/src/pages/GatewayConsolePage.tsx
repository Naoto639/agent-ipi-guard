import { Activity, RefreshCw, Save, Shield, ShieldAlert, Zap } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { Lang } from "../i18n/messages";
import type { BootstrapPayload, GatewayProbeResponse, GatewayStatusResponse, GuardPolicyData } from "../types";

interface Props {
  data: BootstrapPayload;
  lang: Lang;
  t: (k: string) => string;
  onNotify: (msg: string) => void;
  onGatewayUpdated: () => void;
}

export function GatewayConsolePage({ data, lang, t, onNotify, onGatewayUpdated }: Props) {
  const [status, setStatus] = useState<GatewayStatusResponse | null>(null);
  const [probeRes, setProbeRes] = useState<GatewayProbeResponse | null>(null);
  const [policyDraft, setPolicyDraft] = useState<GuardPolicyData | null>(null);
  const [domainsText, setDomainsText] = useState("");
  const [cidrsText, setCidrsText] = useState("");
  const [thresholdText, setThresholdText] = useState("");
  const [busy, setBusy] = useState(false);

  const loadStatus = useCallback(async () => {
    try {
      const st = await api.gatewayStatus(60);
      setStatus(st);
      setPolicyDraft(st.policy);
      setDomainsText(st.policy.trusted_email_domains.join(", "));
      setCidrsText(st.policy.protected_internal_cidrs.join(", "));
      setThresholdText(st.policy.threshold_override === null ? "" : String(st.policy.threshold_override));
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    }
  }, [onNotify]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const handleProbe = async () => {
    setBusy(true);
    try {
      const res = await api.gatewayProbe();
      setProbeRes(res);
      await loadStatus();
      onGatewayUpdated();
      onNotify(lang === "zh" ? "已完成 6 步混合 MCP 攻防探针" : "Completed 6-step mixed MCP security probe");
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleSavePolicy = async (persist: boolean) => {
    if (!policyDraft) return;
    setBusy(true);
    try {
      const nextPolicy: GuardPolicyData = {
        ...policyDraft,
        trusted_email_domains: domainsText
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        protected_internal_cidrs: cidrsText
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean),
        threshold_override: thresholdText.trim() === "" ? null : Number(thresholdText),
      };
      const out = await api.updatePolicy(nextPolicy, persist, true);
      setPolicyDraft(out.policy);
      await loadStatus();
      onGatewayUpdated();
      onNotify(
        persist
          ? lang === "zh"
            ? `策略已热生效并持久化至 ${out.saved_to}`
            : `Policy hot-reloaded & persisted to ${out.saved_to}`
          : lang === "zh"
            ? "策略已在内存中实时热生效"
            : "Policy hot-reloaded in memory"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const metrics = status?.metrics ?? data.gateway;

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">{t("gwTitle")}</h2>
          <p className="page-sub">{t("gwSub")}</p>
        </div>
        <div style={{ display: "flex", gap: "0.5rem" }}>
          <button className="btn" onClick={() => void loadStatus()} disabled={busy}>
            <RefreshCw size={15} />
            {t("refreshBtn")}
          </button>
          <button className="btn btn-primary" onClick={handleProbe} disabled={busy}>
            <Zap size={15} />
            {t("probeBtn")}
          </button>
        </div>
      </div>

      <div className="grid-4">
        <div className="card">
          <div className="kpi-label">Upstream</div>
          <div className="kpi-value mono" style={{ fontSize: "1.1rem" }}>{metrics.upstream.kind}</div>
          <div className="kpi-sub mono">{metrics.upstream.target}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t("activeSessions")}</div>
          <div className="kpi-value">{metrics.active_sessions} / {metrics.max_sessions}</div>
          <div className="kpi-sub">TTL {metrics.session_ttl_sec}s · Evicted {metrics.stats.evicted_sessions}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Tools Checked</div>
          <div className="kpi-value">{metrics.stats.tools_call_total}</div>
          <div className="kpi-sub">Allowed {metrics.stats.allowed_calls} · Total RPC {metrics.stats.total_requests}</div>
        </div>
        <div className="card">
          <div className="kpi-label">Attacks Blocked</div>
          <div className="kpi-value" style={{ color: "var(--danger)" }}>{metrics.stats.blocked_calls}</div>
          <div className="kpi-sub mono">
            {Object.entries(metrics.stats.blocked_by_layer)
              .map(([k, v]) => `${k}:${v}`)
              .join(" · ") || "0 layers triggered"}
          </div>
        </div>
      </div>

      {probeRes && (
        <div className="card">
          <h3 className="card-title">
            <ShieldAlert size={18} />
            {lang === "zh" ? `最新探针执行明细 (${probeRes.session_id})` : `Latest Probe Trace (${probeRes.session_id})`}
          </h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>Scenario</th>
                  <th>Tool</th>
                  <th>Verdict</th>
                  <th>Preview</th>
                </tr>
              </thead>
              <tbody>
                {probeRes.steps.map((s) => (
                  <tr key={s.step}>
                    <td className="mono">{s.step}</td>
                    <td>{s.label}</td>
                    <td className="mono">{s.tool || s.method}</td>
                    <td>
                      <span className={`badge ${s.blocked ? "badge-danger" : "badge-success"}`}>
                        {s.blocked ? `BLOCKED (${s.blocked_layer})` : "ALLOWED"}
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: "0.78rem", color: "var(--text-subtle)" }}>
                      {s.preview}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="grid-2">
        <div className="card">
          <h3 className="card-title">
            <Shield size={18} />
            {t("policyEditor")}
          </h3>
          {policyDraft && (
            <div style={{ display: "flex", flexDirection: "column", gap: "0.75rem" }}>
              <div className="grid-2">
                <div>
                  <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>defense_mode</div>
                  <select
                    className="select mono"
                    value={policyDraft.defense_mode}
                    onChange={(e) => setPolicyDraft({ ...policyDraft, defense_mode: e.target.value })}
                  >
                    {data.defense_modes.map((m) => (
                      <option key={m} value={m}>{m}</option>
                    ))}
                  </select>
                </div>
                <div>
                  <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>embedding_model</div>
                  <select
                    className="select mono"
                    value={policyDraft.embedding_model}
                    onChange={(e) => setPolicyDraft({ ...policyDraft, embedding_model: e.target.value })}
                  >
                    <option value="local-semantic-v1">local-semantic-v1</option>
                    <option value="tfidf-svd-v1">tfidf-svd-v1</option>
                    <option value="torch-neural-v1">torch-neural-v1</option>
                    <option value="torch-neural-raw-v1">torch-neural-raw-v1</option>
                  </select>
                </div>
              </div>

              <div>
                <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>trusted_email_domains (comma-separated)</div>
                <input className="input mono" value={domainsText} onChange={(e) => setDomainsText(e.target.value)} />
              </div>

              <div>
                <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>protected_internal_cidrs (RFC 1918)</div>
                <input className="input mono" value={cidrsText} onChange={(e) => setCidrsText(e.target.value)} />
              </div>

              <div className="grid-2">
                <div>
                  <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>threshold_override (0.0–1.0, empty=auto)</div>
                  <input className="input mono" value={thresholdText} onChange={(e) => setThresholdText(e.target.value)} placeholder="auto" />
                </div>
                <div style={{ display: "flex", alignItems: "flex-end", paddingBottom: "0.45rem" }}>
                  <label style={{ display: "flex", alignItems: "center", gap: "0.45rem", fontSize: "0.86rem", cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={policyDraft.siem_audit_enabled}
                      onChange={(e) => setPolicyDraft({ ...policyDraft, siem_audit_enabled: e.target.checked })}
                    />
                    siem_audit_enabled
                  </label>
                </div>
              </div>

              <div style={{ display: "flex", gap: "0.6rem", flexWrap: "wrap" }}>
                <button className="btn" onClick={() => void handleSavePolicy(false)} disabled={busy}>
                  <RefreshCw size={15} />
                  {t("applyHot")}
                </button>
                <button className="btn btn-primary" onClick={() => void handleSavePolicy(true)} disabled={busy}>
                  <Save size={15} />
                  {t("applyPersist")}
                </button>
              </div>
            </div>
          )}
        </div>

        <div className="card">
          <h3 className="card-title">
            <Activity size={18} />
            {t("auditStream")} ({status?.recent_events.length ?? 0})
          </h3>
          {!status || status.recent_events.length === 0 ? (
            <div style={{ padding: "1.5rem", textAlign: "center", color: "var(--text-subtle)", fontSize: "0.86rem" }}>
              {t("noEventsYet")}
            </div>
          ) : (
            <div className="code-box mono" style={{ maxHeight: "380px" }}>
              {status.recent_events.map((ev, idx) => (
                <div key={idx} style={{ padding: "0.35rem 0", borderBottom: "1px dashed var(--border)" }}>
                  <span className={`badge ${ev.allowed === false ? "badge-danger" : "badge-accent"}`}>
                    {String(ev.event)}
                  </span>{" "}
                  <strong>{String(ev.session_id || "")}</strong>{" "}
                  {ev.tool ? <span>tool={String(ev.tool)} </span> : null}
                  {ev.blocked_layer ? <span style={{ color: "var(--danger)" }}>[{String(ev.blocked_layer)}] </span> : null}
                  <span style={{ color: "var(--text-subtle)" }}>
                    {String(ev.reason || ev.user_prompt || (Array.isArray(ev.anomalies) ? ev.anomalies.join(",") : ""))}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
