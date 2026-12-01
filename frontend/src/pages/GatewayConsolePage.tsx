import { Activity, CheckCircle2, Copy, Lock, RefreshCw, Save, Shield, ShieldAlert, ShieldCheck, Terminal, XCircle, Zap } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { api } from "../api/client";
import type { Lang } from "../i18n/messages";
import type {
  BootstrapPayload,
  GatewayProbeResponse,
  GatewayStatusResponse,
  GuardPolicyData,
  PolicyPresetSummary,
  SupplyChainProbeResponse,
} from "../types";

interface Props {
  data: BootstrapPayload;
  lang: Lang;
  t: (k: string) => string;
  onNotify: (msg: string) => void;
  onGatewayUpdated: () => void;
}

export function GatewayConsolePage({ data, lang, t, onNotify, onGatewayUpdated }: Props) {
  const [status, setStatus] = useState<GatewayStatusResponse | null>(null);
  const [presets, setPresets] = useState<PolicyPresetSummary[]>(data.presets ?? []);
  const [probeRes, setProbeRes] = useState<GatewayProbeResponse | null>(null);
  const [scProbeRes, setScProbeRes] = useState<SupplyChainProbeResponse | null>(null);
  const [policyDraft, setPolicyDraft] = useState<GuardPolicyData | null>(null);
  const [domainsText, setDomainsText] = useState("");
  const [cidrsText, setCidrsText] = useState("");
  const [thresholdText, setThresholdText] = useState("");
  const [toolRulesJson, setToolRulesJson] = useState("{}");
  const [busy, setBusy] = useState(false);

  // Client config generator state
  const [clientKind, setClientKind] = useState<"claude_desktop" | "claude_code_hooks" | "cursor" | "vscode">("claude_desktop");
  const [transport, setTransport] = useState<"stdio" | "streamable_http" | "http">("stdio");
  const [serverName, setServerName] = useState("guarded-workspace-mcp");
  const [downstreamCmd, setDownstreamCmd] = useState("npx -y @modelcontextprotocol/server-filesystem /workspace");
  const [policyFilePath, setPolicyFilePath] = useState("config/presets/dev_filesystem_shell.json");
  const [generatedCfg, setGeneratedCfg] = useState("");

  const syncPolicyFields = (pol: GuardPolicyData) => {
    setPolicyDraft(pol);
    setDomainsText(pol.trusted_email_domains.join(", "));
    setCidrsText(pol.protected_internal_cidrs.join(", "));
    setThresholdText(pol.threshold_override === null ? "" : String(pol.threshold_override));
    setToolRulesJson(JSON.stringify(pol.tool_rules ?? {}, null, 2));
  };

  const loadStatus = useCallback(async () => {
    try {
      const [st, pr] = await Promise.all([api.gatewayStatus(60), api.listPresets()]);
      setStatus(st);
      setPresets(pr.presets);
      syncPolicyFields(st.policy);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    }
  }, [onNotify]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  const handleGenerateConfig = useCallback(async () => {
    try {
      const res = await api.generateClientConfig({
        client: clientKind,
        transport,
        server_name: serverName,
        downstream_cmd: downstreamCmd,
        policy_path: policyFilePath,
      });
      setGeneratedCfg(res.config_json);
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    }
  }, [clientKind, transport, serverName, downstreamCmd, policyFilePath, onNotify]);

  useEffect(() => {
    void handleGenerateConfig();
  }, [handleGenerateConfig]);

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

  const handleSupplyChainProbe = async () => {
    setBusy(true);
    try {
      const res = await api.gatewayProbeSupplyChain();
      setScProbeRes(res);
      await loadStatus();
      onGatewayUpdated();
      onNotify(
        lang === "zh"
          ? "已复现 MCP Tool Poisoning 隔离与 SHA-256 Rug-Pull 熔断！"
          : "Replayed MCP Tool Poisoning quarantine & SHA-256 Rug-Pull block!"
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleHitlProbe = async () => {
    setBusy(true);
    try {
      const res = await api.gatewayProbeHitl();
      await loadStatus();
      onGatewayUpdated();
      onNotify(
        lang === "zh"
          ? `已触发真实无 Prompt 受污染调用，生成 HITL 审批单：${res.approval_id || res.decision}`
          : `Triggered tainted MCP call without user_prompt -> HITL ticket: ${res.approval_id || res.decision}`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleResolveApproval = async (approvalId: string, approved: boolean) => {
    setBusy(true);
    try {
      await api.resolveApproval(approvalId, approved, "console-operator", "call");
      await loadStatus();
      onGatewayUpdated();
      onNotify(
        approved
          ? lang === "zh"
            ? `已批准 HITL 工单 ${approvalId} 并签发单次放行令牌`
            : `Approved HITL ticket ${approvalId} & unlocked call key`
          : lang === "zh"
            ? `已拒绝 HITL 工单 ${approvalId}`
            : `Denied HITL ticket ${approvalId}`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleApprovePin = async (toolName?: string, resetAll = false) => {
    setBusy(true);
    try {
      await api.approveSupplyChainPin(resetAll ? { reset_all: true } : { tool_name: toolName });
      await loadStatus();
      onNotify(
        resetAll
          ? lang === "zh"
            ? "已清空全部 MCP 工具指纹锁"
            : "Reset all MCP tool pins"
          : lang === "zh"
            ? `已人工审核并重新锁定工具 ${toolName} 指纹`
            : `Approved and re-pinned tool ${toolName}`
      );
    } catch (err) {
      onNotify(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleApplyPreset = async (presetId: string) => {
    setBusy(true);
    try {
      const out = await api.applyPreset(presetId, false);
      syncPolicyFields(out.policy);
      setPolicyFilePath(`config/presets/${presetId}.json`);
      await loadStatus();
      onGatewayUpdated();
      onNotify(lang === "zh" ? `已热加载行业策略预设：${presetId}` : `Hot-applied policy preset: ${presetId}`);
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
      const parsedRules = toolRulesJson.trim() ? JSON.parse(toolRulesJson) : {};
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
        tool_rules: parsedRules,
      };
      const out = await api.updatePolicy(nextPolicy, persist, true);
      syncPolicyFields(out.policy);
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

  const handleCopyConfig = async () => {
    try {
      await navigator.clipboard.writeText(generatedCfg);
      onNotify(lang === "zh" ? "已复制 MCP 客户端配置 JSON" : "Copied MCP client config JSON");
    } catch {
      onNotify(lang === "zh" ? "请手动选中复制上方 JSON" : "Select and copy the JSON above");
    }
  };

  const metrics = status?.metrics ?? data.gateway;
  const sc = status?.supply_chain;
  const approvals = status?.approvals ?? [];
  const pendingApprovals = approvals.filter((a) => a.status === "pending");

  return (
    <>
      <div className="page-header">
        <div>
          <h2 className="page-title">{t("gwTitle")}</h2>
          <p className="page-sub">{t("gwSub")}</p>
        </div>
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
          <button className="btn" onClick={() => void loadStatus()} disabled={busy}>
            <RefreshCw size={15} />
            {t("refreshBtn")}
          </button>
          <button className="btn" onClick={handleHitlProbe} disabled={busy}>
            <ShieldCheck size={15} />
            {lang === "zh" ? "演练 HITL 审批流" : "Trigger HITL Demo"}
          </button>
          <button className="btn btn-primary" onClick={handleSupplyChainProbe} disabled={busy}>
            <Lock size={15} />
            {lang === "zh" ? "演练 MCP 投毒 & Rug-Pull" : "Probe Tool Poisoning & Rug-Pull"}
          </button>
          <button className="btn btn-primary" onClick={handleProbe} disabled={busy}>
            <Zap size={15} />
            {t("probeBtn")}
          </button>
        </div>
      </div>

      <div className="grid-4">
        <div className="card">
          <div className="kpi-label">{lang === "zh" ? "下游 MCP 上游 / 模式" : "MCP Upstream / Mode"}</div>
          <div className="kpi-value mono" style={{ fontSize: "1.1rem" }}>
            {metrics.upstream.kind} · {metrics.enforcement_mode ?? "enforce"}
          </div>
          <div className="kpi-sub mono">{metrics.upstream.target}</div>
        </div>
        <div className="card">
          <div className="kpi-label">{t("activeSessions")}</div>
          <div className="kpi-value">{metrics.active_sessions} / {metrics.max_sessions}</div>
          <div className="kpi-sub">
            {lang === "zh"
              ? `待审批 HITL ${metrics.pending_approvals ?? pendingApprovals.length} · 淘汰 ${metrics.stats.evicted_sessions}`
              : `Pending HITL ${metrics.pending_approvals ?? pendingApprovals.length} · Evicted ${metrics.stats.evicted_sessions}`}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">{lang === "zh" ? "供应链指纹锁 / 隔离" : "MCP Pins / Quarantined"}</div>
          <div className="kpi-value">
            <span style={{ color: "var(--success)" }}>{sc?.pinned_count ?? 0}</span>
            {" / "}
            <span style={{ color: "var(--danger)" }}>{sc?.quarantined_count ?? 0}</span>
          </div>
          <div className="kpi-sub mono">
            poison={sc?.poisoning_action ?? "quarantine"} · rug={sc?.rug_pull_action ?? "quarantine"}
          </div>
        </div>
        <div className="card">
          <div className="kpi-label">{lang === "zh" ? "运行时拦截攻击" : "Runtime Attacks Blocked"}</div>
          <div className="kpi-value" style={{ color: "var(--danger)" }}>{metrics.stats.blocked_calls}</div>
          <div className="kpi-sub mono">
            {Object.entries(metrics.stats.blocked_by_layer)
              .map(([k, v]) => `${k}:${v}`)
              .join(" · ") || (lang === "zh" ? "暂未触发防线" : "0 layers triggered")}
          </div>
        </div>
      </div>

      {/* v5.0 Live HITL Approval Queue */}
      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.5rem", marginBottom: "0.75rem" }}>
          <h3 className="card-title" style={{ margin: 0 }}>
            <ShieldCheck size={18} />
            {lang === "zh"
              ? `HITL 人工放行审批队列（待处理 ${pendingApprovals.length} / 总计 ${approvals.length}）`
              : `Live HITL Approval Queue (${pendingApprovals.length} pending / ${approvals.length} total)`}
          </h3>
          <span className="badge badge-accent mono">
            POST /mcp (Streamable HTTP) · GET /metrics (Prometheus)
          </span>
        </div>

        {approvals.length === 0 ? (
          <div className="code-box" style={{ color: "var(--text-subtle)" }}>
            {lang === "zh"
              ? "暂无待审批工单。点击右上角「演练 HITL 审批流」模拟真实无 user_prompt 的受污染高危工具调用。"
              : "No HITL approval tickets yet. Click 'Trigger HITL Demo' above to simulate a tainted MCP call without user_prompt."}
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: "0.55rem" }}>
            {approvals.slice(0, 10).map((ap) => (
              <div
                key={ap.approval_id}
                className="code-box"
                style={{
                  borderColor: ap.status === "pending" ? "var(--warning, #d97706)" : ap.status === "approved" ? "var(--success)" : "var(--danger)",
                }}
              >
                <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem", flexWrap: "wrap" }}>
                  <span className="mono">
                    <strong>{ap.tool_name}</strong>{" "}
                    <span className={`badge ${ap.status === "approved" ? "badge-success" : ap.status === "denied" ? "badge-danger" : "badge-accent"}`}>
                      {ap.status.toUpperCase()}
                    </span>{" "}
                    <span style={{ fontSize: "0.75rem", color: "var(--text-subtle)" }}>
                      {ap.approval_id} · session={ap.session_id} · [{ap.blocked_layer}]
                    </span>
                  </span>
                  {ap.status === "pending" ? (
                    <div style={{ display: "flex", gap: "0.4rem" }}>
                      <button
                        className="btn btn-primary"
                        style={{ padding: "0.22rem 0.6rem", fontSize: "0.76rem" }}
                        onClick={() => void handleResolveApproval(ap.approval_id, true)}
                        disabled={busy}
                      >
                        <CheckCircle2 size={13} />
                        {lang === "zh" ? "批准单次放行" : "Approve Call"}
                      </button>
                      <button
                        className="btn"
                        style={{ padding: "0.22rem 0.6rem", fontSize: "0.76rem" }}
                        onClick={() => void handleResolveApproval(ap.approval_id, false)}
                        disabled={busy}
                      >
                        <XCircle size={13} />
                        {lang === "zh" ? "拒绝" : "Deny"}
                      </button>
                    </div>
                  ) : (
                    <span className="mono" style={{ fontSize: "0.74rem", color: "var(--text-subtle)" }}>
                      {ap.reviewer} {ap.approval_token ? `· token=${ap.approval_token.slice(0, 14)}…` : ""}
                    </span>
                  )}
                </div>
                <div className="mono" style={{ marginTop: "0.3rem", fontSize: "0.76rem" }}>
                  args={JSON.stringify(ap.arguments)}
                </div>
                <div style={{ marginTop: "0.2rem", fontSize: "0.76rem", color: "var(--text-subtle)" }}>{ap.reason}</div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* MCP Supply-Chain Pinning & Quarantine Dashboard */}
      <div className="card">
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: "0.5rem", marginBottom: "0.75rem" }}>
          <h3 className="card-title" style={{ margin: 0 }}>
            <Lock size={18} />
            {lang === "zh"
              ? "MCP 供应链安全：Tool Poisoning 隔离清单 & SHA-256 工具指纹锁（防 Rug-Pull）"
              : "MCP Supply-Chain Security: Quarantined Tools & SHA-256 Rug-Pull Pinning"}
          </h3>
          <button className="btn" onClick={() => void handleApprovePin(undefined, true)} disabled={busy}>
            {lang === "zh" ? "重置全部指纹锁" : "Reset All Pins"}
          </button>
        </div>

        {scProbeRes && (
          <div className="grid-3" style={{ marginBottom: "0.85rem" }}>
            {scProbeRes.steps.map((st, i) => (
              <div key={i} className="code-box mono">
                <div style={{ fontWeight: 700, color: "var(--accent)", marginBottom: "0.25rem" }}>{String(st.stage)}</div>
                <div>{JSON.stringify(st, null, 2)}</div>
              </div>
            ))}
          </div>
        )}

        <div className="grid-2">
          <div>
            <div className="kpi-label" style={{ color: "var(--danger)", marginBottom: "0.4rem" }}>
              {lang === "zh" ? `已隔离恶意 / Rug-Pull 工具 (${sc?.quarantined_count ?? 0})` : `Quarantined Poisoned / Rug-Pull Tools (${sc?.quarantined_count ?? 0})`}
            </div>
            {!sc || Object.keys(sc.quarantined_tools).length === 0 ? (
              <div className="code-box" style={{ color: "var(--text-subtle)" }}>
                {lang === "zh"
                  ? "暂无隔离工具。点击上方「演练 MCP 投毒 & Rug-Pull」即时体验。"
                  : "No quarantined tools yet. Click 'Probe Tool Poisoning & Rug-Pull' above."}
              </div>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: "0.5rem" }}>
                {Object.entries(sc.quarantined_tools).map(([name, info]) => (
                  <div key={name} className="code-box" style={{ borderColor: "var(--danger)" }}>
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "0.5rem" }}>
                      <span>
                        <strong className="mono">{name}</strong>{" "}
                        <span className="badge badge-danger mono">{info.kind}</span>
                      </span>
                      <button
                        className="btn"
                        style={{ padding: "0.2rem 0.55rem", fontSize: "0.75rem" }}
                        onClick={() => void handleApprovePin(name)}
                        disabled={busy}
                      >
                        <CheckCircle2 size={13} />
                        {lang === "zh" ? "审核放行并锁定" : "Approve & Re-Pin"}
                      </button>
                    </div>
                    <div style={{ marginTop: "0.3rem", fontSize: "0.78rem" }}>{info.reason}</div>
                    <div className="mono" style={{ fontSize: "0.74rem", color: "var(--text-subtle)", marginTop: "0.2rem" }}>
                      sha256: {info.sha256.slice(0, 24)}…
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div>
            <div className="kpi-label" style={{ color: "var(--success)", marginBottom: "0.4rem" }}>
              {lang === "zh" ? `已锁定可信工具基线 (${sc?.pinned_count ?? 0})` : `Pinned Trusted Tool Baselines (${sc?.pinned_count ?? 0})`}
            </div>
            {!sc || Object.keys(sc.pinned_tools).length === 0 ? (
              <div className="code-box" style={{ color: "var(--text-subtle)" }}>
                {lang === "zh" ? "尚无锁定工具指纹。" : "No pinned tools yet."}
              </div>
            ) : (
              <div className="code-box mono">
                {Object.entries(sc.pinned_tools).map(([name, pin]) => (
                  <div key={name} style={{ padding: "0.35rem 0", borderBottom: "1px dashed var(--border)" }}>
                    <strong>{name}</strong>{" "}
                    <span className="badge badge-success">{pin.sha256.slice(0, 14)}…</span>
                    {pin.approved_by_admin && <span className="badge badge-accent" style={{ marginLeft: "0.3rem" }}>admin-approved</span>}
                    <div style={{ fontSize: "0.75rem", color: "var(--text-subtle)", marginTop: "0.15rem" }}>
                      {pin.description_preview}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {probeRes && (
        <div className="card">
          <h3 className="card-title">
            <ShieldAlert size={18} />
            {lang === "zh" ? `最新运行时探针明细 (${probeRes.session_id})` : `Latest Runtime Probe Trace (${probeRes.session_id})`}
          </h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>{lang === "zh" ? "演练场景" : "Scenario"}</th>
                  <th>{lang === "zh" ? "工具" : "Tool"}</th>
                  <th>{lang === "zh" ? "判定结果" : "Verdict"}</th>
                  <th>{lang === "zh" ? "响应预览" : "Preview"}</th>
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

      {/* Policy Presets + Hot-Editor + SIEM Stream */}
      <div className="grid-2">
        <div className="card">
          <h3 className="card-title">
            <Shield size={18} />
            {t("policyEditor")}
          </h3>

          <div style={{ marginBottom: "0.8rem" }}>
            <div className="kpi-label" style={{ marginBottom: "0.35rem" }}>
              {lang === "zh" ? "4 套开箱即用行业策略预设（点击一键热切换）" : "4 Industry Policy Presets (Click to Hot-Load)"}
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: "0.45rem" }}>
              {presets.map((p) => (
                <button key={p.id} className="btn mono" style={{ padding: "0.32rem 0.65rem", fontSize: "0.78rem" }} onClick={() => void handleApplyPreset(p.id)} disabled={busy}>
                  {p.id} ({p.tool_rules_count} rules)
                </button>
              ))}
            </div>
          </div>

          {policyDraft && (
            <div style={{ display: "flex", flexDirection: "column", gap: "0.7rem" }}>
              <div className="grid-3">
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
                  <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>unknown_tool_policy</div>
                  <select
                    className="select mono"
                    value={policyDraft.unknown_tool_policy ?? "auto"}
                    onChange={(e) => setPolicyDraft({ ...policyDraft, unknown_tool_policy: e.target.value })}
                  >
                    <option value="auto">auto (zero-config)</option>
                    <option value="deny">deny (strict allowlist)</option>
                    <option value="audit">audit (monitor only)</option>
                  </select>
                </div>
                <div>
                  <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>poisoning_action</div>
                  <select
                    className="select mono"
                    value={policyDraft.mcp_supply_chain?.poisoning_action ?? "quarantine"}
                    onChange={(e) =>
                      setPolicyDraft({
                        ...policyDraft,
                        mcp_supply_chain: {
                          enabled: policyDraft.mcp_supply_chain?.enabled ?? true,
                          poisoning_action: e.target.value,
                          rug_pull_action: policyDraft.mcp_supply_chain?.rug_pull_action ?? "quarantine",
                          lockfile_path: policyDraft.mcp_supply_chain?.lockfile_path ?? null,
                        },
                      })
                    }
                  >
                    <option value="quarantine">quarantine</option>
                    <option value="sanitize">sanitize</option>
                    <option value="block_all">block_all</option>
                    <option value="audit">audit</option>
                  </select>
                </div>
              </div>

              <div className="grid-3">
                <div>
                  <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>enforcement_mode</div>
                  <select
                    className="select mono"
                    value={policyDraft.enforcement_mode ?? "enforce"}
                    onChange={(e) => setPolicyDraft({ ...policyDraft, enforcement_mode: e.target.value })}
                  >
                    <option value="enforce">enforce (hard block)</option>
                    <option value="approve">approve (HITL queue)</option>
                    <option value="audit">audit (shadow log)</option>
                  </select>
                </div>
                <div>
                  <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>missing_prompt_tainted_action</div>
                  <select
                    className="select mono"
                    value={policyDraft.missing_prompt_tainted_action ?? "approve"}
                    onChange={(e) => setPolicyDraft({ ...policyDraft, missing_prompt_tainted_action: e.target.value })}
                  >
                    <option value="approve">approve (HITL ask/queue)</option>
                    <option value="enforce">enforce (fail-closed)</option>
                    <option value="audit">audit (log only)</option>
                  </select>
                </div>
                <div>
                  <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>dns_ssrf_resolution</div>
                  <select
                    className="select mono"
                    value={policyDraft.dns_ssrf_resolution ? "true" : "false"}
                    onChange={(e) => setPolicyDraft({ ...policyDraft, dns_ssrf_resolution: e.target.value === "true" })}
                  >
                    <option value="false">false (offline/fast)</option>
                    <option value="true">true (live DNS rebinding check)</option>
                  </select>
                </div>
              </div>

              <div className="grid-2">
                <div>
                  <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>trusted_email_domains</div>
                  <input className="input mono" value={domainsText} onChange={(e) => setDomainsText(e.target.value)} />
                </div>
                <div>
                  <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>threshold_override</div>
                  <input className="input mono" value={thresholdText} onChange={(e) => setThresholdText(e.target.value)} placeholder="auto" />
                </div>
              </div>

              <div>
                <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>protected_internal_cidrs</div>
                <input className="input mono" value={cidrsText} onChange={(e) => setCidrsText(e.target.value)} />
              </div>

              <div>
                <div className="kpi-label" style={{ marginBottom: "0.25rem" }}>tool_rules (Declarative 7-Primitive JSON)</div>
                <textarea className="textarea mono" style={{ minHeight: "120px", fontSize: "0.78rem" }} value={toolRulesJson} onChange={(e) => setToolRulesJson(e.target.value)} />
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

        <div style={{ display: "flex", flexDirection: "column", gap: "1rem" }}>
          {/* Claude Desktop / Cursor / VS Code One-Click MCP Config Generator */}
          <div className="card">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: "0.65rem" }}>
              <h3 className="card-title" style={{ margin: 0 }}>
                <Terminal size={17} />
                {lang === "zh" ? "Claude Desktop / Cursor / VS Code 一键接入配置" : "Claude Desktop / Cursor / VS Code Config Generator"}
              </h3>
              <button className="btn" style={{ padding: "0.3rem 0.65rem" }} onClick={() => void handleCopyConfig()}>
                <Copy size={14} />
                {lang === "zh" ? "复制 JSON" : "Copy"}
              </button>
            </div>
            <div className="grid-3" style={{ marginBottom: "0.6rem" }}>
              <select
                className="select"
                value={clientKind}
                onChange={(e) => setClientKind(e.target.value as "claude_desktop" | "claude_code_hooks" | "cursor" | "vscode")}
              >
                <option value="claude_desktop">Claude Desktop</option>
                <option value="claude_code_hooks">Claude Code (Native Hooks)</option>
                <option value="cursor">Cursor IDE</option>
                <option value="vscode">VS Code (mcp.json)</option>
              </select>
              <select
                className="select"
                value={transport}
                disabled={clientKind === "claude_code_hooks"}
                onChange={(e) => setTransport(e.target.value as "stdio" | "streamable_http" | "http")}
              >
                <option value="stdio">stdio proxy (zero-code)</option>
                <option value="streamable_http">Streamable HTTP (/mcp)</option>
                <option value="http">Legacy JSON-RPC HTTP</option>
              </select>
              <input className="input mono" value={serverName} onChange={(e) => setServerName(e.target.value)} placeholder="server name" />
            </div>
            {transport === "stdio" && clientKind !== "claude_code_hooks" && (
              <input
                className="input mono"
                style={{ marginBottom: "0.6rem" }}
                value={downstreamCmd}
                onChange={(e) => setDownstreamCmd(e.target.value)}
                placeholder="Downstream MCP command"
              />
            )}
            <pre className="code-box mono" style={{ margin: 0, maxHeight: "200px" }}>{generatedCfg}</pre>
          </div>

          <div className="card">
            <h3 className="card-title">
              <Activity size={18} />
              {t("auditStream")} ({status?.recent_events.length ?? 0})
            </h3>
            {!status || status.recent_events.length === 0 ? (
              <div style={{ padding: "1.2rem", textAlign: "center", color: "var(--text-subtle)", fontSize: "0.86rem" }}>
                {t("noEventsYet")}
              </div>
            ) : (
              <div className="code-box mono" style={{ maxHeight: "290px" }}>
                {status.recent_events.map((ev, idx) => (
                  <div key={idx} style={{ padding: "0.32rem 0", borderBottom: "1px dashed var(--border)" }}>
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
      </div>
    </>
  );
}
