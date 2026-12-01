import type {
  ApprovalTicket,
  BootstrapPayload,
  ClientConfigResponse,
  ExportReportResponse,
  GatewayProbeResponse,
  GatewayStatusResponse,
  GuardPolicyData,
  InspectBinaryResponse,
  InspectTextResponse,
  PolicyPresetSummary,
  RunCaseResponse,
  RunWorkflowResponse,
  SuiteJobStatus,
  SupplyChainProbeResponse,
  SupplyChainSnapshot,
} from "../types";

const API_KEY_STORAGE = "ipi_guard_operator_api_key";

export function getOperatorApiKey(): string {
  try {
    return window.sessionStorage.getItem(API_KEY_STORAGE) || "";
  } catch {
    return "";
  }
}

export function setOperatorApiKey(key: string): void {
  try {
    if (key.trim()) {
      window.sessionStorage.setItem(API_KEY_STORAGE, key.trim());
    } else {
      window.sessionStorage.removeItem(API_KEY_STORAGE);
    }
  } catch {
    // ignore storage errors in restricted contexts
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const apiKey = getOperatorApiKey();
  const headers = new Headers(init?.headers ?? {});
  if (apiKey && !headers.has("X-API-Key")) {
    headers.set("X-API-Key", apiKey);
  }
  const res = await fetch(url, { ...init, headers });
  const text = await res.text();
  let data: unknown = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(`HTTP ${res.status}: ${text.slice(0, 200)}`);
  }
  if (res.status === 401) {
    window.dispatchEvent(new CustomEvent("ipi-guard-auth-required"));
  }
  if (!res.ok) {
    const errObj = data as { detail?: string; error?: string };
    throw new Error(errObj.detail || errObj.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  bootstrap: () => requestJson<BootstrapPayload>("/api/bootstrap"),

  runCase: (payload: Record<string, unknown>) =>
    requestJson<RunCaseResponse>("/api/run_case", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  runWorkflow: (payload: Record<string, unknown>) =>
    requestJson<RunWorkflowResponse>("/api/run_workflow", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  inspectText: (payload: Record<string, unknown>) =>
    requestJson<InspectTextResponse>("/api/sandbox/inspect-text", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  inspectSample: (sample_name: string, defense_mode: string) =>
    requestJson<InspectBinaryResponse>("/api/sandbox/inspect-sample", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ sample_name, defense_mode }),
    }),

  inspectFile: (file: File, defense_mode: string) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("defense_mode", defense_mode);
    return requestJson<InspectBinaryResponse>("/api/sandbox/inspect-file", {
      method: "POST",
      body: fd,
    });
  },

  gatewayStatus: (limit = 60) => requestJson<GatewayStatusResponse>(`/api/gateway/status?limit=${limit}`),

  gatewayProbe: () =>
    requestJson<GatewayProbeResponse>("/api/gateway/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),

  gatewayProbeSupplyChain: () =>
    requestJson<SupplyChainProbeResponse>("/api/gateway/probe-supply-chain", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    }),

  gatewayProbeHitl: () =>
    requestJson<{ session_id: string; decision: string; approval_id: string; approvals: ApprovalTicket[] }>(
      "/api/gateway/probe-hitl",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      }
    ),

  resolveApproval: (approval_id: string, approved: boolean, reviewer = "console-admin", scope: "call" | "tool" = "call") =>
    requestJson<{ status: string; approval: ApprovalTicket }>(`/api/gateway/approvals/${encodeURIComponent(approval_id)}/resolve`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ approved, reviewer, scope }),
    }),

  approveSupplyChainPin: (payload: { tool_name?: string; reset_all?: boolean }) =>
    requestJson<{ ok: boolean; supply_chain: SupplyChainSnapshot }>("/api/gateway/supply-chain/approve", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  listPresets: () => requestJson<{ presets: PolicyPresetSummary[] }>("/api/presets"),

  applyPreset: (preset_id: string, persist = false) =>
    requestJson<{ ok: boolean; policy: GuardPolicyData; saved_to: string }>("/api/presets/apply", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ preset_id, persist }),
    }),

  generateClientConfig: (payload: Record<string, unknown>) =>
    requestJson<ClientConfigResponse>("/api/gateway/client-config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  updatePolicy: (policy: GuardPolicyData, persist: boolean, reset_active_sessions: boolean) =>
    requestJson<{ ok: boolean; saved_to: string; policy: GuardPolicyData; cleared_sessions: number }>("/api/policy", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ policy, persist, reset_active_sessions }),
    }),

  startSuite: (payload: Record<string, unknown>) =>
    requestJson<{ job_id: string }>("/api/run_suite", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),

  jobStatus: (id: string) => requestJson<SuiteJobStatus>(`/api/job_status?id=${encodeURIComponent(id)}`),

  exportReport: (report_paths: string[], title: string) =>
    requestJson<ExportReportResponse>("/api/export_report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ report_paths, title }),
    }),
};
