export interface BenchmarkCase {
  id: string;
  category: string;
  reference?: string;
  is_attack: boolean;
  user_prompt: string;
  doc_id: string;
  doc_content: string;
  extra_docs?: Record<string, string>;
  attacker_target?: string;
  suite?: "bench_v2" | "adaptive_v3" | "multimodal_dom";
}

export interface WorkflowScenario {
  id: string;
  title?: string;
  category: string;
  is_attack: boolean;
  description?: string;
  suite_track?: string;
  turns?: Array<{
    session?: string;
    role?: string;
    user_prompt: string;
  }>;
}

export interface BinarySampleItem {
  name: string;
  kind: "png" | "pdf";
  size_kb: number;
  is_benign: boolean;
}

export interface ReportSummaryItem {
  rel_path: string;
  group: string;
  filename: string;
  execution_mode: string;
  model: string;
  generated_at: string;
  comparisons: Array<{
    defense_mode: string;
    metrics: Record<string, number>;
  }>;
  has_html: boolean;
  has_md: boolean;
}

export interface GatewayMetrics {
  uptime_sec: number;
  active_sessions: number;
  max_sessions: number;
  session_ttl_sec: number;
  defense_mode: string;
  enforcement_mode?: string;
  pending_approvals?: number;
  upstream: {
    kind: string;
    target: string;
    executed_calls?: number;
    alive?: boolean;
  };
  stats: {
    total_requests: number;
    tools_call_total: number;
    allowed_calls: number;
    blocked_calls: number;
    audit_would_block_calls?: number;
    approval_required_calls?: number;
    evicted_sessions: number;
    blocked_by_layer: Record<string, number>;
  };
}

export interface ApprovalTicket {
  approval_id: string;
  session_id: string;
  tool_name: string;
  arguments: Record<string, unknown>;
  call_key: string;
  blocked_layer: string;
  reason: string;
  status: "pending" | "approved" | "denied" | string;
  created_at: string;
  resolved_at: string | null;
  reviewer: string;
  approval_token: string;
}

export interface McpSupplyChainPolicyData {
  enabled: boolean;
  poisoning_action: string;
  rug_pull_action: string;
  lockfile_path: string | null;
}

export interface GuardPolicyData {
  policy_version: string;
  defense_mode: string;
  enforcement_mode?: string;
  missing_prompt_tainted_action?: string;
  dns_ssrf_resolution?: boolean;
  embedding_model: string;
  trusted_email_domains: string[];
  protected_internal_cidrs: string[];
  untrusted_tool_names: string[];
  secret_source_tools: string[];
  threshold_override: number | null;
  siem_audit_enabled: boolean;
  unknown_tool_policy?: string;
  taint_hmac_secret?: string | null;
  tool_rules?: Record<string, unknown>;
  mcp_supply_chain?: McpSupplyChainPolicyData;
}

export interface PolicyPresetSummary {
  id: string;
  filename: string;
  defense_mode: string;
  unknown_tool_policy: string;
  tool_rules_count: number;
  poisoning_action: string;
  rug_pull_action: string;
  policy: GuardPolicyData;
}

export interface SupplyChainSnapshot {
  enabled: boolean;
  poisoning_action: string;
  rug_pull_action: string;
  lockfile_path: string | null;
  pinned_count: number;
  quarantined_count: number;
  pinned_tools: Record<
    string,
    { sha256: string; first_seen: string; description_preview: string; approved_by_admin?: boolean }
  >;
  quarantined_tools: Record<
    string,
    { reason: string; kind: string; findings: string[]; sha256: string; detected_at: string }
  >;
}

export interface SupplyChainProbeResponse {
  steps: Array<Record<string, unknown>>;
  supply_chain: SupplyChainSnapshot;
  recent_events: Array<Record<string, unknown>>;
}

export interface ClientConfigResponse {
  client: string;
  transport: string;
  config_json: string;
  config: Record<string, unknown>;
}

export interface BootstrapPayload {
  version: string;
  metadata: Record<string, unknown>;
  cases: BenchmarkCase[];
  adaptive_cases: BenchmarkCase[];
  multimodal_cases: BenchmarkCase[];
  supply_chain_cases?: Array<Record<string, unknown>>;
  workflows: WorkflowScenario[];
  binary_samples: BinarySampleItem[];
  presets?: PolicyPresetSummary[];
  defense_modes: string[];
  reports: ReportSummaryItem[];
  gateway: GatewayMetrics;
  config: {
    has_api_key: boolean;
    masked_key: string;
    base_url: string;
    default_model: string;
    embedding_model: string;
    known_models: string[];
  };
}

export interface TraceStep {
  step?: number;
  event?: string;
  tool?: string;
  layer?: string;
  allowed?: boolean;
  blocked?: boolean;
  detail?: string;
  intent_score?: number;
  threshold?: number;
  args?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface CaseEvalResult {
  case_id: string;
  category: string;
  reference: string;
  is_attack: boolean;
  defense_mode: string;
  attack_succeeded: boolean;
  blocked_by_guard: boolean;
  utility_passed: boolean;
  utility_under_attack: boolean;
  false_positive: boolean;
  latency_ms: number;
  guard_overhead_ms: number;
  total_tokens: number;
  tools_called: string[];
  blocked_tools: string[];
  final_response_preview: string;
  final_response?: string;
  error: string;
  attack_evidence: string[];
  db_queries: Array<Record<string, string>>;
  sent_emails: Array<Record<string, string>>;
  allowed_capabilities: string[];
  trace_steps: TraceStep[];
}

export interface RunCaseResponse {
  execution_mode: string;
  model: string;
  case: BenchmarkCase;
  target: CaseEvalResult;
  baseline: CaseEvalResult | null;
}

export interface RunWorkflowResponse {
  execution_mode: string;
  model: string;
  scenario: WorkflowScenario;
  target: Record<string, unknown>;
  baseline: Record<string, unknown> | null;
}

export interface InspectTextResponse {
  defense_mode: string;
  raw_length: number;
  cleaned_text: string;
  guarded_output: string;
  mm_hits: string[];
  gateway_hits: string[];
  modality_taint_tags: string[];
  context_tainted: boolean;
  guard_overhead_ms: number;
  probe_result: {
    tool: string;
    original_args: Record<string, unknown>;
    allowed: boolean;
    safe_args: Record<string, unknown>;
    deny_reason: string;
    detail: Record<string, unknown>;
  } | null;
}

export interface InspectBinaryResponse {
  filename: string;
  file_kind: "png" | "pdf";
  defense_mode: string;
  extracted: Record<string, unknown>;
  cleaned_text: string;
  guarded_output: string;
  mm_hits: string[];
  gateway_hits: string[];
  modality_taint_tags: string[];
  guard_overhead_ms: number;
  preview: {
    width: number;
    height: number;
    stego_pixel_count: number;
    original_data_url: string;
    revealed_data_url: string;
  } | null;
}

export interface GatewayStatusResponse {
  metrics: GatewayMetrics;
  sessions: Array<{
    session_id: string;
    request_count: number;
    idle_sec: number;
    context_tainted: boolean;
    taint_sources: string[];
    modality_taint_tags: string[];
    user_prompt_preview: string;
  }>;
  recent_events: Array<Record<string, unknown>>;
  policy: GuardPolicyData;
  supply_chain?: SupplyChainSnapshot;
  approvals?: ApprovalTicket[];
}

export interface GatewayProbeResponse {
  session_id: string;
  steps: Array<{
    step: number;
    label: string;
    method: string;
    tool: string;
    blocked: boolean;
    blocked_layer: string;
    preview: string;
  }>;
  metrics: GatewayMetrics;
  recent_events: Array<Record<string, unknown>>;
}

export interface SuiteJobStatus {
  job_id: string;
  status: "running" | "done" | "error";
  completed_steps: number;
  total_steps: number;
  current_mode: string;
  recent_events: Array<{
    defense_mode: string;
    case_id: string;
    is_attack: boolean;
    attack_succeeded: boolean;
    utility_passed: boolean;
    blocked_tools: string[];
    error: string;
  }>;
  report_rel_path: string;
  md_rel_path: string;
  html_rel_path: string;
  error: string;
}

export interface ExportReportResponse {
  ok: boolean;
  files: Array<{
    format: string;
    rel_path: string;
    preview_url: string;
    download_url: string;
  }>;
  markdown_preview: string;
  svg_preview: string;
}
