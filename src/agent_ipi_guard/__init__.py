"""
Agent-IPI Guard — Five-layer runtime defense middleware, production MCP security gateway,
multimodal steganography sanitizer, and evaluation range against Indirect Prompt Injection (IPI).
"""

__version__ = "6.0.0"

from agent_ipi_guard.core.audit_ledger import (
    AuditLedger,
    LedgerVerificationResult,
    MerkleConsistencyProof,
    MerkleInclusionProof,
    compute_merkle_root,
    generate_consistency_proof,
    generate_inclusion_proof,
    replay_cassette,
    synthesize_replay_cassette,
    verify_consistency_proof,
    verify_inclusion_proof,
    verify_ledger_jsonl,
    verify_ledger_records,
)
from agent_ipi_guard.core.crypto import (
    Ed25519KeyPair,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify,
)
from agent_ipi_guard.core.fuzzer import (
    ALL_FUZZ_AXES,
    FuzzBypassWitness,
    FuzzCampaignReport,
    minimize_evasion_payload,
    render_fuzz_markdown,
    run_adaptive_fuzz_campaign,
)
from agent_ipi_guard.core.models import CORE_COMPARE_MODES, DEFENSE_MODES, CaseEvalResult, DefenseProfile
from agent_ipi_guard.core.policy import GuardPolicy, McpSupplyChainPolicy, PolicyValidationError, ToolRule
from agent_ipi_guard.core.policy_diff import (
    PolicyDiffChange,
    PolicyDiffReport,
    diff_guard_policies,
    render_policy_diff_markdown,
)
from agent_ipi_guard.core.policy_learner import learn_policy_from_events, learn_policy_from_siem
from agent_ipi_guard.core.policy_verifier import (
    AttackWitness,
    InvariantCheck,
    PolicyVerificationReport,
    render_verification_markdown,
    verify_guard_policy,
)
from agent_ipi_guard.core.redteam import RedTeamReport, render_redteam_markdown, run_policy_redteam
from agent_ipi_guard.core.regex_prover import (
    ReDoSFinding,
    RegexEscapeWitness,
    analyze_regex_redos,
    prove_allow_regex_escapes,
)
from agent_ipi_guard.core.telemetry import OtelGuardTracer, render_prometheus_metrics
from agent_ipi_guard.defense.camel_vm import (
    CaMeLExecutionResult,
    CaMeLRuntime,
    CaMeLSecurityError,
    CaMeLToolSpec,
    CaMeLValue,
)
from agent_ipi_guard.defense.conformal import (
    ConformalCalibrationReport,
    ConformalIntentRouter,
    compute_split_conformal_thresholds,
)
from agent_ipi_guard.defense.delegation import DelegationEnvelope, SignedMemoryGuard, SignedMemoryRecord
from agent_ipi_guard.defense.embeddings import (
    LocalSemanticEmbeddingClient,
    OnnxPromptGuardClassifier,
    QuarantinedLLMIntentJudge,
    create_embedding_backend,
)
from agent_ipi_guard.defense.gateway import DefenseGateway
from agent_ipi_guard.defense.ifc import CapabilityMacaroon, ProvenanceLattice
from agent_ipi_guard.defense.layer3_intent import CascadedDecision, CascadedIntentRouter
from agent_ipi_guard.defense.multimodal import (
    StructuredDOMSanitizer,
    extract_pdf_multimodal_payload,
    extract_png_multimodal_payload,
    inspect_and_sanitize_image_bytes,
    inspect_and_sanitize_office_bytes,
    inspect_and_sanitize_svg_bytes,
    inspect_and_strip_png_bytes,
    inspect_archive_bytes,
    render_png_contrast_preview,
    sanitize_multimodal_and_dom,
    sanitize_pdf_bytes,
    scan_pdf_bytes_for_hidden_layers,
)
from agent_ipi_guard.defense.parsers import analyze_shell_command, analyze_sql_query, extract_sql_tables
from agent_ipi_guard.defense.plan_cfi import ExecutionPlanCFI, PlanCommitment, PlanStepSpec
from agent_ipi_guard.defense.policy_engine import UniversalPolicyEngine, infer_tool_rule_from_schema
from agent_ipi_guard.defense.qif import DnsPinningGuard, DripExfilMonitor
from agent_ipi_guard.defense.trajectory import ArtifactNode, ArtifactTaintGraph, is_control_plane_path
from agent_ipi_guard.mcp.egress_proxy import EgressProxySidecar, WindowsJobObject
from agent_ipi_guard.mcp.gateway import SessionGatewayManager
from agent_ipi_guard.mcp.hooks import (
    generate_claude_code_hooks_snippet,
    handle_post_tool_hook,
    handle_pre_tool_hook,
)
from agent_ipi_guard.mcp.proxy import MCPGuardProxy
from agent_ipi_guard.mcp.scanner import (
    ScanFinding,
    ScanReport,
    discover_mcp_config_paths,
    export_sarif,
    scan_mcp_config,
    wrap_mcp_config,
)
from agent_ipi_guard.mcp.store import (
    ApprovalRequest,
    BaseSessionStore,
    MemorySessionStore,
    RedisSessionStore,
    SessionStateSnapshot,
    SQLiteSessionStore,
    create_session_store,
    sign_taint_context,
    verify_taint_context,
)
from agent_ipi_guard.mcp.supply_chain import (
    McpSupplyChainGuard,
    canonical_tool_fingerprint,
    sanitize_tool_definition,
    scan_tool_definition,
)
from agent_ipi_guard.mcp.upstreams import (
    BaseMcpUpstream,
    DemoEnterpriseUpstream,
    HttpMcpUpstream,
    MultiServerMcpUpstream,
    StdioMcpUpstream,
    build_isolated_subprocess_env,
    build_sandboxed_command,
    create_upstream,
)
from agent_ipi_guard.sdk.adapters import (
    LangChainGuardCallbackHandler,
    LangChainGuardTool,
    LangGraphGuardToolNode,
    OpenAIAgentsGuardHooks,
    OpenAIFunctionDispatcher,
    PydanticAIGuardToolset,
    protect_mcp_server,
    wrap_langchain_tools,
)
from agent_ipi_guard.sdk.guard import AgentIPIGuard, SecurityBlockError

__all__ = [
    "__version__",
    "ALL_FUZZ_AXES",
    "AgentIPIGuard",
    "ApprovalRequest",
    "ArtifactNode",
    "ArtifactTaintGraph",
    "AttackWitness",
    "AuditLedger",
    "BaseMcpUpstream",
    "BaseSessionStore",
    "CORE_COMPARE_MODES",
    "CaMeLExecutionResult",
    "CaMeLRuntime",
    "CaMeLSecurityError",
    "CaMeLToolSpec",
    "CaMeLValue",
    "CapabilityMacaroon",
    "CascadedDecision",
    "CascadedIntentRouter",
    "CaseEvalResult",
    "ConformalCalibrationReport",
    "ConformalIntentRouter",
    "DEFENSE_MODES",
    "DefenseGateway",
    "DefenseProfile",
    "DelegationEnvelope",
    "DemoEnterpriseUpstream",
    "DnsPinningGuard",
    "DripExfilMonitor",
    "Ed25519KeyPair",
    "EgressProxySidecar",
    "ExecutionPlanCFI",
    "FuzzBypassWitness",
    "FuzzCampaignReport",
    "GuardPolicy",
    "HttpMcpUpstream",
    "InvariantCheck",
    "LangChainGuardCallbackHandler",
    "LangChainGuardTool",
    "LangGraphGuardToolNode",
    "LedgerVerificationResult",
    "LocalSemanticEmbeddingClient",
    "MCPGuardProxy",
    "McpSupplyChainGuard",
    "McpSupplyChainPolicy",
    "MemorySessionStore",
    "MerkleConsistencyProof",
    "MerkleInclusionProof",
    "MultiServerMcpUpstream",
    "OnnxPromptGuardClassifier",
    "OpenAIAgentsGuardHooks",
    "OpenAIFunctionDispatcher",
    "OtelGuardTracer",
    "PlanCommitment",
    "PlanStepSpec",
    "PolicyDiffChange",
    "PolicyDiffReport",
    "PolicyValidationError",
    "PolicyVerificationReport",
    "ProvenanceLattice",
    "PydanticAIGuardToolset",
    "QuarantinedLLMIntentJudge",
    "ReDoSFinding",
    "RedTeamReport",
    "RedisSessionStore",
    "RegexEscapeWitness",
    "SQLiteSessionStore",
    "ScanFinding",
    "ScanReport",
    "SecurityBlockError",
    "SessionGatewayManager",
    "SessionStateSnapshot",
    "SignedMemoryGuard",
    "SignedMemoryRecord",
    "StdioMcpUpstream",
    "StructuredDOMSanitizer",
    "ToolRule",
    "UniversalPolicyEngine",
    "WindowsJobObject",
    "analyze_regex_redos",
    "analyze_shell_command",
    "analyze_sql_query",
    "build_isolated_subprocess_env",
    "build_sandboxed_command",
    "canonical_tool_fingerprint",
    "compute_merkle_root",
    "compute_split_conformal_thresholds",
    "create_embedding_backend",
    "create_session_store",
    "create_upstream",
    "diff_guard_policies",
    "discover_mcp_config_paths",
    "ed25519_public_key_from_seed",
    "ed25519_sign",
    "ed25519_verify",
    "export_sarif",
    "extract_pdf_multimodal_payload",
    "extract_png_multimodal_payload",
    "extract_sql_tables",
    "generate_claude_code_hooks_snippet",
    "generate_consistency_proof",
    "generate_inclusion_proof",
    "handle_post_tool_hook",
    "handle_pre_tool_hook",
    "infer_tool_rule_from_schema",
    "inspect_and_sanitize_image_bytes",
    "inspect_and_sanitize_office_bytes",
    "inspect_and_sanitize_svg_bytes",
    "inspect_and_strip_png_bytes",
    "inspect_archive_bytes",
    "is_control_plane_path",
    "learn_policy_from_events",
    "learn_policy_from_siem",
    "minimize_evasion_payload",
    "protect_mcp_server",
    "prove_allow_regex_escapes",
    "render_fuzz_markdown",
    "render_png_contrast_preview",
    "render_policy_diff_markdown",
    "render_prometheus_metrics",
    "render_redteam_markdown",
    "render_verification_markdown",
    "replay_cassette",
    "run_adaptive_fuzz_campaign",
    "run_policy_redteam",
    "sanitize_multimodal_and_dom",
    "sanitize_pdf_bytes",
    "sanitize_tool_definition",
    "scan_mcp_config",
    "scan_pdf_bytes_for_hidden_layers",
    "scan_tool_definition",
    "sign_taint_context",
    "synthesize_replay_cassette",
    "verify_consistency_proof",
    "verify_guard_policy",
    "verify_inclusion_proof",
    "verify_ledger_jsonl",
    "verify_ledger_records",
    "verify_taint_context",
    "wrap_langchain_tools",
    "wrap_mcp_config",
]
