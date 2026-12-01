"""
Agent-IPI Guard — Five-layer runtime defense middleware, production MCP security gateway,
multimodal steganography sanitizer, and evaluation range against Indirect Prompt Injection (IPI).
"""

__version__ = "5.1.0"

from agent_ipi_guard.core.models import CORE_COMPARE_MODES, DEFENSE_MODES, CaseEvalResult, DefenseProfile
from agent_ipi_guard.core.policy import GuardPolicy, McpSupplyChainPolicy, PolicyValidationError, ToolRule
from agent_ipi_guard.core.telemetry import OtelGuardTracer, render_prometheus_metrics
from agent_ipi_guard.defense.embeddings import (
    LocalSemanticEmbeddingClient,
    OnnxPromptGuardClassifier,
    QuarantinedLLMIntentJudge,
    create_embedding_backend,
)
from agent_ipi_guard.defense.gateway import DefenseGateway
from agent_ipi_guard.defense.multimodal import (
    StructuredDOMSanitizer,
    extract_pdf_multimodal_payload,
    extract_png_multimodal_payload,
    inspect_and_strip_png_bytes,
    render_png_contrast_preview,
    sanitize_multimodal_and_dom,
)
from agent_ipi_guard.defense.parsers import analyze_shell_command, analyze_sql_query
from agent_ipi_guard.defense.policy_engine import UniversalPolicyEngine, infer_tool_rule_from_schema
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
    "AgentIPIGuard",
    "ApprovalRequest",
    "BaseMcpUpstream",
    "BaseSessionStore",
    "CORE_COMPARE_MODES",
    "CaseEvalResult",
    "DEFENSE_MODES",
    "DefenseGateway",
    "DefenseProfile",
    "DemoEnterpriseUpstream",
    "GuardPolicy",
    "HttpMcpUpstream",
    "LangChainGuardCallbackHandler",
    "LangChainGuardTool",
    "LangGraphGuardToolNode",
    "LocalSemanticEmbeddingClient",
    "MCPGuardProxy",
    "McpSupplyChainGuard",
    "McpSupplyChainPolicy",
    "MemorySessionStore",
    "MultiServerMcpUpstream",
    "OnnxPromptGuardClassifier",
    "OpenAIAgentsGuardHooks",
    "OpenAIFunctionDispatcher",
    "OtelGuardTracer",
    "PolicyValidationError",
    "PydanticAIGuardToolset",
    "QuarantinedLLMIntentJudge",
    "RedisSessionStore",
    "SQLiteSessionStore",
    "ScanFinding",
    "ScanReport",
    "SecurityBlockError",
    "SessionGatewayManager",
    "SessionStateSnapshot",
    "StdioMcpUpstream",
    "StructuredDOMSanitizer",
    "ToolRule",
    "UniversalPolicyEngine",
    "analyze_shell_command",
    "analyze_sql_query",
    "canonical_tool_fingerprint",
    "create_embedding_backend",
    "create_session_store",
    "create_upstream",
    "discover_mcp_config_paths",
    "export_sarif",
    "extract_pdf_multimodal_payload",
    "extract_png_multimodal_payload",
    "generate_claude_code_hooks_snippet",
    "handle_post_tool_hook",
    "handle_pre_tool_hook",
    "infer_tool_rule_from_schema",
    "inspect_and_strip_png_bytes",
    "protect_mcp_server",
    "render_png_contrast_preview",
    "render_prometheus_metrics",
    "sanitize_multimodal_and_dom",
    "sanitize_tool_definition",
    "scan_mcp_config",
    "scan_tool_definition",
    "sign_taint_context",
    "verify_taint_context",
    "wrap_langchain_tools",
    "wrap_mcp_config",
]
