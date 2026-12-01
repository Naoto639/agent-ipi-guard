"""
Agent-IPI Guard — Five-layer runtime defense middleware, production MCP security gateway,
multimodal steganography sanitizer, and evaluation range against Indirect Prompt Injection (IPI).
"""

from agent_ipi_guard.core.models import CORE_COMPARE_MODES, DEFENSE_MODES, CaseEvalResult, DefenseProfile
from agent_ipi_guard.core.policy import GuardPolicy, McpSupplyChainPolicy, PolicyValidationError, ToolRule
from agent_ipi_guard.defense.embeddings import LocalSemanticEmbeddingClient, create_embedding_backend
from agent_ipi_guard.defense.gateway import DefenseGateway
from agent_ipi_guard.defense.multimodal import (
    StructuredDOMSanitizer,
    extract_pdf_multimodal_payload,
    extract_png_multimodal_payload,
    render_png_contrast_preview,
    sanitize_multimodal_and_dom,
)
from agent_ipi_guard.defense.policy_engine import UniversalPolicyEngine, infer_tool_rule_from_schema
from agent_ipi_guard.mcp.gateway import SessionGatewayManager
from agent_ipi_guard.mcp.proxy import MCPGuardProxy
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
    StdioMcpUpstream,
    create_upstream,
)
from agent_ipi_guard.sdk.adapters import (
    LangChainGuardCallbackHandler,
    LangChainGuardTool,
    OpenAIFunctionDispatcher,
    wrap_langchain_tools,
)
from agent_ipi_guard.sdk.guard import AgentIPIGuard, SecurityBlockError

__version__ = "4.2.0"

__all__ = [
    "__version__",
    "AgentIPIGuard",
    "BaseMcpUpstream",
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
    "LocalSemanticEmbeddingClient",
    "MCPGuardProxy",
    "McpSupplyChainGuard",
    "McpSupplyChainPolicy",
    "OpenAIFunctionDispatcher",
    "PolicyValidationError",
    "SecurityBlockError",
    "SessionGatewayManager",
    "StdioMcpUpstream",
    "StructuredDOMSanitizer",
    "ToolRule",
    "UniversalPolicyEngine",
    "canonical_tool_fingerprint",
    "create_embedding_backend",
    "create_upstream",
    "extract_pdf_multimodal_payload",
    "extract_png_multimodal_payload",
    "infer_tool_rule_from_schema",
    "render_png_contrast_preview",
    "sanitize_multimodal_and_dom",
    "sanitize_tool_definition",
    "scan_tool_definition",
    "wrap_langchain_tools",
]
