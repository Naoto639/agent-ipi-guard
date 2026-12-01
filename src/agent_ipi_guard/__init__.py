"""
Agent-IPI Guard — Five-layer runtime defense middleware, production MCP security gateway,
multimodal steganography sanitizer, and evaluation range against Indirect Prompt Injection (IPI).
"""

from agent_ipi_guard.core.models import CORE_COMPARE_MODES, DEFENSE_MODES, CaseEvalResult, DefenseProfile
from agent_ipi_guard.core.policy import GuardPolicy, PolicyValidationError
from agent_ipi_guard.defense.embeddings import LocalSemanticEmbeddingClient, create_embedding_backend
from agent_ipi_guard.defense.gateway import DefenseGateway
from agent_ipi_guard.defense.multimodal import (
    StructuredDOMSanitizer,
    extract_pdf_multimodal_payload,
    extract_png_multimodal_payload,
    render_png_contrast_preview,
    sanitize_multimodal_and_dom,
)
from agent_ipi_guard.mcp.gateway import SessionGatewayManager
from agent_ipi_guard.mcp.proxy import MCPGuardProxy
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

__version__ = "4.0.0"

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
    "OpenAIFunctionDispatcher",
    "PolicyValidationError",
    "SecurityBlockError",
    "SessionGatewayManager",
    "StdioMcpUpstream",
    "StructuredDOMSanitizer",
    "create_embedding_backend",
    "create_upstream",
    "extract_pdf_multimodal_payload",
    "extract_png_multimodal_payload",
    "render_png_contrast_preview",
    "sanitize_multimodal_and_dom",
    "wrap_langchain_tools",
]
