"""Modular FastAPI routers for Agent-IPI Guard control plane."""

from agent_ipi_guard.server.routes.governance import build_governance_router, list_policy_presets
from agent_ipi_guard.server.routes.mcp import build_mcp_router, verify_api_key
from agent_ipi_guard.server.routes.range import build_range_router

__all__ = [
    "build_governance_router",
    "build_mcp_router",
    "build_range_router",
    "list_policy_presets",
    "verify_api_key",
]
