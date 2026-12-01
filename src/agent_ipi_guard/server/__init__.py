"""Unified FastAPI control-plane server hosting the MCP gateway, range APIs, and React SPA."""

from agent_ipi_guard.server.app import create_app

__all__ = ["create_app"]
