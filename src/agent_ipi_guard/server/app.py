"""Unified FastAPI control-plane application factory composing modular MCP, governance, and range routers."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from agent_ipi_guard import __version__
from agent_ipi_guard.core.env import load_dotenv
from agent_ipi_guard.core.policy import GuardPolicy
from agent_ipi_guard.mcp.gateway import SessionGatewayManager
from agent_ipi_guard.mcp.upstreams import DemoEnterpriseUpstream
from agent_ipi_guard.paths import get_config_path, get_project_root, get_static_dir
from agent_ipi_guard.server.jobs import BenchmarkJobManager
from agent_ipi_guard.server.routes import (
    build_governance_router,
    build_mcp_router,
    build_range_router,
    verify_api_key,
)
from agent_ipi_guard.server.routes.range import (
    _build_custom_profile,
    _fetch_endpoint_models,
    _list_binary_samples,
    _load_all_workflows,
    _load_optional_cases,
    _safe_eval_path,
    _scan_reports,
)

# Backward-compatible re-exports for callers/tests importing helpers from `agent_ipi_guard.server.app`
_verify_api_key = verify_api_key
__all__ = [
    "_build_custom_profile",
    "_fetch_endpoint_models",
    "_list_binary_samples",
    "_load_all_workflows",
    "_load_optional_cases",
    "_safe_eval_path",
    "_scan_reports",
    "_verify_api_key",
    "create_app",
]

_PROTECTED_PREFIXES: tuple[str, ...] = (
    "/mcp",
    "/metrics",
    "/api/metrics.json",
    "/api/policy",
    "/api/presets",
    "/api/gateway",
)


def create_app(
    *,
    policy_path: Path | str | None = None,
    defense_mode: str | None = None,
    gateway_manager: SessionGatewayManager | None = None,
    api_key: str | None = None,
    bind_host: str = "127.0.0.1",
    enable_ui: bool = True,
    cors_origins: list[str] | None = None,
) -> FastAPI:
    """Build the unified FastAPI application for Agent-IPI Guard."""
    load_dotenv(get_project_root() / ".env")
    resolved_policy_path = get_config_path(str(policy_path)) if policy_path else get_config_path()

    if gateway_manager is None:
        if resolved_policy_path.is_file():
            policy = GuardPolicy.from_json(resolved_policy_path)
        else:
            policy = GuardPolicy()
        if defense_mode:
            policy.defense_mode = defense_mode
            policy.validate()
        manager = SessionGatewayManager(policy=policy, upstream=DemoEnterpriseUpstream())
        owns_manager = True
    else:
        manager = gateway_manager
        owns_manager = False

    gateway_api_key = (api_key if api_key is not None else os.getenv("IPI_GUARD_API_KEY", "")).strip()
    is_loopback = bind_host.strip().lower() in {"127.0.0.1", "localhost", "::1"}
    unauthenticated_exposure_warning = (not is_loopback) and (not gateway_api_key)
    jobs = BenchmarkJobManager()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        try:
            yield
        finally:
            if owns_manager:
                manager.close()

    app = FastAPI(
        title="Agent-IPI Guard",
        version=__version__,
        description=(
            "Zero-dependency 5-layer runtime Indirect Prompt Injection (IPI) defense middleware, "
            "production MCP JSON-RPC 2.0 / Streamable HTTP gateway, multimodal sanitizer, and evaluation range."
        ),
        lifespan=lifespan,
    )
    app.state.gateway_manager = manager
    app.state.jobs = jobs

    allowed_origins = cors_origins or [
        "http://127.0.0.1:5173",
        "http://localhost:5173",
        "http://127.0.0.1:8765",
        "http://localhost:8765",
    ]
    app.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def security_and_auth_middleware(request: Request, call_next: Any) -> Response:
        # Centralized fail-closed authentication for all MCP & mutating/sensitive control-plane routes
        path = request.url.path
        if gateway_api_key and request.method != "OPTIONS":
            is_public_schema = path == "/api/policy/schema" and request.method == "GET"
            if not is_public_schema and any(path == p or path.startswith(p + "/") for p in _PROTECTED_PREFIXES):
                try:
                    verify_api_key(
                        gateway_api_key,
                        request.headers.get("x-api-key"),
                        request.headers.get("authorization"),
                    )
                except HTTPException as exc:
                    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        return response

    app.include_router(
        build_mcp_router(
            manager,
            gateway_api_key=gateway_api_key,
            bind_host=bind_host,
            unauthenticated_exposure_warning=unauthenticated_exposure_warning,
        )
    )
    app.include_router(
        build_governance_router(
            manager,
            gateway_api_key=gateway_api_key,
            resolved_policy_path=resolved_policy_path,
        )
    )
    app.include_router(build_range_router(manager, jobs))

    if enable_ui:
        static_dir = get_static_dir()
        assets_dir = static_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/", response_model=None)
        @app.get("/{full_path:path}", response_model=None)
        def serve_spa(full_path: str = "") -> Response:
            if full_path.startswith(("api/", "mcp/", "docs", "openapi.json", "redoc")):
                raise HTTPException(status_code=404, detail="Not found")
            index_file = static_dir / "index.html"
            if index_file.is_file():
                candidate = (static_dir / full_path).resolve()
                if full_path and candidate.is_relative_to(static_dir.resolve()) and candidate.is_file():
                    return FileResponse(str(candidate))
                return FileResponse(str(index_file), media_type="text/html; charset=utf-8")
            return HTMLResponse(
                content=(
                    "<html><body style='font-family:system-ui;padding:2rem'>"
                    "<h2>Agent-IPI Guard API Server is running</h2>"
                    "<p>Frontend bundle not built yet. Run <code>cd frontend &amp;&amp; pnpm install &amp;&amp; pnpm build</code> "
                    "or explore <a href='/docs'>/docs</a>.</p></body></html>"
                ),
                status_code=200,
            )

    return app
