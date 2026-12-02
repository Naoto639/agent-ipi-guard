"""MCP JSON-RPC 2.0, Streamable HTTP (`POST/GET/DELETE /mcp` + live SSE), health, and Prometheus routes."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
import json
import queue
import secrets
from typing import Any

from fastapi import APIRouter, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse

from agent_ipi_guard import __version__
from agent_ipi_guard.mcp.gateway import SessionGatewayManager


def verify_api_key(expected_key: str | None, x_api_key: str | None, authorization: str | None) -> None:
    if not expected_key:
        return
    provided = (x_api_key or "").strip()
    if not provided and authorization and authorization.lower().startswith("bearer "):
        provided = authorization[7:].strip()
    if not secrets.compare_digest(provided, expected_key):
        raise HTTPException(status_code=401, detail="Invalid or missing gateway API key")


def _inject_approval_token(payload: Any, approval_token: str | None) -> Any:
    if not approval_token:
        return payload
    if isinstance(payload, dict) and payload.get("method") == "tools/call":
        p = dict(payload)
        pr = dict(p.get("params") or {})
        mt = dict(pr.get("_meta") or {})
        mt.setdefault("approval_token", approval_token)
        pr["_meta"] = mt
        p["params"] = pr
        return p
    return payload


def build_mcp_router(
    manager: SessionGatewayManager,
    *,
    gateway_api_key: str,
    bind_host: str,
    unauthenticated_exposure_warning: bool,
) -> APIRouter:
    """Create the MCP transport, health, and telemetry APIRouter."""
    router = APIRouter()

    @router.get("/health")
    def health() -> dict[str, Any]:
        m = manager.get_metrics()
        out: dict[str, Any] = {
            "status": "ok",
            "service": "agent-ipi-guard",
            "version": __version__,
            "defense_mode": m["defense_mode"],
            "enforcement_mode": m["enforcement_mode"],
            "active_sessions": m["active_sessions"],
            "pending_approvals": m["pending_approvals"],
            "upstream": m["upstream"],
            "auth_enabled": bool(gateway_api_key),
        }
        if unauthenticated_exposure_warning:
            out["security_warning"] = (
                f"Gateway is bound to non-loopback host '{bind_host}' without --api-key / IPI_GUARD_API_KEY."
            )
        return out

    @router.get("/metrics", response_model=None)
    def metrics(
        request: Request,
        format: str = Query(default=""),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> Response:
        verify_api_key(gateway_api_key, x_api_key, authorization)
        accept = (request.headers.get("accept") or "").lower()
        if format.lower() == "json" or ("application/json" in accept and "text/plain" not in accept):
            return JSONResponse(status_code=200, content=manager.get_metrics())
        return PlainTextResponse(
            content=manager.render_prometheus(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @router.get("/api/metrics.json")
    def metrics_json(
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> dict[str, Any]:
        verify_api_key(gateway_api_key, x_api_key, authorization)
        return manager.get_metrics()

    @router.post("/mcp/jsonrpc", response_model=None)
    async def mcp_jsonrpc(
        request: Request,
        x_session_id: str = Header(default="default", alias="X-Session-Id"),
        x_taint_context: str | None = Header(default=None, alias="X-IPI-Taint-Context"),
        x_capability_token: str | None = Header(default=None, alias="X-IPI-Capability-Token"),
        x_approval_token: str | None = Header(default=None, alias="X-IPI-Approval-Token"),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> Response:
        verify_api_key(gateway_api_key, x_api_key, authorization)
        try:
            payload = await request.json()
        except Exception as exc:
            return JSONResponse(
                status_code=200,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
            )
        if not isinstance(payload, (dict, list)):
            return JSONResponse(
                status_code=200,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected object or array"}},
            )
        sid = x_session_id or "default"
        if x_taint_context:
            manager.apply_taint_context_header(sid, x_taint_context)
        if x_capability_token:
            cap_ok, cap_err = manager.apply_capability_token_header(sid, x_capability_token)
            if not cap_ok:
                return JSONResponse(status_code=403, content={"detail": cap_err})
        resp = manager.handle_rpc_payload(sid, _inject_approval_token(payload, x_approval_token))
        out_taint = manager.export_taint_context_header(sid)
        headers: dict[str, str] = {}
        if out_taint:
            headers["X-IPI-Taint-Context"] = out_taint
        if resp is None:
            return Response(status_code=204, headers=headers)
        return JSONResponse(status_code=200, content=resp, headers=headers)

    # ── Modern MCP Streamable HTTP Transport (Spec 2025-03-26 / 2025-06-18) ──

    @router.post("/mcp", response_model=None)
    async def mcp_streamable_post(
        request: Request,
        mcp_session_id: str | None = Header(default=None, alias="Mcp-Session-Id"),
        x_session_id: str | None = Header(default=None, alias="X-Session-Id"),
        x_taint_context: str | None = Header(default=None, alias="X-IPI-Taint-Context"),
        x_capability_token: str | None = Header(default=None, alias="X-IPI-Capability-Token"),
        x_approval_token: str | None = Header(default=None, alias="X-IPI-Approval-Token"),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> Response:
        verify_api_key(gateway_api_key, x_api_key, authorization)
        try:
            payload = await request.json()
        except Exception as exc:
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}},
            )
        if not isinstance(payload, (dict, list)):
            return JSONResponse(
                status_code=400,
                content={"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected object or array"}},
            )
        sid = mcp_session_id or x_session_id or f"mcp_{secrets.token_hex(8)}"
        if x_taint_context:
            manager.apply_taint_context_header(sid, x_taint_context)
        if x_capability_token:
            cap_ok, cap_err = manager.apply_capability_token_header(sid, x_capability_token)
            if not cap_ok:
                return JSONResponse(status_code=403, content={"detail": cap_err})
        resp = manager.handle_rpc_payload(sid, _inject_approval_token(payload, x_approval_token))
        headers: dict[str, str] = {"Mcp-Session-Id": sid}
        out_taint = manager.export_taint_context_header(sid)
        if out_taint:
            headers["X-IPI-Taint-Context"] = out_taint
        if resp is None:
            return Response(status_code=202, headers=headers)
        accept = (request.headers.get("accept") or "").lower()
        if "text/event-stream" in accept and "application/json" not in accept:
            sse_body = f"event: message\ndata: {json.dumps(resp, ensure_ascii=False)}\n\n"
            return Response(content=sse_body, status_code=200, media_type="text/event-stream", headers=headers)
        return JSONResponse(status_code=200, content=resp, headers=headers)

    @router.get("/mcp", response_model=None)
    async def mcp_streamable_sse(
        request: Request,
        mcp_session_id: str | None = Header(default=None, alias="Mcp-Session-Id"),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
        stream: bool = Query(default=False),
        max_events: int = Query(default=0, ge=0, le=500),
        idle_timeout: float = Query(default=15.0, ge=0.1, le=300.0),
    ) -> Response:
        verify_api_key(gateway_api_key, x_api_key, authorization)
        sid = mcp_session_id or f"mcp_{secrets.token_hex(8)}"
        accept = (request.headers.get("accept") or "").lower()
        live_stream = stream or ("text/event-stream" in accept)
        ready_payload = json.dumps(
            {"type": "ready", "session_id": sid, "service": "agent-ipi-guard", "version": __version__}
        )
        headers = {
            "Mcp-Session-Id": sid,
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        }
        if not live_stream:
            return Response(
                content=f"event: endpoint\ndata: {ready_payload}\n\n",
                status_code=200,
                media_type="text/event-stream",
                headers=headers,
            )

        async def _sse_generator() -> AsyncIterator[str]:
            sub_q = manager.subscribe_session_events(sid)
            sent = 0
            loop = asyncio.get_running_loop()
            last_activity = loop.time()
            try:
                yield f"event: endpoint\ndata: {ready_payload}\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        ev_name, ev_data = sub_q.get_nowait()
                        last_activity = loop.time()
                        yield f"event: {ev_name}\ndata: {json.dumps(ev_data, ensure_ascii=False)}\n\n"
                        sent += 1
                        if max_events > 0 and sent >= max_events:
                            break
                        continue
                    except queue.Empty:
                        pass
                    if (loop.time() - last_activity) >= idle_timeout:
                        if max_events > 0:
                            break
                        yield ": keepalive\n\n"
                        last_activity = loop.time()
                    await asyncio.sleep(0.05)
            finally:
                manager.unsubscribe_session_events(sid, sub_q)

        return StreamingResponse(_sse_generator(), status_code=200, media_type="text/event-stream", headers=headers)

    @router.delete("/mcp", response_model=None)
    def mcp_streamable_delete(
        mcp_session_id: str | None = Header(default=None, alias="Mcp-Session-Id"),
        x_session_id: str | None = Header(default=None, alias="X-Session-Id"),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> Response:
        verify_api_key(gateway_api_key, x_api_key, authorization)
        sid = mcp_session_id or x_session_id or ""
        if not sid:
            raise HTTPException(status_code=400, detail="Mcp-Session-Id header is required")
        manager.delete_session(sid)
        return Response(status_code=204)

    return router
