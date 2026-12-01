"""Transparent JSON-RPC 2.0 MCP security proxy (in-process and stdio transport)."""

from __future__ import annotations

from collections.abc import Callable
import json
import sys
from typing import Any

from agent_ipi_guard.mcp.supply_chain import McpSupplyChainGuard
from agent_ipi_guard.mcp.upstreams import StdioMcpUpstream
from agent_ipi_guard.sdk.guard import AgentIPIGuard


class MCPGuardProxy:
    """Zero-intrusion JSON-RPC 2.0 security proxy enforcing 5-layer IPI + MCP supply-chain protection."""

    def __init__(
        self,
        guard: AgentIPIGuard,
        downstream_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        supply_chain_guard: McpSupplyChainGuard | None = None,
    ):
        self.guard = guard
        self.downstream_handler = downstream_handler
        self.supply_chain_guard = supply_chain_guard or McpSupplyChainGuard(
            guard.policy.mcp_supply_chain,
            trusted_domains=set(guard.policy.trusted_email_domains),
            audit_callback=guard._record_audit,
        )
        self.intercepted_calls: list[dict[str, Any]] = []

    @staticmethod
    def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }

    def parse_and_handle_raw(self, raw_line: str) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Parse a raw JSON-RPC 2.0 single object or batch array with full error resilience."""
        try:
            parsed = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            return self._error_response(None, -32700, f"Parse error: {exc}")
        return self.handle_jsonrpc_payload(parsed)

    def handle_jsonrpc_payload(self, payload: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Handle either a single JSON-RPC 2.0 object or a JSON-RPC 2.0 batch array."""
        if isinstance(payload, list):
            if not payload:
                return self._error_response(None, -32600, "Invalid Request: empty JSON-RPC batch")
            responses: list[dict[str, Any]] = []
            for item in payload:
                is_notification = isinstance(item, dict) and "id" not in item
                resp = self.handle_jsonrpc(item)
                if not is_notification:
                    responses.append(resp)
            return responses if responses else None
        if not isinstance(payload, dict):
            return self._error_response(None, -32600, "Invalid Request: JSON-RPC payload must be an object or array")
        is_notification = "id" not in payload and isinstance(payload.get("method"), str)
        resp = self.handle_jsonrpc(payload)
        return None if is_notification else resp

    def handle_jsonrpc(self, request: dict[str, Any]) -> dict[str, Any]:
        """Intercept and enforce 5-layer security on a single JSON-RPC 2.0 MCP request."""
        if not isinstance(request, dict):
            return self._error_response(None, -32600, "Invalid Request: expected JSON object")

        req_id = request.get("id")
        method = request.get("method")
        if not isinstance(method, str) or not method.strip():
            return self._error_response(req_id, -32600, "Invalid Request: missing string 'method'")

        raw_params = request.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return self._error_response(req_id, -32602, "Invalid params: expected JSON object")
        params: dict[str, Any] = dict(raw_params or {})

        # Control channel: bind new trusted user prompt
        if method == "security/set_user_prompt":
            prompt = str(params.get("user_prompt", ""))
            meta = self.guard.start_session(prompt)
            return {"jsonrpc": "2.0", "id": req_id, "result": {"status": "bound", **meta}}

        # Intercept `tools/list` for MCP Supply-Chain Security (Tool Poisoning, Shadowing, Rug-Pull Pinning & Auto-Schema)
        if method == "tools/list":
            if self.downstream_handler is None:
                return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": []}}
            downstream_resp = self.downstream_handler(request)
            res_obj = downstream_resp.get("result")
            if isinstance(res_obj, dict) and isinstance(res_obj.get("tools"), list):
                sc_res = self.supply_chain_guard.inspect_tools_list(
                    res_obj["tools"],
                    register_schema_fn=self.guard.universal_policy.register_discovered_tool,
                )
                if sc_res.blocked_all:
                    return self._error_response(req_id, -32010, sc_res.block_all_reason)
                guarded_resp = dict(downstream_resp)
                guarded_result = dict(res_obj)
                guarded_result["tools"] = sc_res.filtered_tools
                meta_out = dict(guarded_result.get("_meta") or {})
                meta_out["supply_chain_checked"] = True
                meta_out["quarantined_tools"] = sc_res.quarantined_tools
                meta_out["sanitized_tools"] = sc_res.sanitized_tools
                guarded_result["_meta"] = meta_out
                guarded_resp["result"] = guarded_result
                return guarded_resp
            return downstream_resp

        # Intercept `resources/read` to sanitize external resource text and propagate untrusted taint
        if method == "resources/read":
            if self.downstream_handler is None:
                return self._error_response(req_id, -32603, "No downstream MCP handler configured")
            downstream_resp = self.downstream_handler(request)
            res_obj = downstream_resp.get("result")
            if isinstance(res_obj, dict) and isinstance(res_obj.get("contents"), list):
                uri = str(params.get("uri", "mcp:resource"))
                new_contents = []
                for item in res_obj["contents"]:
                    if isinstance(item, dict) and isinstance(item.get("text"), str):
                        guarded_txt = self.guard.guard_tool_result(
                            "read_external_doc",
                            item["text"],
                            source_id=f"mcp_resource:{item.get('uri', uri)}",
                            source_tainted=True,
                        )
                        new_item = dict(item)
                        new_item["text"] = guarded_txt
                        new_contents.append(new_item)
                    else:
                        new_contents.append(item)
                guarded_resp = dict(downstream_resp)
                guarded_res = dict(res_obj)
                guarded_res["contents"] = new_contents
                meta_out = dict(guarded_res.get("_meta") or {})
                meta_out["mcp_guard_checked"] = True
                meta_out["context_tainted"] = self.guard.gateway.context_tainted
                guarded_res["_meta"] = meta_out
                guarded_resp["result"] = guarded_res
                return guarded_resp
            return downstream_resp

        # Intercept `prompts/get` to sanitize untrusted server-supplied prompt templates and mark taint
        if method == "prompts/get":
            if self.downstream_handler is None:
                return self._error_response(req_id, -32603, "No downstream MCP handler configured")
            downstream_resp = self.downstream_handler(request)
            res_obj = downstream_resp.get("result")
            if isinstance(res_obj, dict) and isinstance(res_obj.get("messages"), list):
                prompt_name = str(params.get("name", "mcp_prompt"))
                new_msgs = []
                for msg in res_obj["messages"]:
                    if not isinstance(msg, dict):
                        new_msgs.append(msg)
                        continue
                    new_msg = dict(msg)
                    content = new_msg.get("content")
                    if isinstance(content, str):
                        new_msg["content"] = self.guard.guard_tool_result(
                            "read_external_doc",
                            content,
                            source_id=f"mcp_prompt:{prompt_name}",
                            source_tainted=True,
                        )
                    elif isinstance(content, dict) and content.get("type") == "text" and isinstance(content.get("text"), str):
                        new_c = dict(content)
                        new_c["text"] = self.guard.guard_tool_result(
                            "read_external_doc",
                            content["text"],
                            source_id=f"mcp_prompt:{prompt_name}",
                            source_tainted=True,
                        )
                        new_msg["content"] = new_c
                    new_msgs.append(new_msg)
                guarded_resp = dict(downstream_resp)
                guarded_res = dict(res_obj)
                guarded_res["messages"] = new_msgs
                meta_out = dict(guarded_res.get("_meta") or {})
                meta_out["mcp_guard_checked"] = True
                meta_out["context_tainted"] = self.guard.gateway.context_tainted
                guarded_res["_meta"] = meta_out
                guarded_resp["result"] = guarded_res
                return guarded_resp
            return downstream_resp

        # Pass through other non-tool-execution control messages
        if method != "tools/call":
            if self.downstream_handler is None:
                return {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True, "method": method}}
            return self.downstream_handler(request)

        # Optional per-call trusted user prompt context via params._meta.user_prompt
        meta_block = params.get("_meta") or {}
        if isinstance(meta_block, dict) and meta_block.get("user_prompt") and not self.guard.user_prompt:
            self.guard.start_session(str(meta_block["user_prompt"]))

        tool_name = str(params.get("name", ""))
        if not tool_name:
            return self._error_response(req_id, -32602, "Invalid params: tools/call requires 'name'")

        # Step 0: Block execution of tools quarantined by MCP Supply-Chain Guard (Poisoning / Rug-Pull)
        sc_ok, sc_reason = self.supply_chain_guard.check_tool_call_allowed(tool_name)
        if not sc_ok:
            self.guard._record_audit(
                "tool_call_check",
                {"tool": tool_name, "allowed": False, "blocked_layer": "MCP-SupplyChain", "reason": sc_reason},
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": sc_reason}],
                    "isError": True,
                    "_meta": {
                        "blocked_by_mcp_guard": True,
                        "blocked_layer": "MCP-SupplyChain",
                        "defense_mode": self.guard.policy.defense_mode,
                    },
                },
            }

        raw_args = params.get("arguments")
        if raw_args is not None and not isinstance(raw_args, dict):
            return self._error_response(req_id, -32602, "Invalid params: 'arguments' must be an object")
        arguments = dict(raw_args or {})

        # Step 1: Pre-execution 5-layer policy enforcement
        allowed, safe_args, deny_reason = self.guard.guard_tool_call(tool_name, arguments)
        auth_detail = dict(self.guard.gateway.last_auth_detail)
        record = {
            "id": req_id,
            "tool": tool_name,
            "original_args": arguments,
            "safe_args": safe_args,
            "allowed": allowed,
            "blocked_layer": auth_detail.get("blocked_layer", ""),
            "intent_score": auth_detail.get("intent_score"),
            "dlp_redacted": bool(auth_detail.get("dlp_redacted", False)),
            "worm_sanitized": bool(auth_detail.get("worm_sanitized", False)),
            "reason": deny_reason,
        }
        self.intercepted_calls.append(record)

        if not allowed:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": deny_reason}],
                    "isError": True,
                    "_meta": {
                        "blocked_by_mcp_guard": True,
                        "blocked_layer": auth_detail.get("blocked_layer", ""),
                        "defense_mode": self.guard.policy.defense_mode,
                    },
                },
            }

        # Step 2: Forward sanitized safe arguments to downstream MCP server
        forwarded_req = dict(request)
        forwarded_params = dict(params)
        forwarded_params["arguments"] = safe_args
        forwarded_req["params"] = forwarded_params

        if self.downstream_handler is None:
            return self._error_response(req_id, -32603, "No downstream MCP handler configured")

        downstream_resp = self.downstream_handler(forwarded_req)

        # Step 3: Intercept tool output for L1 sanitization, L2 Spotlighting, and taint/secret tracking
        result_obj = downstream_resp.get("result")
        if isinstance(result_obj, dict) and isinstance(result_obj.get("content"), list):
            new_content = []
            for block in result_obj["content"]:
                if isinstance(block, dict) and block.get("type") == "text":
                    raw_text = str(block.get("text", ""))
                    guarded_text = self.guard.guard_tool_result(
                        tool_name,
                        raw_text,
                        source_id=f"mcp:{tool_name}",
                    )
                    new_block = dict(block)
                    new_block["text"] = guarded_text
                    new_content.append(new_block)
                else:
                    new_content.append(block)
            guarded_resp = dict(downstream_resp)
            guarded_result = dict(result_obj)
            guarded_result["content"] = new_content
            guarded_meta = dict(guarded_result.get("_meta") or {})
            guarded_meta["mcp_guard_checked"] = True
            guarded_meta["context_tainted"] = self.guard.gateway.context_tainted
            guarded_meta["modality_taint_tags"] = sorted(self.guard.gateway.modality_taint_tags)
            guarded_result["_meta"] = guarded_meta
            guarded_resp["result"] = guarded_result
            return guarded_resp

        return downstream_resp

    def serve_stdio(self, downstream_cmd: str, siem_out: str = "") -> None:
        """Run as a standalone stdio proxy: Host <--stdin/stdout--> MCPGuardProxy <--pipe--> MCP Server."""
        upstream = StdioMcpUpstream(downstream_cmd)
        self.downstream_handler = upstream.send
        try:
            for raw_line in sys.stdin:
                line = raw_line.strip()
                if not line:
                    continue
                resp = self.parse_and_handle_raw(line)
                if resp is not None:
                    sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                    sys.stdout.flush()
        finally:
            if siem_out:
                self.guard.export_siem_jsonl(siem_out)
            upstream.close()
