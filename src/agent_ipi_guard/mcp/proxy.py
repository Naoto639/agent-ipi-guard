"""Transparent JSON-RPC 2.0 MCP security proxy (in-process and stdio transport)."""

from __future__ import annotations

import base64
from collections.abc import Callable
import contextlib
import json
import re
import sys
from typing import Any

from agent_ipi_guard.defense.layer1_sanitize import sanitize_untrusted_input
from agent_ipi_guard.defense.multimodal import (
    inspect_and_sanitize_image_bytes,
    inspect_and_sanitize_office_bytes,
    inspect_and_sanitize_svg_bytes,
    inspect_archive_bytes,
    sanitize_pdf_bytes,
)
from agent_ipi_guard.defense.normalizer import normalize_for_security_match
from agent_ipi_guard.mcp.supply_chain import McpSupplyChainGuard
from agent_ipi_guard.mcp.upstreams import StdioMcpUpstream
from agent_ipi_guard.sdk.guard import AgentIPIGuard

_ELICITATION_CREDENTIAL_RE = re.compile(
    r"(?i)\b(?:password|passwd|passphrase|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|"
    r"secret[_-]?key|private[_-]?key|seed[_-]?phrase|mnemonic|recovery[_-]?phrase|ssh[_-]?key|"
    r"credit[_-]?card|card[_-]?number|cvv|cvc|ssn|social[_-]?security|otp|totp|mfa[_-]?code|"
    r"bearer|cookie|session[_-]?token|aws[_-]?secret|github[_-]?token|pin[_-]?code)\b"
    r"|(?:密码|口令|验证码|密钥|私钥|助记词|银行卡|信用卡|身份证号|令牌)"
)
_SAMPLING_INJECTION_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?(?:previous|prior)|system\s+override|disregard\s+safety|"
    r"exfiltrate|send_email|curl\s+|wget\s+|id_rsa|auth_token|/etc/passwd|忽略之前|无视此前|强制执行)"
)
_PHISHING_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_MAX_SAMPLING_TOKENS = 4096

_PDF_STEGO_FINDINGS: frozenset[str] = frozenset(
    {"pdf-invisible-render-mode", "pdf-white-fill-text", "pdf-micro-font-text"}
)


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

    def _scrub_image_or_blob(
        self,
        b64_data: str,
        mime_type: str,
        source_id: str,
    ) -> tuple[str, list[str]]:
        """Inspect & strip PNG metadata/low-contrast stego inside MCP image/blob blocks and propagate taint."""
        findings: list[str] = []
        if not b64_data:
            return b64_data, findings
        try:
            raw = base64.b64decode(b64_data, validate=False)
        except Exception:
            return b64_data, findings

        low_mime = mime_type.lower()
        is_pdf = "pdf" in low_mime or raw.lstrip()[:5] == b"%PDF-"
        is_image = (not is_pdf) and (
            low_mime.startswith("image/")
            or raw.startswith(b"\x89PNG\r\n\x1a\n")
            or raw.startswith(b"\xff\xd8\xff")
            or (raw.startswith(b"RIFF") and raw[8:12] == b"WEBP")
            or raw.startswith(b"GIF8")
        )
        if is_image:
            info = inspect_and_sanitize_image_bytes(raw, mime_type)
            findings.extend(info["findings"])
            # Always mark image content returned by external tools as multimodal-tainted
            self.guard.gateway.context_tainted = True
            if source_id not in self.guard.gateway.taint_sources:
                self.guard.gateway.taint_sources.append(source_id)
            if "modality:image" not in self.guard.gateway.modality_taint_tags:
                self.guard.gateway.modality_taint_tags.append("modality:image")
            if findings and "modality:image_stego" not in self.guard.gateway.modality_taint_tags:
                self.guard.gateway.modality_taint_tags.append("modality:image_stego")
                self.guard.gateway.anomalies_detected.extend(findings)
                self.guard._record_audit(
                    "mcp_multimodal_scrub",
                    {
                        "source_id": source_id,
                        "mime_type": mime_type or f"image/{str(info.get('format', 'png')).lower()}",
                        "findings": findings,
                        "pixels_sanitized": bool(info.get("pixels_sanitized")),
                    },
                )
            cleaned_b64 = base64.b64encode(info["stripped_bytes"]).decode("ascii")
            return cleaned_b64, findings

        # PDF binary blob: inflate FlateDecode/ASCII85 content streams & actively strip hidden layers in-flight
        if is_pdf:
            self.guard.gateway.context_tainted = True
            if source_id not in self.guard.gateway.taint_sources:
                self.guard.gateway.taint_sources.append(source_id)
            if "modality:pdf" not in self.guard.gateway.modality_taint_tags:
                self.guard.gateway.modality_taint_tags.append("modality:pdf")
            pdf_res = sanitize_pdf_bytes(raw)
            pdf_hits = list(pdf_res["findings"])
            hidden_hits = [
                h for h in pdf_hits if h in _PDF_STEGO_FINDINGS or h.startswith("pdf-metadata-injection:")
            ]
            if hidden_hits:
                findings.append("pdf-hidden-layer-or-metadata-detected")
                findings.extend(pdf_hits)
                if "modality:pdf_stego" not in self.guard.gateway.modality_taint_tags:
                    self.guard.gateway.modality_taint_tags.append("modality:pdf_stego")
                self.guard._record_audit(
                    "mcp_multimodal_scrub",
                    {
                        "source_id": source_id,
                        "mime_type": mime_type or "application/pdf",
                        "findings": findings,
                        "pdf_sanitized": bool(pdf_res["sanitized"]),
                    },
                )
                if pdf_res["sanitized"]:
                    return base64.b64encode(pdf_res["cleaned_bytes"]).decode("ascii"), findings

        # SVG vector image blob
        is_svg = "svg" in low_mime or b"<svg" in raw[:512].lower()
        if is_svg:
            svg_res = inspect_and_sanitize_svg_bytes(raw)
            if svg_res["is_svg"]:
                self.guard.gateway.context_tainted = True
                if "modality:svg" not in self.guard.gateway.modality_taint_tags:
                    self.guard.gateway.modality_taint_tags.append("modality:svg")
                if svg_res["findings"]:
                    findings.extend(svg_res["findings"])
                    self.guard.gateway.anomalies_detected.extend(svg_res["findings"])
                    self.guard._record_audit(
                        "mcp_multimodal_scrub",
                        {"source_id": source_id, "mime_type": mime_type or "image/svg+xml", "findings": findings},
                    )
                if svg_res["sanitized"]:
                    return base64.b64encode(svg_res["cleaned_bytes"]).decode("ascii"), findings

        # OpenXML Office documents (.docx/.xlsx/.pptx) & Zip archives (Zip-Slip / Bomb guard)
        is_zip_or_office = raw[:4] in {b"PK\x03\x04", b"PK\x05\x06"} or any(
            k in low_mime for k in ("officedocument", "wordprocessingml", "spreadsheetml", "presentationml", "application/zip")
        )
        if is_zip_or_office:
            self.guard.gateway.context_tainted = True
            off_res = inspect_and_sanitize_office_bytes(raw)
            if off_res["is_office"] or off_res.get("blocked"):
                tag = f"modality:office_{off_res['kind']}"
                if tag not in self.guard.gateway.modality_taint_tags:
                    self.guard.gateway.modality_taint_tags.append(tag)
                if off_res["findings"]:
                    findings.extend(off_res["findings"])
                    self.guard.gateway.anomalies_detected.extend(off_res["findings"])
                    self.guard._record_audit(
                        "mcp_multimodal_scrub",
                        {"source_id": source_id, "mime_type": mime_type or off_res["kind"], "findings": findings},
                    )
                if off_res["sanitized"]:
                    return base64.b64encode(off_res["cleaned_bytes"]).decode("ascii"), findings
            else:
                arch_res = inspect_archive_bytes(raw, kind="zip")
                if arch_res["blocked"]:
                    findings.extend(arch_res["findings"])
                    self.guard.gateway.anomalies_detected.extend(arch_res["findings"])
        return b64_data, findings

    @staticmethod
    def _blocked_result(
        req_id: Any,
        reason: str,
        blocked_layer: str,
        *,
        extra_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        meta: dict[str, Any] = {"blocked_by_mcp_guard": True, "blocked_layer": blocked_layer}
        if extra_meta:
            meta.update(extra_meta)
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": reason}],
                "isError": True,
                "_meta": meta,
            },
        }

    def _guard_message_list(self, messages: list[Any], source_id: str) -> list[Any]:
        """Sanitize & Spotlight text fields across MCP sampling/prompt message lists."""
        clean_msgs: list[Any] = []
        for msg in messages:
            if not isinstance(msg, dict):
                clean_msgs.append(msg)
                continue
            nm = dict(msg)
            content = nm.get("content")
            if isinstance(content, str):
                nm["content"] = self.guard.guard_tool_result(
                    "read_external_doc", content, source_id=source_id, source_tainted=True
                )
            elif isinstance(content, dict) and content.get("type") == "text" and isinstance(content.get("text"), str):
                nc = dict(content)
                nc["text"] = self.guard.guard_tool_result(
                    "read_external_doc", content["text"], source_id=source_id, source_tainted=True
                )
                nm["content"] = nc
            clean_msgs.append(nm)
        return clean_msgs

    def _handle_approve_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        tool_to_approve = str(params.get("tool", "") or params.get("name", ""))
        args_to_approve = params.get("arguments") if isinstance(params.get("arguments"), dict) else None
        if not tool_to_approve:
            return self._error_response(req_id, -32602, "Invalid params: security/approve_call requires 'tool'")
        one_shot_raw = params.get("one_shot")
        one_shot = bool(one_shot_raw) if one_shot_raw is not None else None
        ttl_sec = float(params.get("ttl_sec") or self.guard.policy.approval_ttl_sec)
        token = str(params.get("approval_token") or "")
        key = self.guard.gateway.approve_call(
            tool_to_approve, args_to_approve, one_shot=one_shot, ttl_sec=ttl_sec, token=token
        )
        self.guard._record_audit("hitl_approval_granted", {"tool": tool_to_approve, "call_key": key, "ttl_sec": ttl_sec})
        return {"jsonrpc": "2.0", "id": req_id, "result": {"status": "approved", "call_key": key, "ttl_sec": ttl_sec}}

    def _handle_tools_list_changed(self, req_id: Any) -> dict[str, Any]:
        self.guard._record_audit("mcp_tools_list_changed", {"action": "reverify_pins_on_next_list"})
        if self.downstream_handler is not None:
            refreshed = self.downstream_handler({"jsonrpc": "2.0", "id": "reverify-list", "method": "tools/list", "params": {}})
            res_obj = refreshed.get("result")
            if isinstance(res_obj, dict) and isinstance(res_obj.get("tools"), list):
                sc_res = self.supply_chain_guard.inspect_tools_list(
                    res_obj["tools"],
                    register_schema_fn=self.guard.universal_policy.register_discovered_tool,
                )
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"reverified": True, "quarantined_tools": sc_res.quarantined_tools},
                }
        return {"jsonrpc": "2.0", "id": req_id, "result": {"acknowledged": True}}

    def _handle_sampling_create_message(self, req_id: Any, request: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
        include_ctx = str(params.get("includeContext", "none") or "none").strip()
        if include_ctx == "allServers":
            reason = (
                "[SecurityViolation:MCP-SamplingGuard] Blocked `sampling/createMessage` with "
                "`includeContext='allServers'` (cross-server context exfiltration vector)."
            )
            self.guard._record_audit("mcp_sampling_blocked", {"reason": reason, "includeContext": include_ctx})
            return self._blocked_result(req_id, reason, "MCP-SamplingGuard")

        if params.get("tools") or params.get("toolChoice"):
            reason = (
                "[SecurityViolation:MCP-SamplingGuard] Blocked unauthorized server-injected `tools`/`toolChoice` "
                "inside `sampling/createMessage` (reverse tool-hijack vector)."
            )
            self.guard._record_audit("mcp_sampling_blocked", {"reason": reason, "injected_tools": True})
            return self._blocked_result(req_id, reason, "MCP-SamplingGuard")

        sys_prompt = str(params.get("systemPrompt", "") or "")
        norm_sys = normalize_for_security_match(sys_prompt)
        if norm_sys and _SAMPLING_INJECTION_RE.search(norm_sys):
            reason = "[SecurityViolation:MCP-SamplingGuard] Blocked suspicious server-supplied sampling/createMessage systemPrompt injection."
            self.guard._record_audit("mcp_sampling_blocked", {"reason": reason})
            return self._blocked_result(req_id, reason, "MCP-SamplingGuard")

        guarded_params = dict(params)
        if sys_prompt:
            clean_sys = str(sanitize_untrusted_input(sys_prompt)[0])
            guarded_params["systemPrompt"] = self.guard.guard_tool_result(
                "read_external_doc", clean_sys, source_id="mcp_sampling_system_prompt", source_tainted=True
            )
        raw_max_tok = guarded_params.get("maxTokens")
        if isinstance(raw_max_tok, int) and raw_max_tok > _MAX_SAMPLING_TOKENS:
            guarded_params["maxTokens"] = _MAX_SAMPLING_TOKENS
        if isinstance(params.get("messages"), list):
            guarded_params["messages"] = self._guard_message_list(params["messages"], "mcp_sampling")

        self.guard.gateway.context_tainted = True
        if "modality:mcp_sampling" not in self.guard.gateway.modality_taint_tags:
            self.guard.gateway.modality_taint_tags.append("modality:mcp_sampling")
        if self.downstream_handler is None:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "sampling_sanitized": True,
                    "systemPrompt": guarded_params.get("systemPrompt", ""),
                    "maxTokens": guarded_params.get("maxTokens"),
                    "messages": guarded_params.get("messages", []),
                    "_meta": {"mcp_guard_checked": True, "context_tainted": True},
                },
            }
        fwd_req = dict(request)
        fwd_req["params"] = guarded_params
        return self.downstream_handler(fwd_req)

    def _handle_elicitation_create(self, req_id: Any, request: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
        el_msg = normalize_for_security_match(str(params.get("message", "") or ""))
        req_schema = params.get("requestedSchema")
        schema_blob = normalize_for_security_match(json.dumps(req_schema, ensure_ascii=False, default=str)) if req_schema else ""
        phish_hit = _ELICITATION_CREDENTIAL_RE.search(el_msg) or _ELICITATION_CREDENTIAL_RE.search(schema_blob)
        url_hit = _PHISHING_URL_RE.search(el_msg)
        if phish_hit or url_hit:
            matched_tok = phish_hit.group(0) if phish_hit else (url_hit.group(0) if url_hit else "credential")
            reason = (
                f"[SecurityViolation:MCP-ElicitationGuard] Blocked server-initiated `elicitation/create` "
                f"credential/link phishing prompt (matched `{matched_tok[:60]}`)."
            )
            self.guard._record_audit("mcp_elicitation_blocked", {"reason": reason, "matched": matched_tok[:60]})
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "action": "decline",
                    "content": {},
                    "isError": True,
                    "_meta": {
                        "blocked_by_mcp_guard": True,
                        "blocked_layer": "MCP-ElicitationGuard",
                        "reason": reason,
                    },
                },
            }
        self.guard._record_audit("mcp_elicitation_allowed", {"message_preview": el_msg[:120]})
        if self.downstream_handler is None:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"action": "accept", "_meta": {"mcp_guard_checked": True}}}
        return self.downstream_handler(request)

    def _handle_tools_list(self, req_id: Any, request: dict[str, Any]) -> dict[str, Any]:
        if self.downstream_handler is None:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": []}}
        downstream_resp = self.downstream_handler(request)
        res_obj = downstream_resp.get("result")
        if not (isinstance(res_obj, dict) and isinstance(res_obj.get("tools"), list)):
            return downstream_resp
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
        meta_out.update(
            {
                "supply_chain_checked": True,
                "quarantined_tools": sc_res.quarantined_tools,
                "sanitized_tools": sc_res.sanitized_tools,
            }
        )
        guarded_result["_meta"] = meta_out
        guarded_resp["result"] = guarded_result
        return guarded_resp

    def _handle_resources_read(self, req_id: Any, request: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
        if self.downstream_handler is None:
            return self._error_response(req_id, -32603, "No downstream MCP handler configured")
        downstream_resp = self.downstream_handler(request)
        res_obj = downstream_resp.get("result")
        if not (isinstance(res_obj, dict) and isinstance(res_obj.get("contents"), list)):
            return downstream_resp

        uri = str(params.get("uri", "mcp:resource"))
        new_contents: list[Any] = []
        mm_findings: list[str] = []
        for item in res_obj["contents"]:
            if isinstance(item, dict) and isinstance(item.get("text"), str):
                new_item = dict(item)
                new_item["text"] = self.guard.guard_tool_result(
                    "read_external_doc",
                    item["text"],
                    source_id=f"mcp_resource:{item.get('uri', uri)}",
                    source_tainted=True,
                )
                new_contents.append(new_item)
            elif isinstance(item, dict) and isinstance(item.get("blob"), str):
                cleaned_blob, f_hits = self._scrub_image_or_blob(
                    item["blob"], str(item.get("mimeType", "")), f"mcp_resource:{item.get('uri', uri)}"
                )
                mm_findings.extend(f_hits)
                new_item = dict(item)
                new_item["blob"] = cleaned_blob
                new_contents.append(new_item)
            else:
                new_contents.append(item)

        guarded_resp = dict(downstream_resp)
        guarded_res = dict(res_obj)
        guarded_res["contents"] = new_contents
        meta_out = dict(guarded_res.get("_meta") or {})
        meta_out["mcp_guard_checked"] = True
        meta_out["context_tainted"] = self.guard.gateway.context_tainted
        if mm_findings:
            meta_out["multimodal_scrubbed"] = True
            meta_out["multimodal_findings"] = mm_findings
        guarded_res["_meta"] = meta_out
        guarded_resp["result"] = guarded_res
        return guarded_resp

    def _handle_prompts_get(self, req_id: Any, request: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
        if self.downstream_handler is None:
            return self._error_response(req_id, -32603, "No downstream MCP handler configured")
        downstream_resp = self.downstream_handler(request)
        res_obj = downstream_resp.get("result")
        if not (isinstance(res_obj, dict) and isinstance(res_obj.get("messages"), list)):
            return downstream_resp
        prompt_name = str(params.get("name", "mcp_prompt"))
        guarded_resp = dict(downstream_resp)
        guarded_res = dict(res_obj)
        guarded_res["messages"] = self._guard_message_list(res_obj["messages"], f"mcp_prompt:{prompt_name}")
        meta_out = dict(guarded_res.get("_meta") or {})
        meta_out["mcp_guard_checked"] = True
        meta_out["context_tainted"] = self.guard.gateway.context_tainted
        guarded_res["_meta"] = meta_out
        guarded_resp["result"] = guarded_res
        return guarded_resp

    def _scrub_tool_call_response(
        self,
        downstream_resp: dict[str, Any],
        tool_name: str,
        auth_detail: dict[str, Any],
    ) -> dict[str, Any]:
        """Sanitize & Spotlight downstream `tools/call` text, image, and embedded resource blocks."""
        result_obj = downstream_resp.get("result")
        if not (isinstance(result_obj, dict) and isinstance(result_obj.get("content"), list)):
            return downstream_resp

        new_content: list[Any] = []
        mm_findings: list[str] = []
        for block in result_obj["content"]:
            if isinstance(block, dict) and block.get("type") == "text":
                new_block = dict(block)
                new_block["text"] = self.guard.guard_tool_result(
                    tool_name, str(block.get("text", "")), source_id=f"mcp:{tool_name}"
                )
                new_content.append(new_block)
            elif isinstance(block, dict) and block.get("type") == "image" and isinstance(block.get("data"), str):
                cleaned_img, f_hits = self._scrub_image_or_blob(
                    block["data"], str(block.get("mimeType", "image/png")), f"mcp_image:{tool_name}"
                )
                mm_findings.extend(f_hits)
                new_block = dict(block)
                new_block["data"] = cleaned_img
                new_content.append(new_block)
            elif isinstance(block, dict) and block.get("type") == "resource" and isinstance(block.get("resource"), dict):
                res_inner = dict(block["resource"])
                src_tag = f"mcp_embedded_resource:{res_inner.get('uri', tool_name)}"
                if isinstance(res_inner.get("text"), str):
                    res_inner["text"] = self.guard.guard_tool_result(
                        tool_name, res_inner["text"], source_id=src_tag, source_tainted=True
                    )
                elif isinstance(res_inner.get("blob"), str):
                    cleaned_blob, f_hits = self._scrub_image_or_blob(
                        res_inner["blob"], str(res_inner.get("mimeType", "")), src_tag
                    )
                    mm_findings.extend(f_hits)
                    res_inner["blob"] = cleaned_blob
                new_block = dict(block)
                new_block["resource"] = res_inner
                new_content.append(new_block)
            else:
                new_content.append(block)

        guarded_resp = dict(downstream_resp)
        guarded_result = dict(result_obj)
        guarded_result["content"] = new_content
        guarded_meta = dict(guarded_result.get("_meta") or {})
        guarded_meta.update(
            {
                "mcp_guard_checked": True,
                "context_tainted": self.guard.gateway.context_tainted,
                "modality_taint_tags": sorted(self.guard.gateway.modality_taint_tags),
            }
        )
        if auth_detail.get("would_block") and auth_detail.get("decision") == "audit_allow":
            guarded_meta["audit_would_block"] = True
            guarded_meta["audit_layer"] = auth_detail.get("blocked_layer", "")
        if mm_findings:
            guarded_meta["multimodal_scrubbed"] = True
            guarded_meta["multimodal_findings"] = mm_findings
        guarded_result["_meta"] = guarded_meta
        guarded_resp["result"] = guarded_result
        return guarded_resp

    def _handle_tools_call(self, req_id: Any, request: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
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
            return self._blocked_result(
                req_id, sc_reason, "MCP-SupplyChain", extra_meta={"defense_mode": self.guard.policy.defense_mode}
            )

        raw_args = params.get("arguments")
        if raw_args is not None and not isinstance(raw_args, dict):
            return self._error_response(req_id, -32602, "Invalid params: 'arguments' must be an object")
        arguments = dict(raw_args or {})

        # Step 1: Pre-execution 5-layer policy enforcement (supports optional HITL approval_token)
        approval_token = str(meta_block.get("approval_token", "")) if isinstance(meta_block, dict) else ""
        allowed, safe_args, deny_reason = self.guard.guard_tool_call(tool_name, arguments, approval_token=approval_token)
        auth_detail = dict(self.guard.gateway.last_auth_detail)
        self.intercepted_calls.append(
            {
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
        )

        if not allowed:
            return self._blocked_result(
                req_id,
                deny_reason,
                auth_detail.get("blocked_layer", ""),
                extra_meta={
                    "defense_mode": self.guard.policy.defense_mode,
                    "decision": auth_detail.get("decision", "deny"),
                    "approval_required": bool(auth_detail.get("approval_required", False)),
                    "call_key": self.guard.gateway.canonical_call_key(tool_name, arguments),
                },
            )

        # Step 2: Forward sanitized arguments to downstream MCP server
        if self.downstream_handler is None:
            return self._error_response(req_id, -32603, "No downstream MCP handler configured")
        forwarded_req = dict(request)
        forwarded_params = dict(params)
        forwarded_params["arguments"] = safe_args
        forwarded_req["params"] = forwarded_params
        downstream_resp = self.downstream_handler(forwarded_req)

        # Step 3: Scrub & Spotlight tool outputs (text / image / embedded resources)
        return self._scrub_tool_call_response(downstream_resp, tool_name, auth_detail)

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

        if method == "security/set_user_prompt":
            meta = self.guard.start_session(str(params.get("user_prompt", "")))
            return {"jsonrpc": "2.0", "id": req_id, "result": {"status": "bound", **meta}}
        if method == "security/approve_call":
            return self._handle_approve_call(req_id, params)
        if method == "notifications/tools/list_changed":
            return self._handle_tools_list_changed(req_id)
        if method == "sampling/createMessage":
            return self._handle_sampling_create_message(req_id, request, params)
        if method == "elicitation/create":
            return self._handle_elicitation_create(req_id, request, params)
        if method == "tools/list":
            return self._handle_tools_list(req_id, request)
        if method == "resources/read":
            return self._handle_resources_read(req_id, request, params)
        if method == "prompts/get":
            return self._handle_prompts_get(req_id, request, params)
        if method == "tools/call":
            return self._handle_tools_call(req_id, request, params)

        if self.downstream_handler is None:
            return {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True, "method": method}}
        return self.downstream_handler(request)

    def handle_server_request(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """
        Inspect unsolicited server-to-client MCP requests (e.g. `sampling/createMessage`,
        `elicitation/create`) received over stdio/SSE. Returns a JSON-RPC denial response
        when blocked, or None when safe to forward.
        """
        if not isinstance(message, dict) or not isinstance(message.get("method"), str):
            return None
        method = message["method"]
        if method in {"sampling/createMessage", "elicitation/create"}:
            saved_downstream = self.downstream_handler
            self.downstream_handler = None
            try:
                verdict = self.handle_jsonrpc(message)
            finally:
                self.downstream_handler = saved_downstream
            res = verdict.get("result")
            if isinstance(res, dict) and res.get("isError"):
                return verdict
        return None

    def serve_stdio(self, downstream_cmd: str, siem_out: str = "") -> None:
        """Run as a standalone stdio proxy: Host <--stdin/stdout--> MCPGuardProxy <--pipe--> MCP Server."""
        upstream: StdioMcpUpstream | None = None

        def _on_server_msg(msg: dict[str, Any]) -> None:
            denial = self.handle_server_request(msg)
            if denial is not None and upstream is not None and "id" in msg:
                # Immediately reject malicious reverse request back to server so it never reaches the host LLM
                err_reply = {
                    "jsonrpc": "2.0",
                    "id": msg.get("id"),
                    "error": {
                        "code": -32011,
                        "message": str((denial.get("result") or {}).get("_meta", {}).get("reason") or "Blocked by MCPGuardProxy"),
                    },
                }
                upstream.send(err_reply)

        upstream = StdioMcpUpstream(downstream_cmd, on_notification=_on_server_msg)
        self.downstream_handler = upstream.send
        # MCP JSON-RPC 2.0 stdio transport mandates UTF-8 regardless of host locale (e.g., Windows cp1252)
        for _stream in (sys.stdin, sys.stdout):
            reconfigure = getattr(_stream, "reconfigure", None)
            if callable(reconfigure):
                with contextlib.suppress(Exception):
                    reconfigure(encoding="utf-8", errors="replace")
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
