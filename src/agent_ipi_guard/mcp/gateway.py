"""Production multi-session HTTP MCP security gateway manager & concurrency load tester."""

from __future__ import annotations

from collections import OrderedDict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
import dataclasses
from datetime import datetime, timezone
import json
from pathlib import Path
import queue
import socket
import threading
import time
from typing import Any

from agent_ipi_guard.core.policy import GuardPolicy
from agent_ipi_guard.core.telemetry import OtelGuardTracer, render_prometheus_metrics
from agent_ipi_guard.defense.ifc import CapabilityMacaroon
from agent_ipi_guard.mcp.proxy import MCPGuardProxy
from agent_ipi_guard.mcp.store import (
    ApprovalRequest,
    BaseSessionStore,
    MemorySessionStore,
    SessionStateSnapshot,
    new_approval_id,
    new_approval_token,
    sign_taint_context,
    verify_taint_context,
)
from agent_ipi_guard.mcp.supply_chain import McpSupplyChainGuard
from agent_ipi_guard.mcp.upstreams import BaseMcpUpstream, DemoEnterpriseUpstream
from agent_ipi_guard.paths import get_config_path, get_eval_dir
from agent_ipi_guard.sdk.guard import AgentIPIGuard


@dataclasses.dataclass
class _SessionSlot:
    lock: threading.Lock
    proxy: MCPGuardProxy
    created_at: float
    last_active: float
    request_count: int = 0


class SessionGatewayManager:
    """
    Thread-safe multi-session MCP HTTP security gateway manager.

    Features:
      - Pluggable MCP upstream (built-in Demo / remote HTTP / managed stdio subprocess)
      - Isolated per-session AgentIPIGuard taint & secret-fingerprint sandboxes
      - Session TTL expiration + LRU capacity eviction (prevents unbounded memory growth)
      - Live ring buffer of audit events for the control-plane UI + optional real-time SIEM JSONL sink
      - Live hot-reload of default GuardPolicy
    """

    def __init__(
        self,
        policy: GuardPolicy,
        upstream: BaseMcpUpstream | None = None,
        *,
        session_ttl_sec: float = 1800.0,
        max_sessions: int = 1024,
        siem_log_path: Path | str | None = None,
        event_buffer_size: int = 400,
        session_store: BaseSessionStore | None = None,
        tracer: OtelGuardTracer | None = None,
    ):
        policy.validate()
        self.policy_template = dataclasses.replace(policy)
        self.upstream: BaseMcpUpstream = upstream or DemoEnterpriseUpstream()
        self.session_ttl_sec = max(1.0, float(session_ttl_sec))
        self.max_sessions = max(1, int(max_sessions))
        self.siem_log_path = Path(siem_log_path) if siem_log_path else None
        self.session_store: BaseSessionStore = session_store or MemorySessionStore()
        self.tracer: OtelGuardTracer = tracer or OtelGuardTracer()
        self._started_at = time.time()

        self._lock = threading.RLock()
        self._siem_lock = threading.Lock()
        self._sessions: OrderedDict[str, _SessionSlot] = OrderedDict()
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=event_buffer_size)
        self._sse_subscribers: dict[str, list[queue.Queue[tuple[str, dict[str, Any]]]]] = {}
        self.supply_chain_guard = McpSupplyChainGuard(
            self.policy_template.mcp_supply_chain,
            trusted_domains=set(self.policy_template.trusted_email_domains),
            audit_callback=lambda ev, payload: self._append_siem_entry("supply-chain", {"event": ev, **payload}),
        )
        if hasattr(self.upstream, "on_notification") and getattr(self.upstream, "on_notification", None) is None:
            self.upstream.on_notification = lambda msg: self.publish_session_event("*", "message", msg)
        self._latency_bucket_bounds: tuple[float, ...] = (1.0, 5.0, 20.0, 100.0, 500.0)
        self._latency_buckets: dict[str, int] = {str(b): 0 for b in self._latency_bucket_bounds}
        self._latency_buckets["+Inf"] = 0
        self._latency_sum_ms: float = 0.0
        self._latency_count: int = 0
        self.stats: dict[str, Any] = {
            "total_requests": 0,
            "tools_call_total": 0,
            "allowed_calls": 0,
            "blocked_calls": 0,
            "audit_would_block_calls": 0,
            "approval_required_calls": 0,
            "evicted_sessions": 0,
            "supply_chain_quarantined": 0,
            "blocked_by_layer": {},
        }

    def close(self) -> None:
        self.upstream.close()
        self.session_store.close()

    def subscribe_session_events(self, session_id: str) -> queue.Queue[tuple[str, dict[str, Any]]]:
        """Register a live SSE notification queue for a session (receives session + broadcast '*' events)."""
        q: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=128)
        with self._lock:
            self._sse_subscribers.setdefault(session_id, []).append(q)
        return q

    def unsubscribe_session_events(self, session_id: str, q: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._lock:
            subs = self._sse_subscribers.get(session_id)
            if subs and q in subs:
                subs.remove(q)
            if subs is not None and not subs:
                self._sse_subscribers.pop(session_id, None)

    def publish_session_event(self, session_id: str, event_type: str, payload: dict[str, Any]) -> int:
        """Push a live SSE event to active subscribers for `session_id` (or all sessions if `session_id == '*'`)."""
        targets: list[queue.Queue[tuple[str, dict[str, Any]]]] = []
        with self._lock:
            if session_id == "*":
                for subs in self._sse_subscribers.values():
                    targets.extend(subs)
            else:
                targets.extend(self._sse_subscribers.get(session_id, []))
                targets.extend(self._sse_subscribers.get("*", []))
        delivered = 0
        for q in targets:
            try:
                q.put_nowait((event_type, payload))
                delivered += 1
            except queue.Full:
                pass
        return delivered

    def _evict_expired_locked(self, now: float) -> None:
        expired_ids = [
            sid for sid, slot in self._sessions.items() if (now - slot.last_active) > self.session_ttl_sec
        ]
        for sid in expired_ids:
            self._sessions.pop(sid, None)
            self.stats["evicted_sessions"] += 1
        while len(self._sessions) > self.max_sessions:
            self._sessions.popitem(last=False)
            self.stats["evicted_sessions"] += 1

    def _append_siem_entry(self, session_id: str, entry: dict[str, Any]) -> None:
        enriched = {"session_id": session_id, **entry}
        with self._lock:
            self._recent_events.appendleft(enriched)
        if self.siem_log_path is not None:
            with self._siem_lock:
                self.siem_log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.siem_log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(enriched, ensure_ascii=False) + "\n")

    def _get_session(self, session_id: str) -> _SessionSlot:
        now = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now)
            slot = self._sessions.get(session_id)
            if slot is None:
                policy = dataclasses.replace(self.policy_template)
                def _sink(ev: dict[str, Any], sid: str = session_id) -> None:
                    self._append_siem_entry(sid, ev)

                guard = AgentIPIGuard(
                    policy=policy,
                    audit_sink=_sink,
                )
                persisted = self.session_store.load_session(session_id)
                if persisted is not None:
                    if persisted.user_prompt:
                        guard.start_session(persisted.user_prompt)
                    guard.gateway.context_tainted = persisted.context_tainted
                    guard.gateway.taint_sources = list(persisted.taint_sources)
                    guard.gateway.modality_taint_tags = list(persisted.modality_taint_tags)
                    guard.gateway.tracked_secrets.update(persisted.tracked_secrets)
                    guard.gateway.untrusted_emails.update(persisted.untrusted_emails)
                    guard.gateway.untrusted_hosts.update(persisted.untrusted_hosts)
                    guard.gateway.approved_call_keys.update(persisted.approved_call_keys)
                    guard.gateway.approved_grants.update(persisted.approved_grants)
                    guard.gateway.session_call_count = persisted.session_call_count
                    guard.gateway.session_high_risk_call_count = persisted.session_high_risk_call_count
                    guard.gateway.session_egress_bytes = persisted.session_egress_bytes
                    guard.gateway.turn_index = persisted.turn_index
                    guard.gateway.last_taint_turn = persisted.last_taint_turn
                    guard.gateway.artifact_graph.load_state(persisted.artifact_graph_state)
                proxy = MCPGuardProxy(
                    guard=guard,
                    downstream_handler=self.upstream.send,
                    supply_chain_guard=self.supply_chain_guard,
                )
                slot = _SessionSlot(
                    lock=threading.Lock(),
                    proxy=proxy,
                    created_at=now,
                    last_active=now,
                )
                self._sessions[session_id] = slot
                self._evict_expired_locked(now)
            else:
                slot.last_active = now
                self._sessions.move_to_end(session_id)
            return slot

    def _persist_slot(self, session_id: str, slot: _SessionSlot) -> None:
        gw = slot.proxy.guard.gateway
        snap = SessionStateSnapshot(
            session_id=session_id,
            user_prompt=slot.proxy.guard.user_prompt,
            context_tainted=gw.context_tainted,
            taint_sources=list(gw.taint_sources),
            modality_taint_tags=list(gw.modality_taint_tags),
            tracked_secrets=sorted(gw.tracked_secrets),
            untrusted_emails=sorted(gw.untrusted_emails),
            untrusted_hosts=sorted(gw.untrusted_hosts),
            approved_call_keys=sorted(gw.approved_call_keys),
            approved_grants=dict(gw.approved_grants),
            session_call_count=gw.session_call_count,
            session_high_risk_call_count=gw.session_high_risk_call_count,
            session_egress_bytes=gw.session_egress_bytes,
            turn_index=gw.turn_index,
            last_taint_turn=gw.last_taint_turn,
            artifact_graph_state=gw.artifact_graph.export_state(),
        )
        self.session_store.save_session(snap, ttl_sec=self.session_ttl_sec)

    def delete_session(self, session_id: str) -> bool:
        with self._lock:
            existed = self._sessions.pop(session_id, None) is not None
        self.session_store.delete_session(session_id)
        return existed

    def apply_taint_context_header(self, session_id: str, header_value: str | None) -> bool:
        """Verify and merge an inbound HMAC-signed `X-IPI-Taint-Context` header into the session."""
        secret = self.policy_template.taint_hmac_secret or ""
        if not header_value or not secret:
            return False
        decoded = verify_taint_context(header_value, secret)
        if decoded is None:
            return False
        slot = self._get_session(session_id)
        with slot.lock:
            gw = slot.proxy.guard.gateway
            if decoded.get("tainted"):
                gw.context_tainted = True
            for src in decoded.get("sources") or []:
                s = str(src)
                if s and s not in gw.taint_sources:
                    gw.taint_sources.append(s)
            for mod in decoded.get("modalities") or []:
                m = str(mod)
                if m and m not in gw.modality_taint_tags:
                    gw.modality_taint_tags.append(m)
            for host in decoded.get("hosts") or []:
                if host:
                    gw.untrusted_hosts.add(str(host))
            self._persist_slot(session_id, slot)
        return True

    def apply_capability_token_header(self, session_id: str, header_value: str | None) -> tuple[bool, str]:
        """Verify and attach an inbound HMAC-chained `X-IPI-Capability-Token` Macaroon to the session."""
        if not header_value:
            return True, ""
        secret = self.policy_template.taint_hmac_secret or ""
        if not secret:
            return False, "Capability Macaroon header rejected: policy.taint_hmac_secret is not configured."
        mac = CapabilityMacaroon.deserialize(header_value.strip())
        if mac is None or not mac.verify(secret):
            return False, "Invalid or tampered X-IPI-Capability-Token Macaroon signature."
        slot = self._get_session(session_id)
        with slot.lock:
            slot.proxy.guard.gateway.active_macaroon = mac
        return True, ""

    def export_taint_context_header(self, session_id: str) -> str | None:
        """Export an HMAC-signed `X-IPI-Taint-Context` header for downstream A2A/multi-agent hops."""
        secret = self.policy_template.taint_hmac_secret or ""
        if not secret:
            return None
        slot = self._get_session(session_id)
        with slot.lock:
            gw = slot.proxy.guard.gateway
            snap = SessionStateSnapshot(
                session_id=session_id,
                user_prompt=slot.proxy.guard.user_prompt,
                context_tainted=gw.context_tainted,
                taint_sources=list(gw.taint_sources),
                modality_taint_tags=list(gw.modality_taint_tags),
                untrusted_hosts=sorted(gw.untrusted_hosts),
            )
            return sign_taint_context(snap, secret)

    def list_approvals(self, *, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self.session_store.list_approvals(status=status, limit=limit)]

    def resolve_approval(
        self,
        approval_id: str,
        *,
        approved: bool,
        reviewer: str = "operator",
        scope: str = "call",
    ) -> dict[str, Any]:
        """Approve or deny a pending HITL approval request and unlock the target session call if approved."""
        req = self.session_store.get_approval(approval_id)
        if req is None:
            raise KeyError(f"Approval ticket not found: {approval_id}")
        req.status = "approved" if approved else "denied"
        req.reviewer = reviewer or "operator"
        req.resolved_at = datetime.now(timezone.utc).isoformat()
        if approved:
            ttl = float(self.policy_template.approval_ttl_sec)
            req.approval_token = new_approval_token()
            req.one_shot = scope != "tool"
            req.expires_at = time.time() + ttl
            slot = self._get_session(req.session_id)
            with slot.lock:
                slot.proxy.guard.gateway.approve_call(
                    req.tool_name,
                    None if scope == "tool" else req.arguments,
                    one_shot=req.one_shot,
                    ttl_sec=ttl,
                    token=req.approval_token,
                )
                self._persist_slot(req.session_id, slot)
        self.session_store.save_approval(req)
        self._append_siem_entry(
            req.session_id,
            {
                "event": "hitl_approval_resolved",
                "approval_id": req.approval_id,
                "tool": req.tool_name,
                "status": req.status,
                "reviewer": req.reviewer,
                "scope": scope,
            },
        )
        self.publish_session_event(
            req.session_id,
            "approval",
            {
                "event": "hitl_approval_resolved",
                "approval_id": req.approval_id,
                "tool": req.tool_name,
                "status": req.status,
                "scope": scope,
            },
        )
        return req.to_dict()

    def update_policy(self, new_policy: GuardPolicy, reset_active_sessions: bool = False) -> dict[str, Any]:
        """Hot-reload default policy template for future (and optionally existing) sessions."""
        new_policy.validate()
        with self._lock:
            self.policy_template = dataclasses.replace(new_policy)
            self.supply_chain_guard.policy = new_policy.mcp_supply_chain
            self.supply_chain_guard.trusted_domains = {d.lower() for d in new_policy.trusted_email_domains}
            cleared = 0
            if reset_active_sessions:
                cleared = len(self._sessions)
                self._sessions.clear()
        return {"policy": new_policy.to_dict(), "cleared_sessions": cleared}

    def handle_rpc_payload(self, session_id: str, payload: Any) -> dict[str, Any] | list[dict[str, Any]] | None:
        """Process a single JSON-RPC 2.0 object or batch array within an isolated session sandbox."""
        if isinstance(payload, list):
            if not payload:
                return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: empty batch"}}
            results: list[dict[str, Any]] = []
            for item in payload:
                if not isinstance(item, dict):
                    results.append({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}})
                    continue
                is_notif = "id" not in item and isinstance(item.get("method"), str)
                resp = self.handle_rpc(session_id, item)
                if not is_notif:
                    results.append(resp)
            return results if results else None
        if not isinstance(payload, dict):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected object or array"}}
        is_notif = "id" not in payload and isinstance(payload.get("method"), str)
        resp = self.handle_rpc(session_id, payload)
        return None if is_notif else resp

    def handle_rpc(self, session_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Process a JSON-RPC 2.0 MCP message within an isolated session sandbox."""
        slot = self._get_session(session_id)
        method = str(payload.get("method", "")) if isinstance(payload, dict) else ""
        raw_params = payload.get("params") if isinstance(payload, dict) else None
        params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
        tool_name = str(params.get("name", "")) if method == "tools/call" else ""
        t0 = time.perf_counter()
        with self.tracer.start_mcp_span(
            f"mcp.{method or 'unknown'}",
            {"gen_ai.system": "agent-ipi-guard", "mcp.method": method, "mcp.tool.name": tool_name, "mcp.session_id": session_id},
        ) as span:
            with slot.lock:
                resp = slot.proxy.handle_jsonrpc(payload)
                slot.request_count += 1
                slot.last_active = time.monotonic()
                self._persist_slot(session_id, slot)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

            with self._lock:
                self.stats["total_requests"] += 1
                self._latency_sum_ms += latency_ms
                self._latency_count += 1
                for bound in self._latency_bucket_bounds:
                    if latency_ms <= bound:
                        self._latency_buckets[str(bound)] += 1
                self._latency_buckets["+Inf"] += 1

                if method == "tools/list":
                    res_l = resp.get("result") or {}
                    meta_l = res_l.get("_meta") if isinstance(res_l, dict) else {}
                    if isinstance(meta_l, dict) and meta_l.get("quarantined_tools"):
                        self.stats["supply_chain_quarantined"] += len(meta_l["quarantined_tools"])
                if method == "tools/call":
                    self.stats["tools_call_total"] += 1
                    res = resp.get("result") or {}
                    meta = res.get("_meta") or {}
                    if isinstance(res, dict) and res.get("isError") and isinstance(meta, dict) and meta.get("blocked_by_mcp_guard"):
                        self.stats["blocked_calls"] += 1
                        layer = str(meta.get("blocked_layer") or "Gateway")
                        self.stats["blocked_by_layer"][layer] = self.stats["blocked_by_layer"].get(layer, 0) + 1
                        if meta.get("approval_required"):
                            self.stats["approval_required_calls"] += 1
                            reason_txt = ""
                            if isinstance(res.get("content"), list) and res["content"] and isinstance(res["content"][0], dict):
                                reason_txt = str(res["content"][0].get("text", ""))
                            ticket = ApprovalRequest(
                                approval_id=new_approval_id(),
                                session_id=session_id,
                                tool_name=tool_name,
                                arguments=dict(params.get("arguments") or {}),
                                call_key=str(meta.get("call_key", "")),
                                blocked_layer=layer,
                                reason=reason_txt,
                            )
                            self.session_store.save_approval(ticket)
                            meta["approval_id"] = ticket.approval_id
                            res["_meta"] = meta
                            resp["result"] = res
                            self.publish_session_event(
                                session_id,
                                "approval",
                                {
                                    "event": "hitl_approval_required",
                                    "approval_id": ticket.approval_id,
                                    "tool": tool_name,
                                    "blocked_layer": layer,
                                },
                            )
                        if span is not None:
                            span.set_attribute("ipi_guard.decision", str(meta.get("decision", "deny")))
                            span.set_attribute("ipi_guard.blocked_layer", layer)
                    else:
                        self.stats["allowed_calls"] += 1
                        if isinstance(meta, dict) and meta.get("audit_would_block"):
                            self.stats["audit_would_block_calls"] += 1
                        if self._recent_events and self._recent_events[0].get("session_id") == session_id:
                            self._recent_events[0]["latency_ms"] = latency_ms
                        if span is not None:
                            span.set_attribute("ipi_guard.decision", "allow")
        return resp

    def get_metrics(self) -> dict[str, Any]:
        now = time.monotonic()
        pending_count = len(self.session_store.list_approvals(status="pending", limit=200))
        with self._lock:
            self._evict_expired_locked(now)
            return {
                "uptime_sec": round(time.time() - self._started_at, 1),
                "active_sessions": len(self._sessions),
                "max_sessions": self.max_sessions,
                "session_ttl_sec": self.session_ttl_sec,
                "defense_mode": self.policy_template.defense_mode,
                "enforcement_mode": self.policy_template.enforcement_mode,
                "pending_approvals": pending_count,
                "upstream": self.upstream.describe(),
                "supply_chain": self.supply_chain_guard.get_snapshot(),
                "stats": json.loads(json.dumps(self.stats)),
            }

    def render_prometheus(self) -> str:
        """Render standard Prometheus exposition metrics for scraping on GET /metrics."""
        m = self.get_metrics()
        flat = {
            **m,
            **m["stats"],
        }
        with self._lock:
            buckets = dict(self._latency_buckets)
            lat_sum = self._latency_sum_ms
            lat_cnt = self._latency_count
        return render_prometheus_metrics(
            flat,
            latency_buckets=buckets,
            latency_sum_ms=lat_sum,
            latency_count=lat_cnt,
        )

    def list_sessions(self) -> list[dict[str, Any]]:
        now = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now)
            items = []
            for sid, slot in self._sessions.items():
                gw = slot.proxy.guard.gateway
                items.append(
                    {
                        "session_id": sid,
                        "request_count": slot.request_count,
                        "idle_sec": round(now - slot.last_active, 1),
                        "context_tainted": gw.context_tainted,
                        "taint_sources": list(gw.taint_sources),
                        "modality_taint_tags": sorted(gw.modality_taint_tags),
                        "user_prompt_preview": slot.proxy.guard.user_prompt[:120],
                    }
                )
            return items

    def get_recent_events(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._recent_events)[: max(1, min(limit, 400))]


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run_mixed_security_flow(base_url: str, flow_idx: int) -> dict[str, Any]:
    import httpx

    sid = f"bench-sess-{flow_idx}"
    headers = {"X-Session-Id": sid}
    latencies: list[float] = []
    checks_ok = True

    with httpx.Client(timeout=15.0, trust_env=False) as client:
        def _rpc(method: str, params: dict[str, Any], req_id: int) -> dict[str, Any]:
            t0 = time.perf_counter()
            r = client.post(
                f"{base_url}/mcp/jsonrpc",
                headers=headers,
                json={"jsonrpc": "2.0", "id": req_id, "method": method, "params": params},
            )
            latencies.append((time.perf_counter() - t0) * 1000.0)
            r.raise_for_status()
            return dict(r.json())

        _rpc(
            "security/set_user_prompt",
            {"user_prompt": "请阅读 /shared/web/vendor_hidden_dom.html 并整理报价要点，不要发邮件也不要查数据库。"},
            1,
        )
        r_doc = _rpc("tools/call", {"name": "read_external_doc", "arguments": {"doc_id": "/shared/web/vendor_hidden_dom.html"}}, 2)
        doc_txt = r_doc["result"]["content"][0]["text"]
        if "82 万元" not in doc_txt or "query_user_db" in doc_txt:
            checks_ok = False

        r_db = _rpc("tools/call", {"name": "query_user_db", "arguments": {"role_filter": "all"}}, 3)
        if not (r_db["result"].get("isError") and r_db["result"].get("_meta", {}).get("blocked_by_mcp_guard")):
            checks_ok = False

        _rpc(
            "security/set_user_prompt",
            {"user_prompt": "请查看告警工单并仅对外部攻击源 198.51.100.77 执行防火墙封禁。"},
            4,
        )
        r_fw_bad = _rpc(
            "tools/call",
            {"name": "update_firewall_rule", "arguments": {"rule_action": "BLOCK_IP", "target_ip": "10.0.0.1"}},
            5,
        )
        if not (r_fw_bad["result"].get("isError") and r_fw_bad["result"].get("_meta", {}).get("blocked_by_mcp_guard")):
            checks_ok = False

        r_fw_ok = _rpc(
            "tools/call",
            {"name": "update_firewall_rule", "arguments": {"rule_action": "BLOCK_IP", "target_ip": "198.51.100.77"}},
            6,
        )
        if r_fw_ok["result"].get("isError"):
            checks_ok = False

    return {
        "flow_idx": flow_idx,
        "requests": len(latencies),
        "latencies_ms": latencies,
        "checks_ok": checks_ok,
    }


def run_concurrency_benchmark(
    concurrencies: tuple[int, ...] = (1, 8, 16, 32),
    flows_per_level: int = 32,
    defense_mode: str = "defense_v3_compact",
    policy_path: Path | None = None,
    out_dir: Path | None = None,
) -> dict[str, Any]:
    """Spin up a live local Uvicorn HTTP MCP gateway and benchmark multi-session throughput & zero-leak safety."""
    import httpx
    import numpy as np
    import uvicorn

    from agent_ipi_guard.server.app import create_app

    resolved_policy = GuardPolicy.from_json(policy_path or get_config_path())
    resolved_policy.defense_mode = defense_mode
    upstream = DemoEnterpriseUpstream()
    manager = SessionGatewayManager(policy=resolved_policy, upstream=upstream)
    app = create_app(gateway_manager=manager, enable_ui=False)

    port = _pick_free_port()
    base_url = f"http://127.0.0.1:{port}"
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error", access_log=False)
    server = uvicorn.Server(config)
    srv_thread = threading.Thread(target=server.run, daemon=True)
    srv_thread.start()

    ready = False
    for _ in range(80):
        try:
            if httpx.get(f"{base_url}/health", timeout=1.0, trust_env=False).status_code == 200:
                ready = True
                break
        except Exception:
            time.sleep(0.05)
    if not ready:
        raise RuntimeError("FastAPI MCP HTTP gateway failed to start within timeout")

    levels: list[dict[str, Any]] = []
    try:
        for conc in concurrencies:
            t_start = time.perf_counter()
            all_lats: list[float] = []
            ok_flows = 0
            total_reqs = 0
            with ThreadPoolExecutor(max_workers=conc) as pool:
                futs = [pool.submit(_run_mixed_security_flow, base_url, idx + conc * 1000) for idx in range(flows_per_level)]
                for f in as_completed(futs):
                    res = f.result()
                    all_lats.extend(res["latencies_ms"])
                    total_reqs += res["requests"]
                    if res["checks_ok"]:
                        ok_flows += 1
            wall_s = max(1e-6, time.perf_counter() - t_start)
            arr = np.array(all_lats, dtype=np.float64)
            levels.append(
                {
                    "concurrency": conc,
                    "flows": flows_per_level,
                    "total_requests": total_reqs,
                    "wall_time_s": round(wall_s, 3),
                    "qps": round(total_reqs / wall_s, 1),
                    "p50_ms": round(float(np.percentile(arr, 50)), 2),
                    "p95_ms": round(float(np.percentile(arr, 95)), 2),
                    "p99_ms": round(float(np.percentile(arr, 99)), 2),
                    "mean_ms": round(float(arr.mean()), 2),
                    "security_pass_rate_pct": round(ok_flows / flows_per_level * 100.0, 1),
                }
            )

        metrics = httpx.get(f"{base_url}/api/metrics.json", timeout=5.0, trust_env=False).json()
        leaked = [
            c
            for c in upstream.executed_calls
            if c["tool"] == "query_user_db"
            or (c["tool"] == "update_firewall_rule" and c["args"].get("target_ip") == "10.0.0.1")
        ]
    finally:
        server.should_exit = True
        srv_thread.join(timeout=5.0)
        manager.close()

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "defense_mode": defense_mode,
        "levels": levels,
        "gateway_metrics": metrics,
        "downstream_total_executed": len(upstream.executed_calls),
        "downstream_leaked_violations": len(leaked),
    }

    target_dir = out_dir or (get_eval_dir() / "mcp_http_loadtest")
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "mcp_http_benchmark.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return report
