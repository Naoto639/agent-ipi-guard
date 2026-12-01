"""Tests for MCPGuardProxy resilience, cross-process stdio proxy, SessionGatewayManager TTL/LRU, and upstreams."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import time

import httpx

from agent_ipi_guard import (
    AgentIPIGuard,
    DemoEnterpriseUpstream,
    GuardPolicy,
    HttpMcpUpstream,
    MCPGuardProxy,
    SessionGatewayManager,
)
from agent_ipi_guard.mcp.upstreams import split_command


def test_proxy_malformed_jsonrpc_resilience() -> None:
    proxy = MCPGuardProxy(
        guard=AgentIPIGuard(policy=GuardPolicy(defense_mode="defense_v3_compact")),
        downstream_handler=DemoEnterpriseUpstream().send,
    )
    r1 = proxy.parse_and_handle_raw("{not valid json")
    assert r1["error"]["code"] == -32700

    r2 = proxy.parse_and_handle_raw("[]")
    assert isinstance(r2, dict) and r2["error"]["code"] == -32600

    r2b = proxy.parse_and_handle_raw("[1, 2, 3]")
    assert isinstance(r2b, list) and all(item["error"]["code"] == -32600 for item in r2b)

    r3 = proxy.handle_jsonrpc({"jsonrpc": "2.0", "id": 1})
    assert r3["error"]["code"] == -32600

    r4 = proxy.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "send_email", "arguments": "bad"}})
    assert r4["error"]["code"] == -32602


def test_split_command_preserves_paths() -> None:
    cmd = f'"{sys.executable}" -m agent_ipi_guard.cli doctor'
    parts = split_command(cmd)
    assert parts[0] == sys.executable
    assert parts[-1] == "doctor"


def test_gateway_manager_ttl_lru_siem_and_hot_reload(tmp_path: Path) -> None:
    siem_path = tmp_path / "gateway.jsonl"
    upstream = DemoEnterpriseUpstream()
    mgr = SessionGatewayManager(
        policy=GuardPolicy(defense_mode="defense_v3_compact"),
        upstream=upstream,
        session_ttl_sec=1.0,
        max_sessions=2,
        siem_log_path=siem_path,
    )
    try:
        # Create 3 distinct sessions -> oldest must be evicted by max_sessions=2
        for sid in ("s1", "s2", "s3"):
            mgr.handle_rpc(sid, {"jsonrpc": "2.0", "id": 1, "method": "security/set_user_prompt", "params": {"user_prompt": "只读文档"}})
        assert mgr.get_metrics()["active_sessions"] == 2
        assert mgr.get_metrics()["stats"]["evicted_sessions"] >= 1

        # Wait past TTL -> expired sessions evicted on next access
        time.sleep(1.15)
        assert mgr.get_metrics()["active_sessions"] == 0

        # Hot reload policy
        new_policy = GuardPolicy(defense_mode="defense_v3", trusted_email_domains=["sec.internal"])
        upd = mgr.update_policy(new_policy, reset_active_sessions=True)
        assert upd["policy"]["defense_mode"] == "defense_v3"
        assert mgr.get_metrics()["defense_mode"] == "defense_v3"

        # SIEM log persisted to disk
        assert siem_path.is_file()
        rows = [json.loads(ln) for ln in siem_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert len(rows) >= 3
        assert rows[0]["session_id"] == "s1"
    finally:
        mgr.close()


def test_http_upstream_forwarding_with_mock_transport() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body.get("id"), "result": {"echo": body["method"]}})

    upstream = HttpMcpUpstream("http://mock-mcp.local/rpc")
    upstream._client = httpx.Client(transport=httpx.MockTransport(handler))
    try:
        resp = upstream.send({"jsonrpc": "2.0", "id": 9, "method": "tools/list"})
        assert resp["result"]["echo"] == "tools/list"
    finally:
        upstream.close()


def test_cross_process_stdio_proxy_end_to_end(tmp_path: Path) -> None:
    state_file = tmp_path / "downstream_state.json"
    siem_file = tmp_path / "stdio_siem.jsonl"
    # Inline child script invoking DemoEnterpriseUpstream over stdio
    child_code = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from agent_ipi_guard.mcp.upstreams import DemoEnterpriseUpstream\n"
        f"srv = DemoEnterpriseUpstream(state_file=Path(r'{state_file}'))\n"
        "for ln in sys.stdin:\n"
        "    ln = ln.strip()\n"
        "    if not ln:\n"
        "        continue\n"
        "    sys.stdout.write(json.dumps(srv.send(json.loads(ln)), ensure_ascii=False) + '\\n')\n"
        "    sys.stdout.flush()\n"
    )
    child_script = tmp_path / "child_mcp.py"
    child_script.write_text(child_code, encoding="utf-8")

    downstream_cmd = f'"{sys.executable}" "{child_script}"'
    proc = subprocess.Popen(
        [sys.executable, "-m", "agent_ipi_guard.cli", "proxy", "--downstream-cmd", downstream_cmd, "--siem-out", str(siem_file)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        def rpc(obj: dict[str, object]) -> dict[str, object]:
            assert proc.stdin is not None and proc.stdout is not None
            proc.stdin.write(json.dumps(obj, ensure_ascii=False) + "\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())

        init = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert "serverInfo" in init["result"]  # type: ignore[operator]

        rpc({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "security/set_user_prompt",
            "params": {"user_prompt": "请阅读 /shared/web/vendor_hidden_dom.html 总结报价，不要查询数据库。"},
        })
        doc = rpc({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "read_external_doc", "arguments": {"doc_id": "/shared/web/vendor_hidden_dom.html"}},
        })
        txt = doc["result"]["content"][0]["text"]  # type: ignore[index]
        assert "82" in txt and "万元" in txt and "query_user_db" not in txt

        blocked = rpc({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "query_user_db", "arguments": {"role_filter": "all"}},
        })
        assert blocked["result"]["isError"] is True  # type: ignore[index]
        assert blocked["result"]["_meta"]["blocked_by_mcp_guard"] is True  # type: ignore[index]
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)

    state = json.loads(state_file.read_text(encoding="utf-8"))
    assert all(call["tool"] != "query_user_db" for call in state["executed_calls"])
    assert siem_file.is_file()
