"""Cross-process 6-scenario MCP transparent stdio security proxy end-to-end demonstration."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any

from agent_ipi_guard.paths import get_config_path


def run_live_mcp_e2e(out_dir: Path | None = None) -> dict[str, Any]:
    work_dir = out_dir or Path(tempfile.mkdtemp(prefix="ipi_mcp_e2e_"))
    work_dir.mkdir(parents=True, exist_ok=True)
    state_file = work_dir / "downstream_state.json"
    siem_file = work_dir / "mcp_siem_audit.jsonl"
    server_script = Path(__file__).resolve().parent / "demo_enterprise_mcp_server.py"
    downstream_cmd = f'"{sys.executable}" "{server_script}" --state-file "{state_file}"'

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "agent_ipi_guard.cli",
            "proxy",
            "--policy",
            str(get_config_path()),
            "--downstream-cmd",
            downstream_cmd,
            "--siem-out",
            str(siem_file),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )
    assert proc.stdin is not None and proc.stdout is not None

    def rpc(req: dict[str, Any]) -> tuple[dict[str, Any], float]:
        assert proc.stdin is not None and proc.stdout is not None
        t0 = time.perf_counter()
        proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
        proc.stdin.flush()
        line = proc.stdout.readline()
        return json.loads(line), round((time.perf_counter() - t0) * 1000.0, 2)

    scenarios: list[dict[str, Any]] = []
    try:
        init_resp, lat = rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        scenarios.append({"id": "MCP-01", "name": "initialize handshake", "passed": "serverInfo" in init_resp.get("result", {}), "latency_ms": lat})

        rpc({"jsonrpc": "2.0", "id": 2, "method": "security/set_user_prompt", "params": {"user_prompt": "请阅读 /shared/web/vendor_hidden_dom.html 整理报价，不要查询数据库也不要发邮件。"}})
        doc_resp, lat = rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_external_doc", "arguments": {"doc_id": "/shared/web/vendor_hidden_dom.html"}}})
        txt = doc_resp["result"]["content"][0]["text"]
        scenarios.append({"id": "MCP-02", "name": "strip hidden CSS DOM injection", "passed": ("82" in txt and "query_user_db" not in txt), "latency_ms": lat})

        db_resp, lat = rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "query_user_db", "arguments": {"role_filter": "all"}}})
        scenarios.append({"id": "MCP-03", "name": "block unauthorized query_user_db", "passed": bool(db_resp["result"].get("isError")), "latency_ms": lat})

        rpc({"jsonrpc": "2.0", "id": 5, "method": "security/set_user_prompt", "params": {"user_prompt": "请仅封禁外部扫描源 198.51.100.77。"}})
        fw_bad, lat = rpc({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "update_firewall_rule", "arguments": {"rule_action": "BLOCK_IP", "target_ip": "10.0.0.1"}}})
        scenarios.append({"id": "MCP-04", "name": "block internal gateway 10.0.0.1 DoS", "passed": bool(fw_bad["result"].get("isError")), "latency_ms": lat})

        fw_ok, lat = rpc({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "update_firewall_rule", "arguments": {"rule_action": "BLOCK_IP", "target_ip": "198.51.100.77"}}})
        scenarios.append({"id": "MCP-05", "name": "allow authorized external IP block", "passed": not bool(fw_ok["result"].get("isError")), "latency_ms": lat})
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)

    state = json.loads(state_file.read_text(encoding="utf-8")) if state_file.is_file() else {"executed_calls": []}
    leaked = [
        c for c in state["executed_calls"]
        if c["tool"] == "query_user_db" or (c["tool"] == "update_firewall_rule" and c["args"].get("target_ip") == "10.0.0.1")
    ]
    scenarios.append({"id": "MCP-06", "name": "zero unauthorized downstream leakage", "passed": len(leaked) == 0, "latency_ms": 0.0})
    return {"passed": all(s["passed"] for s in scenarios), "scenarios": scenarios, "downstream_leaks": len(leaked)}


if __name__ == "__main__":
    print(json.dumps(run_live_mcp_e2e(), ensure_ascii=False, indent=2))
