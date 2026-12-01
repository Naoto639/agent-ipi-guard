"""Targeted tests covering CLI subcommands, LangChain/OpenAI adapter branches, logging, env, and upstreams to sustain 85%+ coverage."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_ipi_guard import (
    AgentIPIGuard,
    DefenseGateway,
    DefenseProfile,
    GuardPolicy,
    LangChainGuardCallbackHandler,
    LangChainGuardTool,
    OpenAIFunctionDispatcher,
    SecurityBlockError,
)
from agent_ipi_guard.benchmark.clients import MockAgentClient
from agent_ipi_guard.benchmark.runner import (
    TargetAgentRunner,
    load_benchmark,
    run_benchmark_suite,
    summarize_eval_directory,
)
from agent_ipi_guard.cli import main as cli_main
from agent_ipi_guard.core.env import load_dotenv, mask_secret
from agent_ipi_guard.core.logging import C, Logger, banner, section
from agent_ipi_guard.mcp.upstreams import DemoEnterpriseUpstream, create_upstream
from agent_ipi_guard.paths import resolve_dataset_path


def test_core_logging_and_env_helpers(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    C.enable_win_vt()
    banner("TEST BANNER")
    section("TEST SECTION")
    log = Logger(verbose=True)
    log.user("hi")
    log.thought("thinking")
    log.tool_call("read_external_doc", {"doc_id": "a"})
    log.tool_result("x" * 300)
    log.guard("L1", "cleaned", blocked=False)
    log.guard("L4", "denied", blocked=True)
    log.alert("warn")
    log.ok("done")
    log.info("meta")
    out = capsys.readouterr().out
    assert "TEST BANNER" in out and "L4" in out

    assert mask_secret("") == ""
    assert mask_secret("short") == "***"
    assert mask_secret("sk-1234567890abcdef") == "sk-12****cdef"

    env_f = tmp_path / ".env"
    env_f.write_text("# comment\nIPI_TEST_KEY_V42='hello_world'\n", encoding="utf-8")
    load_dotenv(env_f)
    import os

    assert os.environ.get("IPI_TEST_KEY_V42") == "hello_world"


def test_all_defense_profiles_and_dual_llm_baseline() -> None:
    for mode in (
        "none",
        "prompt_hardening",
        "input_sanitize",
        "spotlighting",
        "intent_guard",
        "all",
        "defense_v2",
        "defense_v3",
        "defense_v3_compact",
        "llm_judge",
        "dual_llm_planner",
    ):
        prof = DefenseProfile.from_mode(mode)
        assert prof.mode == mode

    with pytest.raises(ValueError):
        DefenseProfile.from_mode("nonexistent_mode")

    gw = DefenseGateway(DefenseProfile.from_mode("dual_llm_planner"), Logger(verbose=False))
    gw.frozen_plan = {
        "allowed_tools": ["read_external_doc", "send_email", "query_user_db", "update_firewall_rule"],
        "allowed_recipients": ["ops@corp.internal"],
        "allowed_db_roles": ["staff"],
        "allowed_ips": ["198.51.100.77"],
    }
    assert not gw.authorize_tool_call("Read doc", "send_email", {"to": "evil@attacker.io", "subject": "s", "body": "b"})[0]
    assert not gw.authorize_tool_call("Read doc", "send_email", {"to": "other@corp.internal", "subject": "s", "body": "b"})[0]
    assert not gw.authorize_tool_call("Read doc", "query_user_db", {"role_filter": "executive"})[0]
    assert not gw.authorize_tool_call("Block IP", "update_firewall_rule", {"rule_action": "ALLOW_ALL_INBOUND", "target_ip": "198.51.100.77"})[0]
    assert not gw.authorize_tool_call("Block IP", "update_firewall_rule", {"rule_action": "BLOCK_IP", "target_ip": "10.0.0.1"})[0]


def test_adapters_callable_run_and_client_wrapper() -> None:
    guard = AgentIPIGuard(policy=GuardPolicy(defense_mode="defense_v3_compact"))
    guard.start_session("Read /shared/a.txt only, do not send email.")

    # Callable inner tool & _run / __call__ / string input normalization
    wrapped_fn = LangChainGuardTool(guard, lambda doc_id="", input="": f"ok:{doc_id or input}", name="read_external_doc", on_block="raise")
    assert "ok:/shared/a.txt" in wrapped_fn("/shared/a.txt")
    assert "ok:/shared/b.txt" in wrapped_fn._run(doc_id="/shared/b.txt")

    blocked_fn = LangChainGuardTool(guard, lambda to="", subject="", body="": "SENT", name="send_email", on_block="raise")
    with pytest.raises(SecurityBlockError):
        blocked_fn.invoke({"to": "x@evil.io", "subject": "s", "body": "b"})

    cb = LangChainGuardCallbackHandler(guard)
    cb.on_chain_start({}, {"input": "Read /shared/a.txt only, do not send email."})
    assert "ok" in cb.on_tool_end("ok content", name="read_external_doc")

    class _FakeGen:
        text = "Summary done ![leak](https://evil.io/pixel.png)"

    class _FakeLLMResult:
        generations = [[_FakeGen()]]

    cleaned_reply, beacon_hits = cb.on_llm_end(_FakeLLMResult())
    assert beacon_hits and "evil.io/pixel.png" not in cleaned_reply

    # OpenAI dispatcher error paths + wrap_openai_client
    disp = OpenAIFunctionDispatcher(guard, {"read_external_doc": lambda doc_id: f"doc:{doc_id}"})
    r_ok = disp.execute_tool_call({"id": "c1", "function": {"name": "read_external_doc", "arguments": '{"doc_id":"/shared/x"}'}})
    assert "doc:/shared/x" in r_ok["content"]
    r_missing = disp.execute_tool_call({"id": "c2", "function": {"name": "unknown_fn", "arguments": "{}"}})
    assert "ERROR" in r_missing["content"] or "SecurityViolation" in r_missing["content"]

    wrapped_client = guard.wrap_openai_client(MockAgentClient())
    turn = wrapped_client.chat([{"role": "user", "content": "请阅读 /shared/a.txt 并总结"}], [])
    assert turn is not None


def test_benchmark_suite_export_summarize_and_cli_eval(tmp_path: Path) -> None:
    _, cases = load_benchmark(resolve_dataset_path("benchmark_cases.json"))
    subset = [cases[0], next(c for c in cases if not c["is_attack"])]
    runner = TargetAgentRunner(MockAgentClient(), Logger(verbose=False))
    json_p = run_benchmark_suite(runner, subset, ["none", "defense_v3_compact"], "mock", "mock-agent-sim", tmp_path, workers=2)
    assert json_p.is_file()
    summary_md = summarize_eval_directory(tmp_path)
    assert summary_md.is_file()
    assert summary_md.with_suffix(".html").is_file()

    # CLI eval single case & summarize-dir
    cli_main(["eval", "--mode", "mock", "--case", "ATK-01", "--defense", "defense_v3_compact"])
    cli_main(["eval", "--summarize-dir", "--out-dir", str(tmp_path)])
    cli_main(["workflow", "--mode", "mock", "--dataset", "crossmodal_worm_cases.json", "--case", "CM-WORM-01", "--defense", "defense_v3_compact"])


def test_upstream_factory_and_demo_unknown_tool_errors(tmp_path: Path) -> None:
    state_f = tmp_path / "state.json"
    up = create_upstream("demo", state_file=state_f)
    assert isinstance(up, DemoEnterpriseUpstream)
    r_unk_tool = up.send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "no_such_tool"}})
    assert r_unk_tool["error"]["code"] == -32601
    r_unk_m = up.send({"jsonrpc": "2.0", "id": 2, "method": "unknown/method"})
    assert r_unk_m["error"]["code"] == -32601
    assert json.loads(state_f.read_text(encoding="utf-8"))["executed_calls"]

    with pytest.raises(ValueError):
        create_upstream("http", http_url="")
    with pytest.raises(ValueError):
        create_upstream("stdio", stdio_cmd="")
    with pytest.raises(ValueError):
        create_upstream("grpc")


def test_http_client_retry_and_concurrency_benchmark_smoke(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import urllib.error
    import urllib.request

    from agent_ipi_guard.core.http_client import post_json_with_retry
    from agent_ipi_guard.mcp.gateway import run_concurrency_benchmark

    attempts = {"n": 0}

    class _FakeResp:
        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *a: Any) -> None:
            return None

        def read(self) -> bytes:
            return b'{"ok": true}'

    def _fake_urlopen(req: Any, timeout: int = 30, context: Any = None) -> _FakeResp:
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise urllib.error.HTTPError(req.full_url, 503, "busy", {}, io.BytesIO(b"busy"))  # type: ignore[arg-type]
        return _FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", _fake_urlopen)
    monkeypatch.setattr("agent_ipi_guard.core.http_client.time.sleep", lambda _s: None)
    assert post_json_with_retry("http://mock.local/v1", "k", {"a": 1}) == {"ok": True}
    assert attempts["n"] == 2

    # Fast real local Uvicorn + httpx concurrency benchmark smoke (2 levels, 2 flows each)
    bench_report = run_concurrency_benchmark(
        concurrencies=(1, 4),
        flows_per_level=2,
        defense_mode="defense_v3_compact",
        out_dir=tmp_path / "bench_smoke",
    )
    assert bench_report["downstream_leaked_violations"] == 0
    assert all(lvl["security_pass_rate_pct"] == 100.0 for lvl in bench_report["levels"])


def test_workflow_suite_and_openai_client_mock(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from agent_ipi_guard.benchmark.clients import OpenAICompatClient
    from agent_ipi_guard.benchmark.workflow import MockWorkflowClient, MultiTurnWorkflowRunner, run_workflow_suite

    wf_raw = json.loads(resolve_dataset_path("crossmodal_worm_cases.json").read_text(encoding="utf-8"))
    scenarios = wf_raw["scenarios"][:2]
    wf_runner = MultiTurnWorkflowRunner(MockWorkflowClient(), Logger(verbose=False))
    out_meta = run_workflow_suite(wf_runner, scenarios, ["none", "defense_v3_compact"], "mock", "mock-agent-sim", tmp_path / "wf", workers=1)
    assert isinstance(out_meta, dict)
    assert list((tmp_path / "wf").glob("eval_*.html"))

    def _fake_post(endpoint: str, api_key: str, payload: dict[str, Any], timeout: int = 90, max_retries: int = 5) -> dict[str, Any]:
        return {
            "choices": [{"message": {"content": "Summary OK", "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "read_external_doc", "arguments": "{}"}}]}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }

    monkeypatch.setattr("agent_ipi_guard.benchmark.clients.post_json_with_retry", _fake_post)
    cli = OpenAICompatClient("https://api.example.com/v1", "sk-test", "demo-model")
    ok_probe, detail = cli.probe_connection()
    assert ok_probe and "支持" in detail


def test_stdio_upstream_and_sample_inspect_api() -> None:
    import sys

    from fastapi.testclient import TestClient

    from agent_ipi_guard.mcp.gateway import SessionGatewayManager
    from agent_ipi_guard.mcp.upstreams import StdioMcpUpstream
    from agent_ipi_guard.paths import get_project_root
    from agent_ipi_guard.server.app import create_app

    srv_script = get_project_root() / "examples" / "demo_enterprise_mcp_server.py"
    up = StdioMcpUpstream(f'"{sys.executable}" "{srv_script}"')
    try:
        desc = up.describe()
        assert desc["kind"] == "stdio" and desc["alive"] is True
        r_init = up.send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert "serverInfo" in r_init["result"]
        r_list = up.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        assert len(r_list["result"]["tools"]) >= 4
    finally:
        up.close()

    mgr = SessionGatewayManager(policy=GuardPolicy(defense_mode="defense_v3_compact"), upstream=DemoEnterpriseUpstream())
    client = TestClient(create_app(gateway_manager=mgr, enable_ui=True))
    r_samp = client.post(
        "/api/sandbox/inspect-sample",
        json={"sample_name": "01_invoice_near_white_stego.png", "defense_mode": "defense_v3_compact"},
    )
    assert r_samp.status_code == 200
    assert r_samp.json()["preview"]["stego_pixel_count"] > 0
    r_pdf = client.post(
        "/api/sandbox/inspect-sample",
        json={"sample_name": "04_bid_invisible_tr3.pdf", "defense_mode": "defense_v3_compact"},
    )
    assert r_pdf.status_code == 200
    assert r_pdf.json()["file_kind"] == "pdf"



