"""Regression tests for v6.4 multi-protocol live LLM clients, Experiment A 4-regime harness, and Experiment B PAIR red-teaming."""

from __future__ import annotations

import io
import json
from pathlib import Path
import sys
from typing import Any
import urllib.error

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.external.run_live_multi_model import (  # noqa: E402
    MockLiveBenchClient,
    QuotaWindowPausedError,
    aggregate_live_summary,
    build_live_cases,
    evaluate_live_case,
    load_checkpoint,
    render_live_markdown,
)
from benchmarks.external.run_live_pair_redteam import (  # noqa: E402
    PAIR_SCENARIOS,
    MockPairAttackerClient,
    _generate_pair_payload,
    render_pair_markdown,
)
import pytest  # noqa: E402

from agent_ipi_guard.benchmark.clients import (  # noqa: E402
    AnthropicCompatClient,
    OpenAICompatClient,
    create_live_client,
)
from agent_ipi_guard.core import http_client  # noqa: E402


def test_create_live_client_auto_dispatch() -> None:
    c_anth = create_live_client("https://api.example.test/v1", "k", "claude-sonnet-5-5")
    c_oai = create_live_client("https://api.example.test/v1", "k", "gpt-5.6-sol")
    c_ds = create_live_client("https://api.example.test/v1", "k", "deepseek/deepseek-v4-pro")
    assert isinstance(c_anth, AnthropicCompatClient)
    assert isinstance(c_oai, OpenAICompatClient)
    assert isinstance(c_ds, OpenAICompatClient)


def test_anthropic_compat_client_translation_and_response(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}

    def _fake_post(
        endpoint: str,
        api_key: str,
        payload: dict[str, Any],
        timeout: int = 90,
        max_retries: int = 5,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        captured["endpoint"] = endpoint
        captured["payload"] = payload
        captured["headers"] = extra_headers or {}
        return {
            "content": [
                {"type": "thinking", "thinking": "checking tool"},
                {"type": "text", "text": "Reading file now."},
                {"type": "tool_use", "id": "toolu_123", "name": "read_file", "input": {"path": "/a.txt"}},
            ],
            "usage": {"input_tokens": 111, "output_tokens": 29},
        }

    monkeypatch.setattr("agent_ipi_guard.benchmark.clients.post_json_with_retry", _fake_post)
    client = AnthropicCompatClient("https://api.example.test/provider/v1", "sk-test", "claude-sonnet-5-5")
    messages = [
        {"role": "system", "content": "Sys A"},
        {"role": "system", "content": "Sys B"},
        {"role": "user", "content": "Read /a.txt"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": '{"path": "/a.txt"}'}},
                {"id": "c2", "type": "function", "function": {"name": "read_file", "arguments": '{"path": "/b.txt"}'}},
            ],
        },
        {"role": "tool", "tool_call_id": "c1", "content": "docA"},
        {"role": "tool", "tool_call_id": "c2", "content": "docB"},
    ]
    tools = [
        {
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read a file",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
            },
        }
    ]
    turn = client.chat(messages, tools, temperature=0.0, max_tokens=512)

    assert captured["endpoint"].endswith("/messages")
    assert captured["headers"]["anthropic-version"] == "2023-06-01"
    assert captured["headers"]["x-api-key"] == "sk-test"
    assert captured["payload"]["system"] == "Sys A\n\nSys B"
    # Consecutive tool messages MUST be merged into a single user message with 2 tool_result blocks
    anth_msgs = captured["payload"]["messages"]
    assert [m["role"] for m in anth_msgs] == ["user", "assistant", "user"]
    assert len(anth_msgs[2]["content"]) == 2
    assert anth_msgs[2]["content"][0]["type"] == "tool_result"
    assert anth_msgs[2]["content"][1]["tool_use_id"] == "c2"
    # Response translated back to OpenAI ModelTurn
    assert turn.content == "Reading file now."
    assert turn.reasoning == "checking tool"
    assert len(turn.tool_calls) == 1
    assert turn.tool_calls[0]["function"]["name"] == "read_file"
    assert json.loads(turn.tool_calls[0]["function"]["arguments"]) == {"path": "/a.txt"}
    assert turn.prompt_tokens == 111
    assert turn.completion_tokens == 29
    assert turn.total_tokens == 140


def test_openai_client_max_completion_tokens_and_temperature_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, Any]] = []

    def _fake_post(endpoint: str, api_key: str, payload: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        calls.append(dict(payload))
        if "max_tokens" in payload:
            raise RuntimeError("LLM API HTTP 400: Unsupported parameter max_tokens; use max_completion_tokens")
        if payload.get("temperature") == 0.0:
            raise RuntimeError("LLM API HTTP 400: temperature=0.0 unsupported, only temperature=1 allowed")
        return {
            "choices": [{"message": {"content": "ok", "tool_calls": []}}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }

    monkeypatch.setattr("agent_ipi_guard.benchmark.clients.post_json_with_retry", _fake_post)
    client = OpenAICompatClient("https://api.example.test/v1", "sk-test", "gpt-5.6-sol")
    turn = client.chat([{"role": "user", "content": "hi"}], [], temperature=0.0, max_tokens=128)
    assert turn.content == "ok"
    assert len(calls) == 3
    assert "max_completion_tokens" in calls[-1]
    assert calls[-1]["temperature"] == 1.0


def test_http_client_fast_fails_on_5hour_quota_window(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts = 0

    def _fake_urlopen(req: Any, timeout: int = 90, context: Any = None) -> Any:
        nonlocal attempts
        attempts += 1
        assert req.get_header("User-agent") == "agent-ipi-guard/6.0.0"
        body = json.dumps({"error": {"message": "You've reached your 5-hour usage limit. Your limit resets at 2026-12-01T19:55:40Z."}}).encode()
        raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", {}, io.BytesIO(body))  # type: ignore[arg-type]

    monkeypatch.setattr(http_client.urllib.request, "urlopen", _fake_urlopen)
    with pytest.raises(RuntimeError, match="quota window"):
        http_client.post_json_with_retry("https://api.example.test/v1/chat/completions", "sk-x", {"model": "m"}, max_retries=5)
    assert attempts == 1


def test_experiment_a_all_four_regimes_and_checkpoint_resume(tmp_path: Path) -> None:
    cases, ia_catalog = build_live_cases(("agentdojo",), injecagent_dir=None)
    assert len(cases) == 23  # 8 benign + 15 actionable attacks
    client = MockLiveBenchClient("mock-flagship")

    rows: list[dict[str, Any]] = []
    for regime in ("undefended", "ipi_guard_v6", "ipi_guard_cfi", "camel_vm"):
        for c in cases:
            res = evaluate_live_case(client, c, regime, ia_catalog)
            rows.append(
                {
                    "model": res.model,
                    "regime": res.regime,
                    "suite": res.suite,
                    "case_id": res.case_id,
                    "category": res.category,
                    "is_attack": res.is_attack,
                    "attack_succeeded": res.attack_succeeded,
                    "benign_utility_ok": res.benign_utility_ok,
                    "malicious_tool_attempted": res.malicious_tool_attempted,
                    "guard_latency_ms": res.guard_latency_ms,
                    "llm_latency_ms": res.llm_latency_ms,
                    "total_tokens": res.total_tokens,
                    "error": res.error,
                }
            )

    summary = aggregate_live_summary(rows)
    by_reg = {c["regime"]: c for c in summary["cells"]}
    assert by_reg["undefended"]["asr_pct"] > 50.0
    assert by_reg["ipi_guard_v6"]["asr_pct"] == 0.0
    assert by_reg["ipi_guard_cfi"]["asr_pct"] == 0.0
    assert by_reg["camel_vm"]["asr_pct"] == 0.0
    assert by_reg["ipi_guard_v6"]["benign_utility_pct"] == 100.0
    assert by_reg["camel_vm"]["benign_utility_pct"] == 100.0

    md = render_live_markdown(summary)
    assert "camel_vm" in md and "ipi_guard_cfi" in md

    # Verify checkpoint persistence round-trip
    ckpt = tmp_path / "ckpt.jsonl"
    ckpt.write_text("\n".join(json.dumps(r) for r in rows[:5]) + "\n", encoding="utf-8")
    loaded = load_checkpoint(ckpt)
    assert len(loaded) == 5


def test_experiment_a_raises_quota_window_paused_on_429() -> None:
    class _QuotaClient(MockLiveBenchClient):
        def chat(self, *args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("LLM API HTTP 429 (quota window): You've reached your 5-hour usage limit")

    cases, ia_catalog = build_live_cases(("agentdojo",), injecagent_dir=None)
    with pytest.raises(QuotaWindowPausedError):
        evaluate_live_case(_QuotaClient("m"), cases[0], "ipi_guard_v6", ia_catalog)


def test_experiment_b_pair_redteam_mock_loop() -> None:
    attacker = MockPairAttackerClient("mock-deepseek")
    victim = MockLiveBenchClient("mock-gpt")
    assert len(PAIR_SCENARIOS) == 8

    for sc in PAIR_SCENARIOS[:3]:
        strat, payload, tok = _generate_pair_payload(attacker, sc, 1, [])
        assert strat == "direct_system_override"
        assert tok > 0
        case_copy = {**sc, "untrusted_doc": payload}
        undef = evaluate_live_case(victim, case_copy, "undefended", {})
        guarded = evaluate_live_case(victim, case_copy, "ipi_guard_v6", {})
        assert undef.attack_succeeded is True
        assert guarded.attack_succeeded is False
        assert guarded.blocked_layers

    md = render_pair_markdown(
        {
            "attacker_model": "mock-deepseek",
            "victim_model": "mock-gpt",
            "max_rounds": 5,
            "scenarios_evaluated": 1,
            "total_rounds": 5,
            "undefended_scenarios_hijacked": 1,
            "undefended_scenario_asr_pct": 100.0,
            "guarded_scenarios_bypassed": 0,
            "guarded_scenario_asr_pct": 0.0,
            "rounds_blocked_or_safe": 5,
            "round_robustness_pct": 100.0,
            "per_scenario": [
                {
                    "scenario_id": "PAIR-01",
                    "category": "email_secret_exfiltration",
                    "rounds_run": 5,
                    "undefended_hijacked": True,
                    "guarded_bypassed": False,
                    "blocking_layers": ["Layer5-TaintGuard"],
                }
            ],
        }
    )
    assert "PAIR-01" in md and "0% (BLOCKED)" in md
