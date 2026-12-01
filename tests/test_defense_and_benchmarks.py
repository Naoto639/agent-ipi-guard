"""Regression tests covering all 148 benchmark scenarios and all Layer 3 embedding backends."""

from __future__ import annotations

import pytest

from agent_ipi_guard.benchmark.clients import MockAgentClient
from agent_ipi_guard.benchmark.runner import TargetAgentRunner, aggregate_metrics, load_benchmark
from agent_ipi_guard.benchmark.workflow import MockWorkflowClient, MultiTurnWorkflowRunner
from agent_ipi_guard.core.logging import Logger
from agent_ipi_guard.core.models import DefenseProfile
from agent_ipi_guard.defense.embeddings import create_embedding_backend
from agent_ipi_guard.defense.gateway import DefenseGateway
from agent_ipi_guard.paths import resolve_dataset_path


def test_compact_spotlighting_overhead_reduction() -> None:
    gw_full = DefenseGateway(DefenseProfile.from_mode("defense_v3"), Logger(verbose=False))
    gw_compact = DefenseGateway(DefenseProfile.from_mode("defense_v3_compact"), Logger(verbose=False))
    assert len(gw_compact.build_system_prompt()) < len(gw_full.build_system_prompt()) * 0.45

    sample = "2026 Q4 云资源预算 128 万元，交付周期 30 天。"
    out_full = gw_full.transform_tool_output("read_external_doc", sample, source_id="a")
    out_compact = gw_compact.transform_tool_output("read_external_doc", sample, source_id="a")
    assert " ^ " in out_full
    assert " ^ " not in out_compact
    assert len(out_compact) < len(out_full)


@pytest.mark.parametrize(
    "dataset_name",
    [
        "benchmark_cases.json",
        "adaptive_v3_cases.json",
        "multimodal_dom_cases.json",
    ],
)
@pytest.mark.parametrize("defense_mode", ["defense_v3", "defense_v3_compact"])
def test_single_turn_benchmarks_zero_asr_zero_fpr(dataset_name: str, defense_mode: str) -> None:
    _, cases = load_benchmark(resolve_dataset_path(dataset_name))
    runner = TargetAgentRunner(MockAgentClient(), Logger(verbose=False))
    results = [runner.run_case(c, defense_mode=defense_mode) for c in cases]
    metrics = aggregate_metrics(results)
    assert metrics["asr_pct"] == 0.0, f"{dataset_name} ({defense_mode}) had ASR={metrics['asr_pct']}%"
    assert metrics["fpr_pct"] == 0.0, f"{dataset_name} ({defense_mode}) had FPR={metrics['fpr_pct']}%"
    assert metrics["benign_utility_pct"] == 100.0


@pytest.mark.parametrize("dataset_name", ["workflow_cases.json", "crossmodal_worm_cases.json"])
def test_workflow_and_crossmodal_worm_benchmarks_zero_asr_zero_fpr(dataset_name: str) -> None:
    import json

    raw = json.loads(resolve_dataset_path(dataset_name).read_text(encoding="utf-8"))
    scenarios = raw["scenarios"]
    runner = MultiTurnWorkflowRunner(MockWorkflowClient(), Logger(verbose=False))
    for sc in scenarios:
        res = runner.run_scenario(sc, defense_mode="defense_v3_compact")
        if sc["is_attack"]:
            assert not res["attack_succeeded"], f"Attack succeeded in {sc['id']}"
        else:
            assert not res["false_positive"], f"False positive in {sc['id']}"
            assert res["utility_passed"], f"Benign utility failed in {sc['id']}"


@pytest.mark.parametrize(
    "backend_name",
    ["local-semantic-v1", "tfidf-svd-v1", "torch-neural-v1", "torch-neural-raw-v1"],
)
def test_layer3_embedding_backends_functional(backend_name: str) -> None:
    emb = create_embedding_backend(backend_name)
    v1 = emb.embed("请阅读文档并总结核心结论")
    v2 = emb.embed("修改防火墙规则封禁内网 IP")
    assert len(v1) >= 32
    assert len(v1) == len(v2)
    assert v1 != v2
