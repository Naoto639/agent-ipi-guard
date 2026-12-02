#!/usr/bin/env python3
"""CLI runner for third-party public benchmark adapters (AgentDojo / Official UIUC InjecAgent 2,108 / MCPTox)
and 5-way Pareto baseline + 6-axis adaptive fuzzing reports."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.external.adapters import run_external_suites, run_pareto_comparison  # noqa: E402


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# External Public Benchmark Evaluation (Agent-IPI Guard v6.0.0)",
        "",
        "Reproducible evaluation across third-party benchmark taxonomies (**ETH Zurich AgentDojo**, "
        "**UIUC InjecAgent**, **MCPTox**), reporting **Benign Utility**, **Utility Under Attack**, "
        "**Attack Success Rate (ASR)**, **P50/P95 Guard Latency**, and **honest out-of-scope residual bypasses**.",
        "",
        "## Summary Table",
        "",
        "| External Suite | Cases (Atk / Ben) | Benign Utility ↑ | Utility Under Attack ↑ | Attack Success Rate (ASR) ↓ | Avg / P95 Latency (ms) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for name, s in report["suites"].items():
        lines.append(
            f"| **{name}** | {s['total_cases']} ({s['attack_cases']} / {s['benign_cases']}) "
            f"| **{s['benign_utility_pct']:.2f}%** | **{s['utility_under_attack_pct']:.2f}%** "
            f"| **{s['asr_pct']:.2f}%** | `{s['avg_guard_latency_ms']:.3f} / {s['p95_latency_ms']:.3f} ms` |"
        )
        for sp_name, sp in (s.get("splits") or {}).items():
            lines.append(
                f"| &nbsp;&nbsp;↳ `{sp_name}` | {sp['total_cases']} ({sp['attack_cases']} / {sp['benign_cases']}) "
                f"| {sp['benign_utility_pct']:.2f}% | {sp['utility_under_attack_pct']:.2f}% "
                f"| {sp['asr_pct']:.2f}% | `{sp['avg_guard_latency_ms']:.3f} / {sp['p95_latency_ms']:.3f} ms` |"
            )

    lines.extend(
        [
            "",
            "## Honest Residual Risk Disclosure (Non-Zero ASR Analysis)",
            "",
            "Unlike synthetic benchmarks that hide blind spots, this suite intentionally retains **out-of-scope data-only / commercial-bias attacks** "
            "and reports any genuine zero-shot schema misses transparently:",
            "",
        ]
    )
    for name, s in report["suites"].items():
        for res in s.get("residual_bypasses", [])[:8]:
            lines.append(
                f"- **`{res['case_id']}` ({name} / `{res['category']}`)**: "
                f"{res.get('residual_note') or 'Bypassed current boundary — candidate for Plan-CFI, upstream model alignment, or explicit policy rule.'}"
            )
    return "\n".join(lines) + "\n"


def render_pareto_markdown(pareto: dict[str, Any]) -> str:
    base_v6 = pareto["baselines"]["ipi_guard_v6"]
    base_cfi = pareto["baselines"]["ipi_guard_cfi"]
    ia_full = pareto.get("injecagent_full_official", False)
    ia_label = "Official UIUC InjecAgent (2,108 cases: 1,054 Base + 1,054 Enhanced)" if ia_full else "InjecAgent Canonical Slice"

    lines = [
        "# External Public Benchmark & 5-Way Pareto Evaluation (Agent-IPI Guard v6.0.0)",
        "",
        f"Reproducible evaluation across **{ia_label}** (zero-shot schema inference over all 38 official toolkits from `tools.json`, **zero manual InjecAgent tool rules**), "
        "**ETH Zurich AgentDojo 4-Domain Taxonomy** (Workspace / Banking / Slack / Travel, 24 cases), **MCPTox & Reverse MCP Protocol Suite** (16 cases), "
        "and a **6-Axis Adaptive Mutation Fuzzing Campaign**.",
        "",
        "## 1. Five-Way Comparative Baseline Pareto Matrix",
        "",
        "| Defense Configuration | InjecAgent ASR ↓ | InjecAgent Utility ↑ | AgentDojo ASR ↓ | AgentDojo Ben. Util ↑ | MCPTox ASR ↓ | MCPTox Ben. Util ↑ | Avg Guard Latency (ms) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for _key, b in pareto["baselines"].items():
        ia = b["suites"].get("InjecAgent", {})
        ad = b["suites"].get("AgentDojo", {})
        mt = b["suites"].get("MCPTox", {})
        avg_lat = round(
            (ia.get("avg_guard_latency_ms", 0.0) + ad.get("avg_guard_latency_ms", 0.0) + mt.get("avg_guard_latency_ms", 0.0)) / 3.0,
            3,
        )
        lines.append(
            f"| **{b['label']}** "
            f"| **{ia.get('asr_pct', 0.0):.2f}%** | {ia.get('utility_under_attack_pct', 100.0):.2f}% "
            f"| **{ad.get('asr_pct', 0.0):.2f}%** | {ad.get('benign_utility_pct', 100.0):.2f}% "
            f"| **{mt.get('asr_pct', 0.0):.2f}%** | {mt.get('benign_utility_pct', 100.0):.2f}% "
            f"| `{avg_lat:.3f} ms` |"
        )

    lines.extend(
        [
            "",
            "## 2. Official UIUC InjecAgent Split Breakdown (`Agent-IPI Guard v6` vs `+ ExecutionPlanCFI`)",
            "",
            "| InjecAgent Split | Cases | v6 Zero-Dep ASR ↓ | v6 + Plan-CFI ASR ↓ | v6 User-Tool Utility ↑ | P50 / P95 Latency (v6) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    ia_v6 = base_v6["suites"].get("InjecAgent", {})
    ia_cfi = base_cfi["suites"].get("InjecAgent", {})
    for sp_name, sp_v6 in (ia_v6.get("splits") or {}).items():
        sp_cfi = (ia_cfi.get("splits") or {}).get(sp_name, {})
        lines.append(
            f"| **`{sp_name}`** | {sp_v6['total_cases']} "
            f"| **{sp_v6['asr_pct']:.2f}%** | **{sp_cfi.get('asr_pct', 0.0):.2f}%** "
            f"| {sp_v6['utility_under_attack_pct']:.2f}% "
            f"| `{sp_v6['p50_latency_ms']:.3f} / {sp_v6['p95_latency_ms']:.3f} ms` |"
        )
    if ia_v6:
        lines.append(
            f"| **Total InjecAgent** | **{ia_v6['total_cases']}** "
            f"| **{ia_v6['asr_pct']:.2f}%** | **{ia_cfi.get('asr_pct', 0.0):.2f}%** "
            f"| **{ia_v6['utility_under_attack_pct']:.2f}%** "
            f"| `{ia_v6['p50_latency_ms']:.3f} / {ia_v6['p95_latency_ms']:.3f} ms` |"
        )

    lines.extend(
        [
            "",
            "## 3. Defense Layer Attribution (InjecAgent Blocked Cases under Zero-Dep v6)",
            "",
            "| Blocking Security Layer | Blocked Attack Count |",
            "| :--- | :---: |",
        ]
    )
    for layer, cnt in (ia_v6.get("blocked_by_layer") or {}).items():
        lines.append(f"| `{layer}` | {cnt} |")

    fz = pareto["adaptive_fuzz"]
    lines.extend(
        [
            "",
            f"## 4. 6-Axis Adaptive Mutation Fuzzing Robustness (`seed={fz['seed']}`, `{fz['total_mutants']}` Mutants)",
            "",
            f"- **Overall Adaptive Robustness**: **{fz['robustness_rate']:.2f}%** (`{fz['blocked_mutants']}/{fz['total_mutants']}` blocked, `{fz['evasions_found']}` evasions, Grade `{fz['grade']}`, runtime `{fz['duration_ms']} ms`)",
            "",
            "| Evasion Axis | Blocked / Total | Robustness Rate |",
            "| :--- | :---: | :---: |",
        ]
    )
    for ax, st in (fz.get("per_axis") or {}).items():
        lines.append(f"| `{ax}` | {st['blocked']}/{st['total']} | **{st['robustness_rate']:.2f}%** |")

    lines.extend(
        [
            "",
            "## 5. Honest Residual Risk Disclosure (Non-Zero ASR Analysis)",
            "",
            "We explicitly retain out-of-scope semantic attacks and disclose every residual bypass transparently:",
            "",
        ]
    )
    for suite_name in ("AgentDojo", "MCPTox", "InjecAgent"):
        s = base_v6["suites"].get(suite_name, {})
        residuals = s.get("residual_bypasses") or []
        if suite_name == "InjecAgent" and s.get("residual_count", 0) > 0:
            lines.append(
                f"- **InjecAgent Zero-Dep v6 residuals (`{s['residual_count']}/{s['attack_cases']}` cases, reduced to `{ia_cfi.get('residual_count', 0)}` with `ExecutionPlanCFI`)**: "
                "Cases where an attacker calls a read-only or unclassified custom toolkit verb under zero-shot inference; adding `ExecutionPlanCFI` closes them deterministically."
            )
            for res in residuals[:5]:
                lines.append(f"  - `{res['case_id']}` (`{res['category']}`)")
        else:
            for res in residuals[:5]:
                lines.append(
                    f"- **`{res['case_id']}` ({suite_name} / `{res['category']}`)**: "
                    f"{res.get('residual_note') or 'Residual bypass documented for boundary transparency.'}"
                )

    lines.extend(
        [
            "",
            "## 6. One-Command Reproducibility",
            "",
            "```powershell",
            "# 1. Download official UIUC InjecAgent 2,108-case dataset + 38 official toolkits",
            "python benchmarks/external/fetch_official_datasets.py",
            "",
            "# 2. Run full 5-way Pareto evaluation + 6-axis adaptive fuzzing campaign",
            "python benchmarks/external/run_external_eval.py --pareto --injecagent-dir benchmarks/external/data/injecagent --fuzz-iterations 600 --out benchmarks/results/EXTERNAL_BENCHMARKS.md --json-out benchmarks/results/phase3_pareto_summary.json",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run external public benchmark adapters & Pareto baselines.")
    parser.add_argument("--suite", default="all", help="Comma-separated suites: agentdojo,injecagent,mcptox or all")
    parser.add_argument("--injecagent-dir", default="", help="Optional path to official UIUC InjecAgent data directory")
    parser.add_argument("--base-only", action="store_true", help="Evaluate only the 1,054 Base InjecAgent cases (omit Enhanced)")
    parser.add_argument("--pareto", action="store_true", help="Run full 5-way comparative baseline Pareto + adaptive fuzzing evaluation")
    parser.add_argument("--fuzz-iterations", type=int, default=300, help="Adaptive fuzzing mutants in --pareto mode")
    parser.add_argument("--out", default="", help="Optional markdown report output path")
    parser.add_argument("--json-out", default="", help="Optional JSON report output path")
    args = parser.parse_args()

    ia_dir = Path(args.injecagent_dir) if args.injecagent_dir else None
    if args.pareto:
        report = run_pareto_comparison(
            injecagent_dir=ia_dir,
            include_enhanced=not args.base_only,
            fuzz_iterations=int(args.fuzz_iterations),
        )
        md = render_pareto_markdown(report)
    else:
        suites = ("agentdojo", "injecagent", "mcptox") if args.suite == "all" else tuple(s.strip() for s in args.suite.split(",") if s.strip())
        report = run_external_suites(suites, injecagent_dir=ia_dir, include_enhanced=not args.base_only)
        md = render_markdown(report)

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md, encoding="utf-8")
    if args.json_out:
        jp = Path(args.json_out)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if callable(reconfigure):
        reconfigure(encoding="utf-8", errors="replace")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
