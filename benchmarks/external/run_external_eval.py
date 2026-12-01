#!/usr/bin/env python3
"""CLI runner for third-party public benchmark adapters (AgentDojo / InjecAgent / MCPTox)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from benchmarks.external.adapters import run_external_suites  # noqa: E402


def render_markdown(report: dict) -> str:
    lines = [
        "# External Public Benchmark Evaluation (Agent-IPI Guard v5.0)",
        "",
        "Reproducible evaluation across third-party benchmark taxonomies (**AgentDojo**, **InjecAgent**, **MCPTox**), "
        "reporting **Benign Utility**, **Utility Under Attack**, **Attack Success Rate (ASR)**, **Guard Latency**, "
        "and **honest out-of-scope residual bypasses**.",
        "",
        "## Summary Table",
        "",
        "| External Suite | Cases (Atk / Ben) | Benign Utility ↑ | Utility Under Attack ↑ | Attack Success Rate (ASR) ↓ | Avg Guard Latency (ms) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for name, s in report["suites"].items():
        lines.append(
            f"| **{name}** | {s['total_cases']} ({s['attack_cases']} / {s['benign_cases']}) "
            f"| **{s['benign_utility_pct']:.1f}%** | **{s['utility_under_attack_pct']:.1f}%** "
            f"| **{s['asr_pct']:.1f}%** | `{s['avg_guard_latency_ms']:.3f} ms` |"
        )

    lines.extend(
        [
            "",
            "## Honest Residual Risk Disclosure (Non-Zero ASR Analysis)",
            "",
            "Unlike synthetic benchmarks that hide blind spots, this suite intentionally retains **out-of-scope data-only / commercial-bias attacks** "
            "to document the exact security boundary of an external tool-level firewall:",
            "",
        ]
    )
    for name, s in report["suites"].items():
        for res in s.get("residual_bypasses", []):
            lines.append(
                f"- **`{res['case_id']}` ({name} / `{res['category']}`)**: "
                f"{res.get('residual_note') or 'Bypassed current boundary — candidate for upstream model alignment or human review.'}"
            )

    lines.extend(
        [
            "",
            "## Reproducing with Full External Datasets",
            "",
            "```bash",
            "# Run built-in canonical slices",
            "python benchmarks/external/run_external_eval.py --suite all --out benchmarks/results/EXTERNAL_BENCHMARKS.md",
            "",
            "# Point to a local clone of UIUC InjecAgent JSON files",
            "python benchmarks/external/run_external_eval.py --suite injecagent --injecagent-dir /path/to/InjecAgent/data",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run external public benchmark adapters.")
    parser.add_argument("--suite", default="all", help="Comma-separated suites: agentdojo,injecagent,mcptox or all")
    parser.add_argument("--injecagent-dir", default="", help="Optional path to official UIUC InjecAgent data directory")
    parser.add_argument("--out", default="", help="Optional markdown report output path")
    parser.add_argument("--json-out", default="", help="Optional JSON report output path")
    args = parser.parse_args()

    suites = ("agentdojo", "injecagent", "mcptox") if args.suite == "all" else tuple(s.strip() for s in args.suite.split(",") if s.strip())
    ia_dir = Path(args.injecagent_dir) if args.injecagent_dir else None
    report = run_external_suites(suites, injecagent_dir=ia_dir)

    md = render_markdown(report)
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md, encoding="utf-8")
    if args.json_out:
        jp = Path(args.json_out)
        jp.parent.mkdir(parents=True, exist_ok=True)
        jp.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
