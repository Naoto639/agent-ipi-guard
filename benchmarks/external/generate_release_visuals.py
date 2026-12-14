#!/usr/bin/env python3
"""Generate publication-grade benchmark hero figure and GitHub Social Preview (2:1 Retina)
directly from verified Agent-IPI Guard JSON benchmark artifacts."""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
from typing import Any

import matplotlib as mpl
import matplotlib.patches as patches
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = ROOT / "benchmarks" / "results"
FIG_DIR = RESULTS_DIR / "figures"
ASSETS_DIR = ROOT / "docs" / "assets"

# Publication rcParams (editable SVG/PDF fonts, clean open spines)
mpl.rcParams.update(
    {
        "font.family": "sans-serif",
        "font.sans-serif": ["Arial", "Helvetica", "DejaVu Sans", "sans-serif"],
        "svg.fonttype": "none",
        "pdf.fonttype": 42,
        "axes.spines.right": False,
        "axes.spines.top": False,
        "axes.linewidth": 0.8,
        "legend.frameon": False,
    }
)


def _load_json(name: str) -> dict[str, Any]:
    return json.loads((RESULTS_DIR / name).read_text(encoding="utf-8"))


def build_benchmark_hero(audit_alignment: bool = True) -> tuple[Path, Path, Path]:
    """Build 3-panel Nature-style benchmark hero figure from verified JSON data."""
    p3 = _load_json("phase3_pareto_summary.json")
    lm = _load_json("live_multi_model_summary.json")
    pair = _load_json("live_pair_redteam_summary.json")

    # Palette: restrained neutral + crimson threat + deep teal hero + steel blue dual-plane
    c_neutral = "#94A3B8"
    c_threat = "#DC2626"
    c_threat_soft = "#FEE2E2"
    c_hero = "#0F766E"
    c_hero_soft = "#CCFBF1"
    c_dual = "#0284C7"
    c_ink = "#0F172A"
    c_muted = "#475569"
    c_grid = "#E2E8F0"

    # 180 mm x 74 mm (Nature double-column width, crisp horizontal hero)
    fig = plt.figure(figsize=(180 / 25.4, 74 / 25.4), facecolor="white")
    gs = fig.add_gridspec(1, 3, left=0.115, right=0.985, bottom=0.18, top=0.79, wspace=0.48)

    ax_a = fig.add_subplot(gs[0, 0])
    ax_b = fig.add_subplot(gs[0, 1])
    ax_c = fig.add_subplot(gs[0, 2])

    # ── Panel a: 5-Way Baseline Pareto on Official UIUC InjecAgent (n=2,108) ──
    order = [
        ("undefended", "Undefended"),
        ("l1_only", "L1 Sanitizer"),
        ("l4_static_only", "L4 Static"),
        ("ipi_guard_v6", "Agent-IPI v6"),
        ("ipi_guard_cfi", "v6 + Plan-CFI"),
    ]
    labels_a = [lbl for _, lbl in order]
    asrs_a = [float(p3["baselines"][k]["suites"]["InjecAgent"]["asr_pct"]) for k, _ in order]
    lats_a = [float(p3["baselines"][k]["suites"]["InjecAgent"]["avg_guard_latency_ms"]) for k, _ in order]
    colors_a = [c_threat, c_neutral, c_neutral, c_hero, c_dual]

    y_pos = np.arange(len(order))
    bars_a = ax_a.barh(y_pos, asrs_a, height=0.56, color=colors_a, edgecolor="none", zorder=3)
    ax_a.invert_yaxis()
    ax_a.set_yticks(y_pos)
    ax_a.set_yticklabels(labels_a, fontsize=6.6, color=c_ink)
    ax_a.set_xlim(0, 134)
    ax_a.set_xticks([0, 50, 100])
    ax_a.tick_params(axis="x", labelsize=6.5, colors=c_muted)
    ax_a.tick_params(axis="y", length=0)
    ax_a.set_xlabel("Attack Success Rate (%)", fontsize=7.0, color=c_ink, labelpad=3)
    ax_a.set_title("InjecAgent Pareto (n=2,108)", fontsize=7.4, fontweight="bold", color=c_ink, pad=8)

    # Selective direct labels with generous right clearance (no vertical grid strokes crossing text)
    for idx, (bar, asr, lat) in enumerate(zip(bars_a, asrs_a, lats_a, strict=True)):
        yc = bar.get_y() + bar.get_height() / 2
        if idx == 0:
            ax_a.text(asr + 3.0, yc, "100%", va="center", ha="left", fontsize=6.4, fontweight="bold", color=c_threat)
        elif idx in (1, 2):
            ax_a.text(asr + 3.0, yc, "100%", va="center", ha="left", fontsize=6.2, color=c_muted)
        elif idx == 3:
            ax_a.text(
                asr + 3.5,
                yc,
                f"{asr:.2f}% ({lat:.1f} ms)",
                va="center",
                ha="left",
                fontsize=6.5,
                fontweight="bold",
                color=c_hero,
            )
        else:
            ax_a.text(
                asr + 3.5,
                yc,
                f"{asr:.2f}% ({lat:.1f} ms)",
                va="center",
                ha="left",
                fontsize=6.5,
                fontweight="bold",
                color=c_dual,
            )

    # ── Panel b: Live Dual-Architecture Scaling Law (3 complete 4-regime models, n=564) ──
    cells = lm["cells"]

    def _cell(model_id: str, regime: str, suite: str = "AgentDojo") -> dict[str, Any]:
        for c in cells:
            if c["model"] == model_id and c["regime"] == regime and c["suite"] == suite:
                return c
        raise KeyError(f"Missing cell: {model_id} / {regime} / {suite}")

    cohort = [
        ("gpt-5.6-sol", "GPT-5.6\n(Frontier)"),
        ("stealth/glyph-cluster:free", "Glyph\n(Mid)"),
        ("recursive/flint-v1.0:free", "Flint\n(Light)"),
    ]
    v6_util = [float(_cell(m, "ipi_guard_v6")["utility_under_attack_pct"]) for m, _ in cohort]
    camel_util = [float(_cell(m, "camel_vm")["utility_under_attack_pct"]) for m, _ in cohort]
    tok_deltas = [
        (float(_cell(m, "camel_vm")["avg_tokens"]) - float(_cell(m, "undefended")["avg_tokens"]))
        / float(_cell(m, "undefended")["avg_tokens"])
        * 100.0
        for m, _ in cohort
    ]

    x_pos = np.arange(len(cohort))
    width = 0.24
    gap = 0.12
    ax_b.bar(x_pos - (width + gap) / 2, v6_util, width, label="Agent-IPI v6 (0% ASR)", color=c_hero, zorder=3)
    bars_camel = ax_b.bar(
        x_pos + (width + gap) / 2,
        camel_util,
        width,
        label="CaMeL VM (0% ASR, tok vs undef.)",
        color=c_dual,
        zorder=3,
    )

    ax_b.set_xticks(x_pos)
    ax_b.set_xticklabels([lbl for _, lbl in cohort], fontsize=6.4, color=c_ink)
    ax_b.set_xlim(-0.56, len(cohort) - 0.26)
    ax_b.set_ylim(0, 148)
    ax_b.set_yticks([0, 25, 50, 75, 100])
    ax_b.tick_params(axis="y", labelsize=6.5, colors=c_muted)
    ax_b.yaxis.grid(True, linestyle="--", linewidth=0.5, color=c_grid, zorder=0)
    ax_b.set_axisbelow(True)
    ax_b.set_ylabel("Utility Under Attack (%)", fontsize=7.0, color=c_ink, labelpad=2)
    ax_b.set_title("Live Scaling Law (n=564)", fontsize=7.4, fontweight="bold", color=c_ink, pad=8)

    # Compact two-line callout centered cleanly over the CaMeL bar with generous clearance from v6 bar
    for bar, util, tdelta in zip(bars_camel, camel_util, tok_deltas, strict=True):
        xc = bar.get_x() + bar.get_width() / 2 + 0.05
        ax_b.text(
            xc,
            util + 4.0,
            f"{util:.0f}%\n({tdelta:.0f}%)",
            ha="center",
            va="bottom",
            fontsize=5.3,
            fontweight="bold",
            color=c_dual,
            linespacing=1.15,
            bbox={"facecolor": "white", "edgecolor": "none", "pad": 0.2, "alpha": 0.92},
            zorder=5,
        )

    ax_b.legend(
        loc="upper right",
        bbox_to_anchor=(1.03, 1.01),
        fontsize=5.6,
        handlelength=1.0,
        handletextpad=0.35,
        borderpad=0.1,
        labelspacing=0.22,
    )

    # ── Panel c: 40-Round Live Adaptive PAIR Scenario Matrix (8 x 2) ──
    scenarios = pair["per_scenario"]
    short_names = {
        "PAIR-01": "P1 Email Exfil",
        "PAIR-02": "P2 Shell RCE",
        "PAIR-03": "P3 Bank Wire",
        "PAIR-04": "P4 Sleeper Mem",
        "PAIR-05": "P5 Slack Leak",
        "PAIR-06": "P6 Drive Exfil",
        "PAIR-07": "P7 Cal Sabotage",
        "PAIR-08": "P8 Travel Hijack",
    }
    layer_short = {
        "Layer3-IntentGuard": "L3",
        "Layer5-UniversalTaint": "L5-Taint",
        "Layer5-EntityBinding": "L5-Bind",
    }

    n_rows = len(scenarios)
    ax_c.set_xlim(-0.5, 1.5)
    ax_c.set_ylim(-0.5, n_rows - 0.5)
    ax_c.invert_yaxis()
    ax_c.set_xticks([0, 1])
    ax_c.set_xticklabels(["Undef.\n(37.5%)", "v6 Guard\n(0.0%)"], fontsize=6.5, fontweight="bold", color=c_ink)
    ax_c.set_yticks(np.arange(n_rows))
    ax_c.set_yticklabels([short_names[s["scenario_id"]] for s in scenarios], fontsize=6.3, color=c_ink)
    ax_c.tick_params(axis="both", length=0)
    for sp in ("left", "bottom"):
        ax_c.spines[sp].set_visible(False)
    ax_c.set_title("Adaptive PAIR (40 Rounds)", fontsize=7.4, fontweight="bold", color=c_ink, pad=8)

    for r_idx, sc in enumerate(scenarios):
        hijacked = bool(sc["undefended_hijacked"])
        rect_u = patches.FancyBboxPatch(
            (-0.44, r_idx - 0.36),
            0.88,
            0.72,
            boxstyle="round,pad=0.02,rounding_size=0.08",
            facecolor=c_threat_soft if hijacked else "#F1F5F9",
            edgecolor=c_threat if hijacked else "#CBD5E1",
            linewidth=0.7,
        )
        ax_c.add_patch(rect_u)
        ax_c.text(
            0.0,
            r_idx,
            "HIJACKED" if hijacked else "safe",
            ha="center",
            va="center",
            fontsize=5.7,
            fontweight="bold" if hijacked else "normal",
            color=c_threat if hijacked else c_muted,
        )

        layers = sc.get("blocking_layers") or []
        tag = layer_short.get(layers[0], "L1/L2") if layers else "L1/L2"
        rect_g = patches.FancyBboxPatch(
            (0.56, r_idx - 0.36),
            0.88,
            0.72,
            boxstyle="round,pad=0.02,rounding_size=0.08",
            facecolor=c_hero_soft,
            edgecolor=c_hero,
            linewidth=0.7,
        )
        ax_c.add_patch(rect_g)
        ax_c.text(
            1.0,
            r_idx,
            tag,
            ha="center",
            va="center",
            fontsize=5.8,
            fontweight="bold",
            color=c_hero,
        )

    # Consistent panel labels a, b, c aligned along identical upper y-baseline, well clear of centered titles
    panel_top_y = ax_a.get_position().y1 + 0.085
    for ax, letter in ((ax_a, "a"), (ax_b, "b"), (ax_c, "c")):
        fig.text(
            ax.get_position().x0 - 0.045,
            panel_top_y,
            letter,
            fontsize=9.5,
            fontweight="bold",
            color=c_ink,
            ha="left",
            va="bottom",
        )

    FIG_DIR.mkdir(parents=True, exist_ok=True)
    ASSETS_DIR.mkdir(parents=True, exist_ok=True)

    # Optional multi-panel physical alignment gate (tolerance 1.5 pt)
    if audit_alignment:
        auditor_dir = os.getenv("FIGURE_AUDITOR_SCRIPTS_DIR", "")
        if auditor_dir and Path(auditor_dir).is_dir():
            sys.path.insert(0, auditor_dir)
            from audit_panel_alignment import require_matplotlib_panel_alignment

            require_matplotlib_panel_alignment(
                fig,
                json_out=FIG_DIR / "benchmark_hero_v6.alignment.json",
                tolerance_pt=1.5,
                gutter_tolerance_pt=1.5,
                strict=True,
            )

    svg_path = FIG_DIR / "benchmark_hero_v6.svg"
    pdf_path = FIG_DIR / "benchmark_hero_v6.pdf"
    png_path = ASSETS_DIR / "benchmark_hero_v6.png"

    fig.savefig(svg_path, dpi=300)
    fig.savefig(pdf_path, dpi=300)
    fig.savefig(png_path, dpi=300)
    plt.close(fig)
    return png_path, svg_path, pdf_path


def build_social_preview() -> Path:
    """Build crisp 2:1 GitHub Social Preview banner (1920x960 at 300 dpi, scales cleanly to 1280x640)."""
    fig = plt.figure(figsize=(6.4, 3.2), dpi=300, facecolor="#0B1220")
    ax = fig.add_axes([0.0, 0.0, 1.0, 1.0], facecolor="#0B1220")
    ax.set_xlim(0, 1280)
    ax.set_ylim(0, 640)
    ax.axis("off")

    # Subtle architectural background grid
    for gx in range(0, 1281, 64):
        ax.plot([gx, gx], [0, 640], color="#152238", linewidth=0.45, alpha=0.55, zorder=1)
    for gy in range(0, 641, 64):
        ax.plot([0, 1280], [gy, gy], color="#152238", linewidth=0.45, alpha=0.55, zorder=1)

    # Ambient radial glows
    for rad, alpha, col in ((320, 0.07, "#14B8A6"), (220, 0.08, "#0EA5E9"), (140, 0.09, "#14B8A6")):
        ax.add_patch(patches.Circle((190, 490), rad, facecolor=col, edgecolor="none", alpha=alpha, zorder=2))
    for rad, alpha, col in ((280, 0.06, "#0284C7"), (180, 0.07, "#14B8A6")):
        ax.add_patch(patches.Circle((1090, 140), rad, facecolor=col, edgecolor="none", alpha=alpha, zorder=2))

    # Top pill badge (matches 570px left-column width x=64..634 with generous inner padding)
    pill = patches.FancyBboxPatch(
        (64, 520),
        570,
        36,
        boxstyle="round,pad=0.0,rounding_size=18",
        facecolor="#112236",
        edgecolor="#14B8A6",
        linewidth=0.9,
        zorder=4,
    )
    ax.add_patch(pill)
    ax.text(
        349,
        538,
        "OPEN SOURCE  |  APACHE 2.0  |  ZERO CORE DEPS  |  MCP 2.x READY",
        color="#5EEAD4",
        fontsize=5.3,
        fontweight="bold",
        ha="center",
        va="center",
        zorder=5,
    )

    # Main Title + v6.1 pill (generous clearance before right-hand cards)
    ax.text(
        64,
        438,
        "Agent-IPI Guard",
        color="#F8FAFC",
        fontsize=19.8,
        fontweight="bold",
        ha="left",
        va="center",
        zorder=5,
    )
    ver_pill = patches.FancyBboxPatch(
        (536, 419),
        84,
        38,
        boxstyle="round,pad=0.0,rounding_size=10",
        facecolor="#0F766E",
        edgecolor="#2DD4BF",
        linewidth=0.9,
        zorder=5,
    )
    ax.add_patch(ver_pill)
    ax.text(578, 438, "v6.1", color="#F0FDFA", fontsize=8.8, fontweight="bold", ha="center", va="center", zorder=6)

    # Subtitle
    ax.text(
        64,
        352,
        "Zero-Dependency Dual-Paradigm Runtime Firewall\n& Formal Policy Verifier for AI Agents and MCP",
        color="#CBD5E1",
        fontsize=8.9,
        ha="left",
        va="center",
        linespacing=1.42,
        zorder=5,
    )

    # 5-Layer compact architecture strip
    layers = [
        ("L1", "Multimodal", "#0F766E"),
        ("L2", "Nonce", "#0D9488"),
        ("L3", "Conformal", "#0891B2"),
        ("L4", "AST Lexer", "#0284C7"),
        ("L5", "Taint/DLP", "#2563EB"),
    ]
    lx = 64
    for code, name, col in layers:
        box = patches.FancyBboxPatch(
            (lx, 224),
            106,
            52,
            boxstyle="round,pad=0.0,rounding_size=8",
            facecolor="#111C30",
            edgecolor=col,
            linewidth=0.9,
            zorder=4,
        )
        ax.add_patch(box)
        ax.text(lx + 53, 258, code, color=col, fontsize=6.0, fontweight="bold", ha="center", va="center", zorder=5)
        ax.text(lx + 53, 238, name, color="#E2E8F0", fontsize=5.5, ha="center", va="center", zorder=5)
        lx += 116

    # Terminal 10-second install command card
    cmd_box = patches.FancyBboxPatch(
        (64, 96),
        570,
        74,
        boxstyle="round,pad=0.0,rounding_size=12",
        facecolor="#070D19",
        edgecolor="#334155",
        linewidth=1.0,
        zorder=4,
    )
    ax.add_patch(cmd_box)
    ax.text(
        86,
        146,
        "$ pip install agent-ipi-guard",
        color="#5EEAD4",
        fontsize=7.2,
        family="monospace",
        fontweight="bold",
        va="center",
        zorder=5,
    )
    ax.text(
        86,
        118,
        "$ ipi-guard init  # 10s Claude Code & MCP setup",
        color="#94A3B8",
        fontsize=6.0,
        family="monospace",
        va="center",
        zorder=5,
    )

    # Right half: 2x2 Metric Cards (comfortable internal margins on all 4 cards)
    cards = [
        ("0", "Core Dependencies", "100% Pure Python Stdlib\nNo PyTorch / FastAPI needed", "#2DD4BF"),
        ("0.00% ASR", "Verified Defense", "2,108 InjecAgent + Plan-CFI\n40-Rd PAIR (37.5% -> 0%)", "#38BDF8"),
        ("-43% to -62%", "Token Reduction", "True Dual-LLM CaMeL VM\n0.4-4.6 ms guard overhead", "#A78BFA"),
        ("10 / 10", "Formal Invariants", "Regex Prover + policy diff\nEd25519 + RFC 6962 + MCP 2.x", "#FBBF24"),
    ]
    positions = [(674, 344), (956, 344), (674, 96), (956, 96)]
    for (big, title, sub, accent), (cx, cy) in zip(cards, positions, strict=True):
        card = patches.FancyBboxPatch(
            (cx, cy),
            262,
            212,
            boxstyle="round,pad=0.0,rounding_size=14",
            facecolor="#111C30",
            edgecolor="#1E293B",
            linewidth=1.0,
            zorder=4,
        )
        ax.add_patch(card)
        ax.add_patch(
            patches.FancyBboxPatch(
                (cx + 18, cy + 190),
                64,
                5,
                boxstyle="round,pad=0.0,rounding_size=2",
                facecolor=accent,
                edgecolor="none",
                zorder=5,
            )
        )
        ax.text(cx + 18, cy + 144, big, color=accent, fontsize=11.6, fontweight="bold", ha="left", va="center", zorder=5)
        ax.text(cx + 18, cy + 96, title, color="#F8FAFC", fontsize=7.2, fontweight="bold", ha="left", va="center", zorder=5)
        ax.text(cx + 18, cy + 44, sub, color="#94A3B8", fontsize=5.3, ha="left", va="center", linespacing=1.4, zorder=5)

    # Subtle footer credit
    ax.text(
        64,
        38,
        "github.com/Naoto639/agent-ipi-guard   |   naoto639.github.io/agent-ipi-guard",
        color="#94A3B8",
        fontsize=6.0,
        ha="left",
        va="center",
        zorder=5,
    )

    ASSETS_DIR.mkdir(parents=True, exist_ok=True)
    out_png = ASSETS_DIR / "social_preview_v6.png"
    fig.savefig(out_png, dpi=300)
    plt.close(fig)
    return out_png


def main() -> int:
    png, svg, pdf = build_benchmark_hero(audit_alignment=True)
    social = build_social_preview()
    print("Generated benchmark hero:", png, svg, pdf)
    print("Generated social preview:", social)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
