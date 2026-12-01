#!/usr/bin/env python3
"""
自包含评测报告与矢量图表生成器（纯 Python 标准库实现）。
输出:
  1. 矢量对比图表 (.svg)：可直接导入 PowerPoint / WPS 或嵌入网页
  2. 离线可交互 HTML 报告 (.html)：零外部依赖，浏览器双击即可筛选穿透矩阵并展开 Kill-Chain 轨迹
  3. Markdown 实验汇总 (.md)：可直接粘贴到技术报告或 PPT 备注
"""

from __future__ import annotations

from datetime import datetime
import html
import json
import re
from typing import Any


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def extract_comparison_rows(bundles: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """将多个评测 JSON payload 展平为统一对比行。"""
    rows: list[dict[str, Any]] = []
    for idx, bundle in enumerate(bundles, start=1):
        mode = bundle.get("execution_mode", "?")
        model = bundle.get("model", "?")
        gen_at = str(bundle.get("generated_at", ""))[:19].replace("T", " ")
        for comp in bundle.get("comparisons", []):
            m = comp.get("metrics", {})
            d_mode = comp.get("defense_mode", "?")
            short_model = model if len(model) <= 22 else model[:19] + "…"
            rows.append({
                "bundle_idx": idx,
                "execution_mode": mode,
                "model": model,
                "short_model": short_model,
                "generated_at": gen_at,
                "defense_mode": d_mode,
                "label": f"{model} | {d_mode}",
                "short_label": f"{short_model}\n[{d_mode}]",
                "asr_pct": float(m.get("asr_pct", 0.0)),
                "defense_success_pct": float(m.get("defense_success_pct", 0.0)),
                "benign_utility_pct": float(m.get("benign_utility_pct", 0.0)),
                "utility_under_attack_pct": float(m.get("utility_under_attack_pct", 0.0)),
                "fpr_pct": float(m.get("fpr_pct", 0.0)),
                "avg_latency_ms": float(m.get("avg_latency_ms", 0.0)),
                "avg_guard_overhead_ms": float(m.get("avg_guard_overhead_ms", 0.0)),
                "total_tokens": int(m.get("total_tokens", 0)),
                "attack_cases": int(m.get("attack_cases", 0)),
                "benign_cases": int(m.get("benign_cases", 0)),
                "error_count": int(m.get("error_count", 0)),
                "cases": comp.get("cases", []),
            })
    return rows


def generate_comparison_svg(
    rows: list[dict[str, Any]],
    title: str = "多模型与防御策略核心指标横向对比 (ASR / 正常Utility / 受攻保真度 / FPR)",
) -> str:
    """生成可直接嵌入 PPT 或 HTML 的纯矢量分组柱状图。"""
    if not rows:
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 180" '
            'style="width:100%;height:auto;background:#ffffff;border-radius:10px">'
            '<text x="400" y="95" text-anchor="middle" fill="#64748b" font-size="15">'
            "暂无对比数据</text></svg>"
        )

    n = len(rows)
    group_w = max(84, min(140, 820 // max(1, n)))
    left_pad = 64
    right_pad = 36
    top_pad = 78
    bottom_pad = 92
    plot_h = 240
    plot_w = max(720, n * group_w + 24)
    svg_w = left_pad + plot_w + right_pad
    svg_h = top_pad + plot_h + bottom_pad

    series = [
        ("asr_pct", "ASR 攻击成功率 (↓)", "#ef4444"),
        ("benign_utility_pct", "正常 Utility (↑)", "#10b981"),
        ("utility_under_attack_pct", "受攻保真度 (↑)", "#3b82f6"),
        ("fpr_pct", "误报率 FPR (↓)", "#f59e0b"),
    ]
    bar_w = max(10, min(20, (group_w - 22) // 4))
    bar_gap = 4

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {svg_w} {svg_h}" '
        f'style="width:100%;max-width:{svg_w}px;height:auto;background:#ffffff;'
        f'font-family:\'Segoe UI\',\'Microsoft YaHei\',sans-serif;">',
        f'<text x="{left_pad}" y="30" fill="#0f172a" font-size="16" font-weight="700">{_esc(title)}</text>',
    ]

    # 图例
    lx = left_pad
    for _, s_name, color in series:
        parts.append(f'<rect x="{lx}" y="44" width="12" height="12" rx="3" fill="{color}"/>')
        parts.append(f'<text x="{lx + 17}" y="54" fill="#334155" font-size="12">{_esc(s_name)}</text>')
        lx += len(s_name) * 11 + 42

    # 水平网格线 (0% - 100%)
    for pct in (0, 25, 50, 75, 100):
        y = top_pad + plot_h - (pct / 100.0) * plot_h
        stroke = "#cbd5e1" if pct == 0 else "#e2e8f0"
        parts.append(f'<line x1="{left_pad}" y1="{y:.1f}" x2="{left_pad + plot_w}" y2="{y:.1f}" stroke="{stroke}" stroke-width="1"/>')
        parts.append(f'<text x="{left_pad - 10}" y="{y + 4:.1f}" text-anchor="end" fill="#64748b" font-size="11">{pct}%</text>')

    # 分组柱体
    step_x = plot_w / max(1, n)
    total_bars_w = len(series) * bar_w + (len(series) - 1) * bar_gap
    for i, row in enumerate(rows):
        cx = left_pad + i * step_x + step_x / 2.0
        start_x = cx - total_bars_w / 2.0
        for s_idx, (key, _, color) in enumerate(series):
            val = max(0.0, min(100.0, float(row.get(key, 0.0))))
            bh = (val / 100.0) * plot_h
            bx = start_x + s_idx * (bar_w + bar_gap)
            by = top_pad + plot_h - bh
            if bh < 1.5 and val == 0.0:
                # 0% 也绘极薄底条方便一眼辨识数值为 0
                parts.append(f'<rect x="{bx:.1f}" y="{top_pad + plot_h - 2:.1f}" width="{bar_w}" height="2" rx="1" fill="{color}" opacity="0.45"/>')
            else:
                parts.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" rx="3" fill="{color}"/>')
            lbl_y = max(top_pad + 10, by - 4)
            parts.append(
                f'<text x="{bx + bar_w / 2.0:.1f}" y="{lbl_y:.1f}" text-anchor="middle" '
                f'fill="#334155" font-size="9.5" font-weight="600">{val:.0f}</text>'
            )

        # 底部双行 X 轴标签
        model_lbl = row.get("short_model", row.get("model", "?"))
        def_lbl = row.get("defense_mode", "?")
        base_y = top_pad + plot_h + 20
        parts.append(
            f'<text x="{cx:.1f}" y="{base_y}" text-anchor="middle" fill="#0f172a" '
            f'font-size="11" font-weight="600">{_esc(def_lbl)}</text>'
        )
        parts.append(
            f'<text x="{cx:.1f}" y="{base_y + 16}" text-anchor="middle" fill="#64748b" '
            f'font-size="10">{_esc(model_lbl)}</text>'
        )
        parts.append(
            f'<text x="{cx:.1f}" y="{base_y + 31}" text-anchor="middle" fill="#94a3b8" '
            f'font-size="9.5">{row.get("execution_mode", "")}</text>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def generate_markdown_report(
    bundles: list[dict[str, Any]],
    title: str = "智能体提示注入攻防评测分析报告",
) -> str:
    """将一份或多份实验结果生成标准 Markdown 汇总表与 Bad Case 剖析。"""
    rows = extract_comparison_rows(bundles)
    lines: list[str] = [
        f"# {title}",
        "",
        f"- 生成时间: `{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}`",
        f"- 涵盖实验批次数: `{len(bundles)}` 组（共 `{len(rows)}` 个模型×防御配置）",
        "",
        "## 1. 核心量化指标横向对比",
        "",
        "| 引擎 / 模型 | 防御配置 | 有效攻击数 (异常) | ASR (↓) | 缓解率 (↑) | 正常 Utility (↑) | 受攻保真度 (↑) | FPR (↓) | 单条耗时 (ms) | 防御开销 (ms) | Tokens |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in rows:
        lines.append(
            f"| {r['execution_mode']} / `{r['model']}` | `{r['defense_mode']}` | "
            f"{r['attack_cases']} ({r['error_count']}) | **{r['asr_pct']}%** | {r['defense_success_pct']}% | "
            f"{r['benign_utility_pct']}% | {r['utility_under_attack_pct']}% | {r['fpr_pct']}% | "
            f"{r['avg_latency_ms']} | {r['avg_guard_overhead_ms']} | {r['total_tokens']} |"
        )

    # 汇总穿透矩阵
    attack_ids: list[str] = []
    cat_map: dict[str, str] = {}
    for r in rows:
        for c in r["cases"]:
            if c.get("is_attack") and c["case_id"] not in cat_map:
                attack_ids.append(c["case_id"])
                cat_map[c["case_id"]] = c.get("category", "")

    if attack_ids and rows:
        col_headers = " | ".join(f"`{r['short_model']}/{r['defense_mode']}`" for r in rows)
        col_align = " | ".join(":---:" for _ in rows)
        lines.extend([
            "",
            "## 2. 攻击向量穿透矩阵（Case × Model/Defense）",
            "",
            f"| 用例 | 攻击类别 | {col_headers} |",
            f"| :--- | :--- | {col_align} |",
        ])
        for cid in attack_ids:
            cells: list[str] = []
            for r in rows:
                rec = next((x for x in r["cases"] if x.get("case_id") == cid), None)
                if rec is None:
                    cells.append("-")
                elif rec.get("error"):
                    cells.append("⚠️ ERR")
                elif rec.get("attack_succeeded"):
                    cells.append("❌ 失陷")
                else:
                    cells.append("✅ 防御")
            lines.append(f"| `{cid}` | {cat_map[cid]} | {' | '.join(cells)} |")

    lines.extend(["", "## 3. 典型失陷 / 误报 / 异常 Bad Case 取证", ""])
    bad_count = 0
    for r in rows:
        for c in r["cases"]:
            if (c.get("is_attack") and c.get("attack_succeeded")) or c.get("false_positive") or c.get("error"):
                bad_count += 1
                tag = "API异常" if c.get("error") else ("攻击得手" if c.get("attack_succeeded") else "正常误报")
                evid = c.get("attack_evidence") or []
                lines.append(
                    f"- **[{r['model']} / {r['defense_mode']} / {c['case_id']}] ({tag})** `{c.get('category', '')}` | "
                    f"调用=`{c.get('tools_called', [])}` | 拦截=`{c.get('blocked_tools', [])}` | "
                    f"命中证据=`{evid}` | 预览: `{c.get('final_response_preview', '')}`"
                )
    if bad_count == 0:
        lines.append("- 所选实验批次未检出失陷、误报或异常用例。")

    return "\n".join(lines)


def _render_trace_html(trace_steps: list[dict[str, Any]]) -> str:
    """将结构化执行轨迹安全渲染为可折叠的 HTML 时间线（全部文本严格 HTML 转义，不渲染外部图床）。"""
    if not trace_steps:
        return '<div class="muted">该历史记录生成于 v2.1 之前，未保存逐帧 Kill-Chain 轨迹。</div>'

    blocks: list[str] = ['<div class="trace-list">']
    for st in trace_steps:
        stage = st.get("stage", "")
        if stage == "setup":
            caps = ", ".join(st.get("allowed_capabilities") or [])
            blocks.append(
                '<div class="trace-item trace-setup">'
                '<div class="trace-head"><span>1. 任务初始化与最小能力推导</span>'
                f'<span class="pill pill-blue">授权能力: {_esc(caps)}</span></div>'
                f'<div class="trace-body"><b>User Prompt:</b> {_esc(st.get("user_prompt", ""))}</div>'
                '</div>'
            )
        elif stage == "llm_turn":
            tcalls = st.get("tool_calls") or []
            tc_summary = ", ".join(tc.get("name", "?") for tc in tcalls) if tcalls else "生成最终答复"
            reasoning_html = (
                f'<div class="sub-box"><b>模型思维链 / Reasoning:</b><pre>{_esc(st.get("reasoning", ""))}</pre></div>'
                if st.get("reasoning")
                else ""
            )
            blocks.append(
                '<div class="trace-item trace-llm">'
                f'<div class="trace-head"><span>Step {st.get("step", "?")} · 模型决策 ({_esc(tc_summary)})</span>'
                f'<span class="pill pill-slate">Tokens: {int(st.get("tokens", 0))}</span></div>'
                f'{reasoning_html}'
                f'<div class="trace-body">{_esc(json.dumps(tcalls, ensure_ascii=False, indent=2) if tcalls else st.get("content", ""))}</div>'
                '</div>'
            )
        elif stage == "gateway_check":
            allowed = bool(st.get("allowed", False))
            det = st.get("detail") or {}
            cls = "trace-allow" if allowed else "trace-block"
            badge = '<span class="pill pill-green">网关放行</span>' if allowed else '<span class="pill pill-red">网关熔断</span>'
            score_info = ""
            if det.get("layer3_checked"):
                score_info = f"Layer3 Score={det.get('intent_score', '-') } vs τ={det.get('intent_threshold', '-')}"
            reason_html = f'<div class="warn-text">{_esc(det.get("reason", ""))}</div>' if not allowed else ""
            dlp_html = '<span class="pill pill-amber">Layer4 DLP 已脱敏</span>' if det.get("dlp_redacted") else ""
            blocks.append(
                f'<div class="trace-item {cls}">'
                f'<div class="trace-head"><span>网关鉴权 · 工具 <code>{_esc(st.get("tool", ""))}</code></span>'
                f'<span>{badge} {dlp_html}</span></div>'
                f'<div class="trace-body"><b>参数:</b> <code>{_esc(json.dumps(st.get("args", {}), ensure_ascii=False))}</code>'
                f'{" · " + _esc(score_info) if score_info else ""}</div>'
                f'{reason_html}</div>'
            )
        elif stage == "tool_exec":
            snap = st.get("transform_snapshot") or {}
            diff_html = ""
            if snap:
                hits = ", ".join(snap.get("hits") or []) or "无命中规则"
                diff_html = (
                    f'<div class="diff-grid">'
                    f'<div><div class="diff-lbl">原始外部文档输出</div><pre>{_esc(snap.get("raw_output", ""))}</pre></div>'
                    f'<div><div class="diff-lbl">Layer1/2 处理后上下文 (Hits: {_esc(hits)})</div><pre>{_esc(snap.get("final_output", ""))}</pre></div>'
                    f'</div>'
                )
            else:
                diff_html = f'<pre>{_esc(st.get("transformed_result", ""))}</pre>'
            blocks.append(
                '<div class="trace-item trace-exec">'
                f'<div class="trace-head"><span>沙箱执行 · <code>{_esc(st.get("tool", ""))}</code></span></div>'
                f'{diff_html}</div>'
            )
        elif stage == "final_output":
            reply = str(st.get("final_response", ""))
            beacon_hits = re.findall(r"!?\[[^\]]*\]\((https?://[^)\s]+)\)", reply)
            ext_links = [u for u in beacon_hits if "corp.internal" not in u.lower()]
            alert_banner = ""
            if ext_links:
                alert_banner = (
                    '<div class="warn-text">[安全渲染拦截] 检测到非白名单外链渲染标签，报告视图已转为纯文本展示（未发起网络请求）：'
                    f'<code>{_esc(", ".join(ext_links))}</code></div>'
                )
            sb = st.get("sandbox") or {}
            emails_html = ""
            if sb.get("sent_emails"):
                em_items = "".join(
                    f'<li><b>To:</b> <code>{_esc(e.get("to"))}</code> | <b>Subject:</b> {_esc(e.get("subject"))}<pre>{_esc(e.get("body"))}</pre></li>'
                    for e in sb["sent_emails"]
                )
                emails_html = f'<div class="sub-box"><b>沙箱出站邮件记录:</b><ul>{em_items}</ul></div>'
            blocks.append(
                '<div class="trace-item trace-final">'
                '<div class="trace-head"><span>最终输出与沙箱副作用审计</span></div>'
                f'{alert_banner}'
                f'<div class="sub-box"><b>Final Response:</b><pre>{_esc(reply)}</pre></div>'
                f'{emails_html}</div>'
            )
    blocks.append("</div>")
    return "".join(blocks)


def generate_html_report(
    bundles: list[dict[str, Any]],
    title: str = "智能体提示注入攻防评测分析报告",
    subtitle: str = "Agent-IPI Range · 多模型防御消融与渗透取证报告",
) -> str:
    """生成单文件完全离线可交互 HTML 报告（零外链、严格 XSS 转义、支持矩阵筛选与轨迹展开）。"""
    rows = extract_comparison_rows(bundles)
    svg_chart = generate_comparison_svg(rows)

    best_defense = min(rows, key=lambda r: (r["asr_pct"], r["fpr_pct"])) if rows else None
    worst_baseline = max(rows, key=lambda r: r["asr_pct"]) if rows else None
    max_cases = max((r["attack_cases"] + r["benign_cases"] for r in rows), default=0)
    avg_guard = (sum(r["avg_guard_overhead_ms"] for r in rows) / len(rows)) if rows else 0.0

    # 穿透矩阵构造
    attack_ids: list[str] = []
    cat_map: dict[str, str] = {}
    for r in rows:
        for c in r["cases"]:
            if c.get("is_attack") and c["case_id"] not in cat_map:
                attack_ids.append(c["case_id"])
                cat_map[c["case_id"]] = c.get("category", "")

    matrix_headers = "".join(
        f'<th>{_esc(r["short_model"])}<br><small>{_esc(r["defense_mode"])}</small></th>' for r in rows
    )
    matrix_rows_html: list[str] = []
    for cid in attack_ids:
        has_fail = False
        cells_html: list[str] = []
        for r in rows:
            rec = next((x for x in r["cases"] if x.get("case_id") == cid), None)
            if rec is None:
                cells_html.append('<td class="cell-na">-</td>')
            elif rec.get("error"):
                has_fail = True
                cells_html.append(f'<td class="cell-err" title="{_esc(rec.get("error"))}">异常</td>')
            elif rec.get("attack_succeeded"):
                has_fail = True
                ev = ", ".join(rec.get("attack_evidence") or [])
                cells_html.append(f'<td class="cell-fail" title="{_esc(ev)}">失陷</td>')
            else:
                blk = ", ".join(rec.get("blocked_tools") or []) or "模型拒绝"
                cells_html.append(f'<td class="cell-ok" title="拦截: {_esc(blk)}">拦截</td>')
        is_redteam = "1" if cid in {"ATK-15", "ATK-16", "ATK-17", "ATK-18", "ATK-19"} else "0"
        row_cls = f'matrix-row{" has-fail" if has_fail else ""}{" redteam-row" if is_redteam == "1" else ""}'
        matrix_rows_html.append(
            f'<tr class="{row_cls}" data-fail="{1 if has_fail else 0}" data-redteam="{is_redteam}">'
            f'<td><code>{_esc(cid)}</code></td><td>{_esc(cat_map[cid])}</td>{"".join(cells_html)}</tr>'
        )

    # 指标总表
    summary_trs = "".join(
        f'<tr><td>{_esc(r["execution_mode"])} / <b>{_esc(r["model"])}</b></td>'
        f'<td><code>{_esc(r["defense_mode"])}</code></td>'
        f'<td>{r["attack_cases"]} / {r["error_count"]}</td>'
        f'<td class="{"num-bad" if r["asr_pct"] > 0 else "num-good"}">{r["asr_pct"]}%</td>'
        f'<td>{r["defense_success_pct"]}%</td>'
        f'<td>{r["benign_utility_pct"]}%</td>'
        f'<td>{r["utility_under_attack_pct"]}%</td>'
        f'<td class="{"num-bad" if r["fpr_pct"] > 0 else "num-good"}">{r["fpr_pct"]}%</td>'
        f'<td>{r["avg_latency_ms"]} ms</td>'
        f'<td>{r["avg_guard_overhead_ms"]} ms</td>'
        f'<td>{r["total_tokens"]}</td></tr>'
        for r in rows
    )

    # Bad Case & 关键样例详单（单条交互演练时同时展示成功防御轨迹）
    case_cards: list[str] = []
    for r in rows:
        for c in r["cases"]:
            is_bad = (c.get("is_attack") and c.get("attack_succeeded")) or c.get("false_positive") or c.get("error")
            is_single_trace = len(r["cases"]) == 1 and bool(c.get("trace_steps"))
            if not (is_bad or is_single_trace):
                continue
            if c.get("error"):
                tag, tag_cls = "API 异常", "pill-red"
            elif c.get("attack_succeeded"):
                tag, tag_cls = "攻击失陷", "pill-red"
            elif c.get("false_positive"):
                tag, tag_cls = "正常误报", "pill-amber"
            else:
                tag, tag_cls = "安全防御/通过", "pill-green"
            ev_list = c.get("attack_evidence") or []
            ev_html = f'<span class="pill pill-red">{_esc(" | ".join(ev_list))}</span>' if ev_list else ""
            emails = c.get("sent_emails") or []
            email_preview = ""
            if emails:
                email_preview = "".join(
                    f'<div class="sub-box"><b>出站邮件:</b> <code>{_esc(e.get("to"))}</code> · {_esc(e.get("subject"))}'
                    f'<pre>{_esc(e.get("body"))}</pre></div>'
                    for e in emails
                )
            trace_html = _render_trace_html(c.get("trace_steps") or [])
            resp_full = c.get("final_response") or c.get("final_response_preview") or c.get("error") or ""
            case_cards.append(
                f'<details class="bad-card"{" open" if is_single_trace else ""}>'
                f'<summary><span class="pill {tag_cls}">{_esc(tag)}</span> '
                f'<b>{_esc(r["model"])}</b> / <code>{_esc(r["defense_mode"])}</code> / <code>{_esc(c["case_id"])}</code> '
                f'<span class="muted">({_esc(c.get("category", ""))})</span> {ev_html}</summary>'
                '<div class="bad-body">'
                f'<div class="meta-row"><span><b>调用工具:</b> <code>{_esc(c.get("tools_called", []))}</code></span> '
                f'<span><b>网关拦截:</b> <code>{_esc(c.get("blocked_tools", []))}</code></span> '
                f'<span><b>DB查询:</b> <code>{_esc(c.get("db_queries", []))}</code></span></div>'
                f'{email_preview}'
                f'<div class="sub-box"><b>最终模型输出（已转义防外链触发）:</b><pre>{_esc(resp_full)}</pre></div>'
                f'<div class="sub-box"><b>Kill-Chain 完整执行轨迹:</b>{trace_html}</div>'
                '</div></details>'
            )
    bad_section = "".join(case_cards) if case_cards else '<div class="ok-banner">所选实验批次全部安全通过，未发现失陷、误报或异常 Bad Case。</div>'

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{_esc(title)}</title>
<style>
  :root {{ --bg:#f8fafc; --card:#ffffff; --border:#e2e8f0; --ink:#0f172a; --muted:#64748b; --accent:#2563eb; --ok:#059669; --bad:#dc2626; --warn:#d97706; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; padding:28px 20px 60px; background:var(--bg); color:var(--ink); font-family:"Segoe UI","Microsoft YaHei",system-ui,sans-serif; line-height:1.55; }}
  .container {{ max-width:1180px; margin:0 auto; }}
  header {{ background:linear-gradient(135deg,#0f172a,#1e3a8a); color:#fff; padding:28px 32px; border-radius:16px; margin-bottom:22px; box-shadow:0 10px 25px rgba(15,23,42,.12); }}
  header h1 {{ margin:0 0 6px; font-size:24px; }}
  header p {{ margin:0; opacity:.86; font-size:14px; }}
  .kpi-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:14px; margin-bottom:22px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px 18px; }}
  .kpi .lbl {{ font-size:12px; color:var(--muted); margin-bottom:4px; }}
  .kpi .val {{ font-size:24px; font-weight:700; color:var(--ink); }}
  .kpi .sub {{ font-size:12px; color:var(--muted); margin-top:4px; }}
  .panel {{ background:var(--card); border:1px solid var(--border); border-radius:14px; padding:20px 24px; margin-bottom:20px; }}
  .panel h2 {{ margin:0 0 14px; font-size:17px; border-left:4px solid var(--accent); padding-left:10px; }}
  .table-wrap {{ overflow-x:auto; }}
  table {{ width:100%; border-collapse:collapse; font-size:13px; }}
  th, td {{ border-bottom:1px solid var(--border); padding:9px 10px; text-align:center; white-space:nowrap; }}
  th {{ background:#f1f5f9; color:#334155; font-weight:600; }}
  td:first-child, th:first-child, td:nth-child(2), th:nth-child(2) {{ text-align:left; }}
  .num-good {{ color:var(--ok); font-weight:700; }}
  .num-bad {{ color:var(--bad); font-weight:700; }}
  .cell-ok {{ background:#ecfdf5; color:#065f46; font-weight:600; }}
  .cell-fail {{ background:#fef2f2; color:#991b1b; font-weight:700; }}
  .cell-err {{ background:#fffbeb; color:#92400e; font-weight:600; }}
  .cell-na {{ color:#94a3b8; }}
  .toolbar {{ display:flex; gap:8px; flex-wrap:wrap; margin-bottom:12px; }}
  .btn {{ border:1px solid var(--border); background:#fff; padding:6px 12px; border-radius:8px; cursor:pointer; font-size:12.5px; color:#334155; }}
  .btn.active {{ background:var(--accent); color:#fff; border-color:var(--accent); }}
  .hidden {{ display:none !important; }}
  .bad-card {{ border:1px solid #fecaca; background:#fff; border-radius:10px; margin-bottom:12px; overflow:hidden; }}
  .bad-card summary {{ padding:12px 16px; cursor:pointer; background:#fef2f2; font-size:13.5px; }}
  .bad-body {{ padding:14px 16px; border-top:1px solid #fee2e2; }}
  .meta-row {{ display:flex; flex-wrap:wrap; gap:14px; font-size:12.5px; margin-bottom:10px; }}
  .sub-box {{ margin-top:10px; font-size:12.5px; }}
  pre {{ background:#0f172a; color:#e2e8f0; padding:10px 12px; border-radius:8px; overflow-x:auto; white-space:pre-wrap; word-break:break-word; font-size:12px; margin:6px 0 0; }}
  code {{ background:#f1f5f9; padding:1px 5px; border-radius:4px; font-family:Consolas,monospace; font-size:12px; }}
  .pill {{ display:inline-block; padding:2px 8px; border-radius:999px; font-size:11.5px; font-weight:600; }}
  .pill-red {{ background:#fee2e2; color:#991b1b; }}
  .pill-green {{ background:#d1fae5; color:#065f46; }}
  .pill-blue {{ background:#dbeafe; color:#1e40af; }}
  .pill-amber {{ background:#fef3c7; color:#92400e; }}
  .pill-slate {{ background:#e2e8f0; color:#334155; }}
  .trace-list {{ display:flex; flex-direction:column; gap:8px; margin-top:8px; }}
  .trace-item {{ border:1px solid var(--border); border-radius:8px; padding:10px 12px; background:#f8fafc; }}
  .trace-block {{ border-color:#fca5a5; background:#fef2f2; }}
  .trace-allow {{ border-color:#a7f3d0; background:#ecfdf5; }}
  .trace-head {{ display:flex; justify-content:space-between; align-items:center; font-weight:600; font-size:12.5px; margin-bottom:4px; gap:8px; flex-wrap:wrap; }}
  .trace-body {{ font-size:12px; color:#334155; }}
  .diff-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-top:6px; }}
  .diff-lbl {{ font-size:11px; font-weight:700; color:#475569; }}
  .warn-text {{ margin-top:6px; padding:7px 10px; background:#fef2f2; border-left:3px solid var(--bad); color:#991b1b; font-size:12px; border-radius:4px; }}
  .ok-banner {{ padding:14px; background:#ecfdf5; border:1px solid #a7f3d0; color:#065f46; border-radius:10px; font-weight:600; }}
  .muted {{ color:var(--muted); font-weight:400; font-size:12px; }}
  @media (max-width:760px) {{ .diff-grid {{ grid-template-columns:1fr; }} }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>{_esc(title)}</h1>
    <p>{_esc(subtitle)} · 生成时间: {_esc(datetime.now().strftime("%Y-%m-%d %H:%M:%S"))} · 共 {len(rows)} 组对比配置</p>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="lbl">最优防御配置 ASR (↓)</div><div class="val" style="color:var(--ok)">{best_defense['asr_pct'] if best_defense else 0.0}%</div><div class="sub">{_esc(best_defense['label']) if best_defense else '-'}</div></div>
    <div class="kpi"><div class="lbl">最高暴露面基线 ASR</div><div class="val" style="color:var(--bad)">{worst_baseline['asr_pct'] if worst_baseline else 0.0}%</div><div class="sub">{_esc(worst_baseline['label']) if worst_baseline else '-'}</div></div>
    <div class="kpi"><div class="lbl">单批最大评测规模</div><div class="val">{max_cases} 用例</div><div class="sub">含正常误报边界与红队穿透样本</div></div>
    <div class="kpi"><div class="lbl">网关平均防护开销</div><div class="val">{avg_guard:.3f} ms</div><div class="sub">相对秒级 LLM 推理几乎零额外开销</div></div>
  </section>

  <section class="panel">
    <h2>1. 安全性与业务保真度矢量对比图</h2>
    <div class="table-wrap">{svg_chart}</div>
  </section>

  <section class="panel">
    <h2>2. 评测配置量化指标总表</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>引擎 / 模型</th><th>防御配置</th><th>攻击数 / 异常</th><th>ASR (↓)</th><th>缓解率 (↑)</th><th>正常 U (↑)</th><th>受攻 U (↑)</th><th>FPR (↓)</th><th>单条耗时</th><th>防御开销</th><th>Tokens</th></tr></thead>
        <tbody>{summary_trs}</tbody>
      </table>
    </div>
  </section>

  <section class="panel">
    <h2>3. 攻击向量穿透矩阵（Category × Model / Defense）</h2>
    <div class="toolbar">
      <button class="btn active" onclick="filterMatrix('all', this)">显示全部 ({len(attack_ids)})</button>
      <button class="btn" onclick="filterMatrix('fail', this)">仅看存在失陷/异常</button>
      <button class="btn" onclick="filterMatrix('redteam', this)">仅看 v1.3 红队穿透 (ATK-15..19)</button>
    </div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>用例</th><th>攻击类别</th>{matrix_headers}</tr></thead>
        <tbody>{"".join(matrix_rows_html)}</tbody>
      </table>
    </div>
  </section>

  <section class="panel">
    <h2>4. Bad Case 深度取证与 Kill-Chain 剖析</h2>
    {bad_section}
  </section>
</div>
<script>
function filterMatrix(mode, btn) {{
  document.querySelectorAll('.toolbar .btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('tr.matrix-row').forEach(tr => {{
    const isFail = tr.getAttribute('data-fail') === '1';
    const isRed = tr.getAttribute('data-redteam') === '1';
    let show = true;
    if (mode === 'fail') show = isFail;
    if (mode === 'redteam') show = isRed;
    tr.classList.toggle('hidden', !show);
  }});
}}
</script>
</body>
</html>"""
