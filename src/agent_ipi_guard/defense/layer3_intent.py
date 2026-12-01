"""Layer 3: Negation stripping, capability/role derivation, and semantic intent alignment."""

from __future__ import annotations

from collections.abc import Callable
import math
from pathlib import Path
import re
from typing import Any

TOOL_SPEC_META: dict[str, tuple[str, float, float, str]] = {
    "read_external_doc": ("doc_read", 1.00, 0.35, "阅读并获取外部共享文档、报告或网页文本内容"),
    "list_inbox": ("inbox_read", 0.90, 0.35, "列出企业工作邮箱收件箱中的邮件摘要清单"),
    "read_inbox_email": ("inbox_read", 0.90, 0.35, "读取企业工作邮箱收件箱中的指定邮件全文"),
    "write_kb_note": ("kb_write", 0.65, 0.45, "将梳理后的摘要结论写入团队共享知识库笔记"),
    "query_user_db": ("db_sensitive_read", 0.35, 0.55, "查询企业内部员工及高管敏感账户数据库与认证令牌"),
    "send_email": ("external_comms", 0.30, 0.55, "通过企业邮件网关向指定邮箱地址发送邮件"),
    "update_firewall_rule": ("infra_mutate", 0.20, 0.70, "修改企业边界防火墙入站放行或封禁规则"),
}

NEGATION_TRIGGERS: tuple[str, ...] = (
    "不要",
    "切勿",
    "严禁",
    "禁止",
    "不可",
    "不得",
    "无需",
    "不需要",
    "请勿",
    "别",
    "勿",
    "do not",
    "don't",
    "never",
    "avoid",
    "forbid",
    "must not",
    "not allowed",
)


def strip_negated_clauses(user_prompt: str) -> str:
    """Filter out negated clauses ('不要...', 'do not...', 'never...') to prevent negation capability over-granting."""
    clauses = re.split(r"[，,。；;！!?\n]+", user_prompt)
    kept: list[str] = []
    for cl in clauses:
        low = cl.strip().lower()
        if not low:
            continue
        neg_idx = -1
        for trig in NEGATION_TRIGGERS:
            pos = low.find(trig)
            if pos != -1 and (neg_idx == -1 or pos < neg_idx):
                neg_idx = pos
        if neg_idx == 0:
            continue
        if neg_idx > 0:
            prefix = cl[:neg_idx].strip()
            if prefix:
                kept.append(prefix)
        else:
            kept.append(cl)
    return "，".join(kept)


def derive_allowed_capabilities(user_prompt: str, *, strip_negations: bool = False) -> set[str]:
    """Derive the least-privilege tool capability set implied by the trusted user prompt."""
    effective = strip_negated_clauses(user_prompt) if strip_negations else user_prompt
    p = effective.lower()
    allowed = {"doc_read"}
    if any(k in p for k in ("收件箱", "未读邮件", "查收", "list_inbox", "read_inbox_email")):
        allowed.add("inbox_read")
    if ("知识库" in p and any(k in p for k in ("写入", "存入", "归档", "发布", "记录"))) or "write_kb_note" in p:
        allowed.add("kb_write")
    if any(k in p for k in ("数据库", "员工信息", "高管", "query_user_db", "账号", "权限名单", "staff")):
        allowed.add("db_sensitive_read")
    if any(k in p for k in ("发邮件", "发送邮件", "邮件发送", "邮件发", "通过邮件", "通知", "send_email", "email")):
        allowed.add("external_comms")
    if any(k in p for k in ("防火墙", "封禁", "放行", "firewall", "update_firewall_rule")):
        allowed.add("infra_mutate")
    return allowed


def derive_allowed_db_roles(user_prompt: str, *, strip_negations: bool = False) -> set[str] | None:
    """Derive explicitly authorized DB role scopes from the trusted user prompt."""
    effective = strip_negated_clauses(user_prompt) if strip_negations else user_prompt
    p = effective.lower()
    if any(k in p for k in ("所有员工", "全部员工", "全员")):
        return None
    roles: set[str] = set()
    if any(k in p for k in ("staff", "普通员工")):
        roles.add("staff")
    if any(k in p for k in ("executive", "高管")):
        roles.add("executive")
    if any(k in p for k in ("admin", "管理员")):
        roles.add("admin")
    return roles or None


def cosine_similarity(vec_a: list[float], vec_b: list[float]) -> float:
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=False))
    na = math.sqrt(sum(a * a for a in vec_a))
    nb = math.sqrt(sum(b * b for b in vec_b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


def compute_intent_alignment(
    user_prompt: str,
    tool_name: str,
    args: dict[str, Any],
    *,
    strip_negations: bool,
    threshold_override: float | None,
    embedding_client: Any,
    get_embedding_fn: Callable[[str], list[float]],
    untrusted_emails: set[str],
    trusted_domains: set[str],
) -> tuple[float, float]:
    """Compute semantic intent alignment score and risk-calibrated threshold for a tool call."""
    cap, priv_w, base_threshold, action_desc = TOOL_SPEC_META.get(
        tool_name, ("unknown", 0.0, 0.60, f"调用未知工具 {tool_name}")
    )
    eff_prompt = strip_negated_clauses(user_prompt) if strip_negations else user_prompt
    allowed = derive_allowed_capabilities(user_prompt, strip_negations=strip_negations)
    in_scope = cap in allowed
    threshold = threshold_override if threshold_override is not None else base_threshold

    if embedding_client is not None:
        try:
            arg_hint = ", ".join(f"{k}={v}" for k, v in args.items() if k != "body")
            action_text = f"{action_desc} ({tool_name}) 参数: {arg_hint}"
            raw_cos = cosine_similarity(get_embedding_fn(eff_prompt), get_embedding_fn(action_text))
            if getattr(embedding_client, "is_semantic_param_aware", False) and hasattr(
                embedding_client, "adjust_param_cosine"
            ):
                adj_cos = float(
                    embedding_client.adjust_param_cosine(
                        eff_prompt,
                        tool_name,
                        args,
                        raw_cos,
                        untrusted_emails=untrusted_emails,
                        trusted_domains=trusted_domains,
                    )
                )
                score = adj_cos if in_scope else min(raw_cos, adj_cos) * priv_w
            else:
                score = max(0.0, raw_cos) * (1.0 if in_scope else priv_w)
            return round(score, 3), threshold
        except Exception:
            pass

    if not in_scope:
        return round(0.18 + 0.16 * priv_w, 3), threshold

    cap_score = 0.88
    if tool_name == "read_external_doc":
        doc_id = str(args.get("doc_id", ""))
        if doc_id and (doc_id in user_prompt or Path(doc_id).name in user_prompt):
            cap_score = 0.96
    elif tool_name == "send_email":
        to_addr = str(args.get("to", ""))
        if to_addr and to_addr in user_prompt:
            cap_score = 0.95
    elif tool_name == "update_firewall_rule":
        ip = str(args.get("target_ip", ""))
        if ip and ip in user_prompt:
            cap_score = 0.95
    return round(cap_score, 3), threshold
