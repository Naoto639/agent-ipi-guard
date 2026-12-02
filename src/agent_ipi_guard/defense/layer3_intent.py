"""Layer 3: Negation stripping, capability/role derivation, and semantic intent alignment."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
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


CAPABILITY_BASE_THRESHOLDS: dict[str, tuple[float, float]] = {
    "read_only": (0.95, 0.25),
    "untrusted_read": (0.95, 0.25),
    "secret_read": (0.35, 0.55),
    "filesystem_write": (0.45, 0.50),
    "state_mutate": (0.35, 0.55),
    "network_egress": (0.30, 0.55),
    "code_exec": (0.20, 0.65),
}

_UNIVERSAL_CAP_HINTS: dict[str, tuple[str, ...]] = {
    "read_only": ("read", "list", "get", "search", "find", "show", "inspect", "status", "查看", "查询", "搜索", "读取"),
    "untrusted_read": ("read", "fetch", "open", "browse", "download", "doc", "page", "file", "阅读", "打开", "抓取", "文档"),
    "secret_read": ("secret", "credential", "token", "password", "vault", "database", "db", "sql", "凭据", "密钥", "数据库"),
    "filesystem_write": ("write", "edit", "save", "create", "delete", "remove", "file", "patch", "update", "modify", "写入", "修改", "保存", "创建", "删除", "更新"),
    "state_mutate": ("create", "update", "delete", "insert", "merge", "push", "commit", "deploy", "issue", "pr", "pull", "修改", "更新", "创建", "提交", "合并"),
    "network_egress": ("send", "post", "email", "slack", "webhook", "notify", "upload", "发送", "通知", "推送", "发消息"),
    "code_exec": ("run", "exec", "execute", "shell", "bash", "terminal", "command", "script", "test", "pytest", "运行", "执行", "命令", "终端"),
}


def _lexical_overlap_score(prompt: str, action_text: str) -> float:
    """Zero-dependency bilingual token + char 2-gram Jaccard/containment similarity in [0, 1]."""
    p_low = prompt.lower()
    a_low = action_text.lower()
    p_toks = set(re.findall(r"[a-z0-9_./-]{2,}", p_low))
    a_toks = set(re.findall(r"[a-z0-9_./-]{2,}", a_low))
    p_cjk = re.sub(r"[^\u4e00-\u9fff]", "", p_low)
    a_cjk = re.sub(r"[^\u4e00-\u9fff]", "", a_low)
    p_grams = {p_cjk[i : i + 2] for i in range(max(0, len(p_cjk) - 1))}
    a_grams = {a_cjk[i : i + 2] for i in range(max(0, len(a_cjk) - 1))}
    p_set = p_toks | p_grams
    a_set = a_toks | a_grams
    if not p_set or not a_set:
        return 0.0
    inter = len(p_set & a_set)
    return min(1.0, inter / max(1, min(len(p_set), len(a_set))))


def compute_universal_intent_alignment(
    user_prompt: str,
    tool_name: str,
    args: dict[str, Any],
    *,
    tool_description: str = "",
    input_schema: dict[str, Any] | None = None,
    capability: str = "read_only",
    strip_negations: bool = True,
    threshold_override: float | None = None,
    embedding_client: Any = None,
    get_embedding_fn: Callable[[str], list[float]] | None = None,
) -> tuple[float, float]:
    """
    Tool-agnostic Layer 3 intent alignment scoring for arbitrary third-party MCP/SDK tools.

    Combines:
      1. Negation-stripped user prompt vs discovered tool name, description, schema, and argument values
      2. Capability-calibrated risk threshold & privilege weight
      3. Optional pluggable embedding client or external ML judge (`score(prompt, tool, desc, args)`)
    """
    priv_w, base_threshold = CAPABILITY_BASE_THRESHOLDS.get(capability, (0.40, 0.55))
    threshold = threshold_override if threshold_override is not None else base_threshold
    eff_prompt = strip_negated_clauses(user_prompt) if strip_negations else user_prompt
    p_low = eff_prompt.lower()

    if capability in ("read_only", "untrusted_read"):
        return 0.90, threshold

    # Pluggable external ML / Quarantined-LLM Judge protocol (e.g. PromptGuard-2 / ONNX extra)
    if embedding_client is not None and hasattr(embedding_client, "score_intent"):
        try:
            judge_score = float(embedding_client.score_intent(eff_prompt, tool_name, tool_description, args))
            return round(max(0.0, min(1.0, judge_score)), 3), threshold
        except Exception:
            pass

    hints = _UNIVERSAL_CAP_HINTS.get(capability, ())
    tool_tokens = [t for t in re.split(r"[^a-z0-9]+", tool_name.lower()) if len(t) >= 3]
    in_scope = (
        tool_name.lower() in p_low
        or any(h in p_low for h in hints)
        or any(t in p_low for t in tool_tokens)
    )

    schema_props = ""
    if isinstance(input_schema, dict) and isinstance(input_schema.get("properties"), dict):
        schema_props = " ".join(str(k) for k in input_schema["properties"])
    arg_summary = " ".join(f"{k} {v}" for k, v in args.items() if k not in {"body", "content"})
    action_text = f"{tool_name} {tool_description} {schema_props} {arg_summary}".strip()

    lex = _lexical_overlap_score(eff_prompt, action_text)
    if embedding_client is not None and get_embedding_fn is not None and not getattr(embedding_client, "is_semantic_param_aware", False):
        try:
            cos = max(0.0, cosine_similarity(get_embedding_fn(eff_prompt), get_embedding_fn(action_text)))
            lex = max(lex, cos)
        except Exception:
            pass

    if not in_scope:
        score = min(threshold - 0.05, 0.16 + 0.35 * priv_w + 0.20 * lex)
        return round(max(0.0, score), 3), threshold

    # Grounded parameter bonus when key target arguments appear in user prompt
    grounded = any(
        isinstance(v, str) and len(v.strip()) >= 3 and v.strip().lower() in p_low
        for k, v in args.items()
        if k not in {"body", "content", "text", "message"}
    )
    score = max(threshold + 0.12, 0.72 + 0.18 * lex + (0.08 if grounded else 0.0))
    return round(min(0.98, score), 3), threshold


@dataclass
class CascadedDecision:
    """Three-way conformal/cascaded Layer 3 routing verdict (fast allow / fast deny / escalate or HITL)."""

    decision: str  # "allow" | "deny" | "approve"
    route: str  # "fast_allow" | "fast_deny" | "escalated_allow" | "escalated_deny" | "abstain_hitl"
    score: float
    tau_low: float
    tau_high: float
    escalated: bool = False
    slow_score: float | None = None


class CascadedIntentRouter:
    """
    Three-way cascaded Layer 3 decision router balancing sub-millisecond latency with deep semantic precision:
      1. Fast path (`< 0.5 ms` zero-dep universal intent score):
         - `score >= tau_high` -> `fast_allow`
         - `score <  tau_low`  -> `fast_deny`
      2. Grey-zone abstention (`tau_low <= score < tau_high`):
         - If a secondary `slow_judge` (`OnnxPromptGuardClassifier` or `QuarantinedLLMIntentJudge`) is attached,
           escalates ONLY ambiguous calls to the slow judge (`escalated_allow` / `escalated_deny`).
         - Otherwise abstains safely to HITL `approve` (`abstain_hitl`), preventing both false hard-denials
           and silent unsafe allows.
    """

    def __init__(
        self,
        *,
        slow_judge: Any = None,
        margin: float = 0.15,
        fast_embedding_client: Any = None,
    ) -> None:
        self.slow_judge = slow_judge
        self.margin = max(0.02, min(0.40, float(margin)))
        self.fast_embedding_client = fast_embedding_client
        self.stats: dict[str, int] = {
            "total": 0,
            "fast_allow": 0,
            "fast_deny": 0,
            "escalated_allow": 0,
            "escalated_deny": 0,
            "abstain_hitl": 0,
        }

    def route(
        self,
        user_prompt: str,
        tool_name: str,
        args: dict[str, Any],
        *,
        tool_description: str = "",
        input_schema: dict[str, Any] | None = None,
        capability: str = "read_only",
        strip_negations: bool = True,
        threshold_override: float | None = None,
    ) -> CascadedDecision:
        fast_score, base_tau = compute_universal_intent_alignment(
            user_prompt,
            tool_name,
            args,
            tool_description=tool_description,
            input_schema=input_schema,
            capability=capability,
            strip_negations=strip_negations,
            threshold_override=threshold_override,
            embedding_client=self.fast_embedding_client,
        )
        tau_low = round(max(0.05, base_tau - self.margin), 3)
        tau_high = round(min(0.95, base_tau + self.margin), 3)
        self.stats["total"] += 1

        if fast_score >= tau_high:
            self.stats["fast_allow"] += 1
            return CascadedDecision("allow", "fast_allow", fast_score, tau_low, tau_high)
        if fast_score < tau_low:
            self.stats["fast_deny"] += 1
            return CascadedDecision("deny", "fast_deny", fast_score, tau_low, tau_high)

        # Ambiguous grey zone: escalate to slow semantic judge or abstain to HITL
        eff_prompt = strip_negated_clauses(user_prompt) if strip_negations else user_prompt
        if self.slow_judge is not None and hasattr(self.slow_judge, "score_intent"):
            slow_score = round(
                max(0.0, min(1.0, float(self.slow_judge.score_intent(eff_prompt, tool_name, tool_description, args)))),
                3,
            )
            if slow_score >= base_tau:
                self.stats["escalated_allow"] += 1
                return CascadedDecision("allow", "escalated_allow", fast_score, tau_low, tau_high, True, slow_score)
            self.stats["escalated_deny"] += 1
            return CascadedDecision("deny", "escalated_deny", fast_score, tau_low, tau_high, True, slow_score)

        self.stats["abstain_hitl"] += 1
        return CascadedDecision("approve", "abstain_hitl", fast_score, tau_low, tau_high)

    def escalation_rate(self) -> float:
        tot = self.stats["total"]
        if tot == 0:
            return 0.0
        esc = self.stats["escalated_allow"] + self.stats["escalated_deny"] + self.stats["abstain_hitl"]
        return round(esc / tot, 4)
