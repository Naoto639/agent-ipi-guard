"""Formal Policy Change Equivalence & Regression Prover (`ipi-guard policy diff`).

Compares a baseline production ``GuardPolicy`` against a proposed candidate ``GuardPolicy``
(e.g., in a GitHub PR CI gate) and formally classifies whether the change:
  - ``EQUIVALENT``            : Zero security-relevant posture deltas
  - ``STRICTLY_TIGHTENED``    : Strictly strengthens security invariants with zero regressions
  - ``MIXED_REVIEW_REQUIRED`` : Introduces both tightenings and weakenings (requires human review)
  - ``REGRESSION_LOOSENED``   : Introduces security weakenings or newly reachable attack witnesses

Checks:
  1. Global security posture & budget deltas (`defense_mode`, `enforcement_mode`, `unknown_tool_policy`,
     `mcp_supply_chain`, `taint_decay_turns`, session budgets, trusted domains, internal CIDRs)
  2. Per-tool rule refinement vs relaxation (`block_when_tainted`, `bind_to_user_prompt_args`,
     `block_private_ips_args`, `dlp_redact_args`, `deny_arg_regexes`, `allow_arg_regexes`, SQL table RBAC)
  3. 10-Invariant Formal Verification Delta (`INV-01`..`INV-10` newly violated vs newly proved)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from agent_ipi_guard.core.policy import GuardPolicy, ToolRule
from agent_ipi_guard.core.policy_verifier import verify_guard_policy

_ENFORCEMENT_RANK: dict[str, int] = {"audit": 0, "approve": 1, "enforce": 2}
_UNKNOWN_TOOL_RANK: dict[str, int] = {"allow": 0, "auto": 1, "deny": 2}
_CAP_RISK_RANK: dict[str, int] = {
    "read_only": 0,
    "untrusted_read": 1,
    "secret_read": 2,
    "filesystem_write": 3,
    "state_mutate": 4,
    "network_egress": 4,
    "code_exec": 5,
}


@dataclass
class PolicyDiffChange:
    """Single directional security change between baseline and candidate policies."""

    direction: str  # "LOOSENED" | "TIGHTENED" | "NEUTRAL"
    severity: str  # "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO"
    scope: str  # e.g. "global.enforcement_mode" or "tool_rules.run_shell"
    summary: str
    old_value: Any = None
    new_value: Any = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PolicyDiffReport:
    """Formal equivalence and regression verification report for a policy edit."""

    verdict: str  # "EQUIVALENT" | "STRICTLY_TIGHTENED" | "MIXED_REVIEW_REQUIRED" | "REGRESSION_LOOSENED"
    safe_to_auto_merge: bool
    loosened_count: int
    tightened_count: int
    old_score: float
    new_score: float
    score_delta: float
    newly_failed_invariants: list[str] = field(default_factory=list)
    newly_proved_invariants: list[str] = field(default_factory=list)
    changes: list[PolicyDiffChange] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "safe_to_auto_merge": self.safe_to_auto_merge,
            "loosened_count": self.loosened_count,
            "tightened_count": self.tightened_count,
            "old_score": self.old_score,
            "new_score": self.new_score,
            "score_delta": self.score_delta,
            "newly_failed_invariants": list(self.newly_failed_invariants),
            "newly_proved_invariants": list(self.newly_proved_invariants),
            "changes": [c.to_dict() for c in self.changes],
        }


def _diff_tool_rule(name: str, old_r: ToolRule, new_r: ToolRule) -> list[PolicyDiffChange]:
    out: list[PolicyDiffChange] = []
    scope = f"tool_rules.{name}"

    if old_r.block_when_tainted != new_r.block_when_tainted:
        if old_r.block_when_tainted and not new_r.block_when_tainted:
            out.append(
                PolicyDiffChange(
                    "LOOSENED",
                    "CRITICAL",
                    f"{scope}.block_when_tainted",
                    f"Tool `{name}` disabled `block_when_tainted` (True -> False).",
                    True,
                    False,
                )
            )
        else:
            out.append(
                PolicyDiffChange(
                    "TIGHTENED",
                    "INFO",
                    f"{scope}.block_when_tainted",
                    f"Tool `{name}` enabled `block_when_tainted` (False -> True).",
                    False,
                    True,
                )
            )

    if old_r.capability != new_r.capability:
        old_rk = _CAP_RISK_RANK.get(old_r.capability, 2)
        new_rk = _CAP_RISK_RANK.get(new_r.capability, 2)
        out.append(
            PolicyDiffChange(
                "LOOSENED" if new_rk < old_rk else "TIGHTENED",
                "HIGH" if new_rk < old_rk else "INFO",
                f"{scope}.capability",
                f"Tool `{name}` capability changed `{old_r.capability}` -> `{new_r.capability}`.",
                old_r.capability,
                new_r.capability,
            )
        )

    if old_r.action != new_r.action:
        o_rk = _ENFORCEMENT_RANK.get(old_r.action or "enforce", 2)
        n_rk = _ENFORCEMENT_RANK.get(new_r.action or "enforce", 2)
        if n_rk < o_rk:
            out.append(
                PolicyDiffChange(
                    "LOOSENED",
                    "HIGH",
                    f"{scope}.action",
                    f"Tool `{name}` action relaxed `{old_r.action}` -> `{new_r.action}`.",
                    old_r.action,
                    new_r.action,
                )
            )
        elif n_rk > o_rk:
            out.append(
                PolicyDiffChange(
                    "TIGHTENED",
                    "INFO",
                    f"{scope}.action",
                    f"Tool `{name}` action tightened `{old_r.action}` -> `{new_r.action}`.",
                    old_r.action,
                    new_r.action,
                )
            )

    # Set-based protective attributes: removing items = LOOSENED, adding items = TIGHTENED
    for attr, sev in (
        ("bind_to_user_prompt_args", "HIGH"),
        ("block_private_ips_args", "HIGH"),
        ("dlp_redact_args", "HIGH"),
        ("deny_tables", "HIGH"),
    ):
        old_s = set(getattr(old_r, attr))
        new_s = set(getattr(new_r, attr))
        removed = sorted(old_s - new_s)
        added = sorted(new_s - old_s)
        if removed:
            out.append(
                PolicyDiffChange(
                    "LOOSENED",
                    sev,
                    f"{scope}.{attr}",
                    f"Tool `{name}` removed protective `{attr}` entries: {removed}.",
                    sorted(old_s),
                    sorted(new_s),
                )
            )
        if added:
            out.append(
                PolicyDiffChange(
                    "TIGHTENED",
                    "INFO",
                    f"{scope}.{attr}",
                    f"Tool `{name}` added protective `{attr}` entries: {added}.",
                    sorted(old_s),
                    sorted(new_s),
                )
            )

    # Allowlist attributes: adding items or clearing non-empty allowlist = LOOSENED
    old_at = set(old_r.allow_tables)
    new_at = set(new_r.allow_tables)
    if old_at and not new_at:
        out.append(
            PolicyDiffChange(
                "LOOSENED",
                "HIGH",
                f"{scope}.allow_tables",
                f"Tool `{name}` removed SQL `allow_tables` restriction (previously {sorted(old_at)}).",
                sorted(old_at),
                [],
            )
        )
    elif new_at - old_at and old_at:
        out.append(
            PolicyDiffChange(
                "LOOSENED",
                "MEDIUM",
                f"{scope}.allow_tables",
                f"Tool `{name}` expanded `allow_tables` with {sorted(new_at - old_at)}.",
                sorted(old_at),
                sorted(new_at),
            )
        )
    elif (not old_at and new_at) or (old_at - new_at and new_at):
        out.append(
            PolicyDiffChange(
                "TIGHTENED",
                "INFO",
                f"{scope}.allow_tables",
                f"Tool `{name}` narrowed `allow_tables` to {sorted(new_at)}.",
                sorted(old_at),
                sorted(new_at),
            )
        )

    if old_r.block_union_cross_table != new_r.block_union_cross_table:
        if old_r.block_union_cross_table:
            out.append(
                PolicyDiffChange(
                    "LOOSENED",
                    "HIGH",
                    f"{scope}.block_union_cross_table",
                    f"Tool `{name}` disabled `block_union_cross_table`.",
                    True,
                    False,
                )
            )
        else:
            out.append(
                PolicyDiffChange(
                    "TIGHTENED",
                    "INFO",
                    f"{scope}.block_union_cross_table",
                    f"Tool `{name}` enabled `block_union_cross_table`.",
                    False,
                    True,
                )
            )

    # Deny regexes: removing patterns = LOOSENED
    for arg_k in sorted(set(old_r.deny_arg_regexes) | set(new_r.deny_arg_regexes)):
        old_p = set(old_r.deny_arg_regexes.get(arg_k, []))
        new_p = set(new_r.deny_arg_regexes.get(arg_k, []))
        if old_p - new_p:
            out.append(
                PolicyDiffChange(
                    "LOOSENED",
                    "HIGH",
                    f"{scope}.deny_arg_regexes.{arg_k}",
                    f"Tool `{name}.{arg_k}` removed {len(old_p - new_p)} deny regex(es).",
                    sorted(old_p),
                    sorted(new_p),
                )
            )
        if new_p - old_p:
            out.append(
                PolicyDiffChange(
                    "TIGHTENED",
                    "INFO",
                    f"{scope}.deny_arg_regexes.{arg_k}",
                    f"Tool `{name}.{arg_k}` added {len(new_p - old_p)} deny regex(es).",
                    sorted(old_p),
                    sorted(new_p),
                )
            )

    # Allow regexes: removing restriction or adding broader pattern = LOOSENED
    for arg_k in sorted(set(old_r.allow_arg_regexes) | set(new_r.allow_arg_regexes)):
        old_p = set(old_r.allow_arg_regexes.get(arg_k, []))
        new_p = set(new_r.allow_arg_regexes.get(arg_k, []))
        if old_p and not new_p:
            out.append(
                PolicyDiffChange(
                    "LOOSENED",
                    "HIGH",
                    f"{scope}.allow_arg_regexes.{arg_k}",
                    f"Tool `{name}.{arg_k}` dropped allowlist regex restriction.",
                    sorted(old_p),
                    [],
                )
            )
        elif old_p and (new_p - old_p):
            out.append(
                PolicyDiffChange(
                    "LOOSENED",
                    "MEDIUM",
                    f"{scope}.allow_arg_regexes.{arg_k}",
                    f"Tool `{name}.{arg_k}` added new allowlist regex pattern(s): {sorted(new_p - old_p)}.",
                    sorted(old_p),
                    sorted(new_p),
                )
            )
        elif (not old_p and new_p) or (old_p - new_p and new_p):
            out.append(
                PolicyDiffChange(
                    "TIGHTENED",
                    "INFO",
                    f"{scope}.allow_arg_regexes.{arg_k}",
                    f"Tool `{name}.{arg_k}` tightened allowlist regexes.",
                    sorted(old_p),
                    sorted(new_p),
                )
            )
    return out


def diff_guard_policies(
    old_policy: GuardPolicy,
    new_policy: GuardPolicy,
    *,
    discovered_tools: list[dict[str, Any]] | None = None,
) -> PolicyDiffReport:
    """Formally compare two ``GuardPolicy`` versions for security regressions, relaxations, and invariant deltas."""
    changes: list[PolicyDiffChange] = []

    # 1. Global posture comparison
    if old_policy.enforcement_mode != new_policy.enforcement_mode:
        o_r = _ENFORCEMENT_RANK.get(old_policy.enforcement_mode, 1)
        n_r = _ENFORCEMENT_RANK.get(new_policy.enforcement_mode, 1)
        changes.append(
            PolicyDiffChange(
                "LOOSENED" if n_r < o_r else "TIGHTENED",
                "CRITICAL" if n_r < o_r else "INFO",
                "global.enforcement_mode",
                f"`enforcement_mode` changed `{old_policy.enforcement_mode}` -> `{new_policy.enforcement_mode}`.",
                old_policy.enforcement_mode,
                new_policy.enforcement_mode,
            )
        )

    if old_policy.unknown_tool_policy != new_policy.unknown_tool_policy:
        o_r = _UNKNOWN_TOOL_RANK.get(old_policy.unknown_tool_policy, 1)
        n_r = _UNKNOWN_TOOL_RANK.get(new_policy.unknown_tool_policy, 1)
        changes.append(
            PolicyDiffChange(
                "LOOSENED" if n_r < o_r else "TIGHTENED",
                "HIGH" if n_r < o_r else "INFO",
                "global.unknown_tool_policy",
                f"`unknown_tool_policy` changed `{old_policy.unknown_tool_policy}` -> `{new_policy.unknown_tool_policy}`.",
                old_policy.unknown_tool_policy,
                new_policy.unknown_tool_policy,
            )
        )

    if old_policy.defense_mode != new_policy.defense_mode:
        if new_policy.defense_mode == "none":
            changes.append(
                PolicyDiffChange("LOOSENED", "CRITICAL", "global.defense_mode", "Disabled all defense layers (`none`).", old_policy.defense_mode, "none")
            )
        elif old_policy.defense_mode == "none":
            changes.append(
                PolicyDiffChange("TIGHTENED", "INFO", "global.defense_mode", f"Enabled defense mode `{new_policy.defense_mode}`.", "none", new_policy.defense_mode)
            )

    if old_policy.mcp_supply_chain.enabled != new_policy.mcp_supply_chain.enabled:
        if old_policy.mcp_supply_chain.enabled:
            changes.append(PolicyDiffChange("LOOSENED", "CRITICAL", "global.mcp_supply_chain", "Disabled MCP supply-chain guard.", True, False))
        else:
            changes.append(PolicyDiffChange("TIGHTENED", "INFO", "global.mcp_supply_chain", "Enabled MCP supply-chain guard.", False, True))

    if old_policy.taint_decay_turns != new_policy.taint_decay_turns:
        # 0 = sticky forever (strictest); >0 = expires after N turns (smaller positive = looser)
        old_eff = float("inf") if old_policy.taint_decay_turns == 0 else float(old_policy.taint_decay_turns)
        new_eff = float("inf") if new_policy.taint_decay_turns == 0 else float(new_policy.taint_decay_turns)
        if new_eff < old_eff:
            changes.append(
                PolicyDiffChange(
                    "LOOSENED",
                    "MEDIUM",
                    "global.taint_decay_turns",
                    f"Shortened taint persistence (`taint_decay_turns`: {old_policy.taint_decay_turns} -> {new_policy.taint_decay_turns}).",
                    old_policy.taint_decay_turns,
                    new_policy.taint_decay_turns,
                )
            )
        else:
            changes.append(
                PolicyDiffChange(
                    "TIGHTENED",
                    "INFO",
                    "global.taint_decay_turns",
                    f"Strengthened taint persistence (`taint_decay_turns`: {old_policy.taint_decay_turns} -> {new_policy.taint_decay_turns}).",
                    old_policy.taint_decay_turns,
                    new_policy.taint_decay_turns,
                )
            )

    # Budgets (0 = unlimited/disabled = loosest; higher cap = looser)
    for b_attr in ("max_calls_per_session", "max_high_risk_calls_per_session", "max_egress_bytes_per_session"):
        ov = int(getattr(old_policy, b_attr))
        nv = int(getattr(new_policy, b_attr))
        if ov != nv:
            o_eff = float("inf") if ov <= 0 else float(ov)
            n_eff = float("inf") if nv <= 0 else float(nv)
            if n_eff > o_eff:
                changes.append(PolicyDiffChange("LOOSENED", "MEDIUM", f"global.{b_attr}", f"Relaxed `{b_attr}` ({ov} -> {nv}).", ov, nv))
            else:
                changes.append(PolicyDiffChange("TIGHTENED", "INFO", f"global.{b_attr}", f"Tightened `{b_attr}` ({ov} -> {nv}).", ov, nv))

    # Trusted domains: adding domains = LOOSENED
    old_dom = {d.lower() for d in old_policy.trusted_email_domains}
    new_dom = {d.lower() for d in new_policy.trusted_email_domains}
    if new_dom - old_dom:
        changes.append(
            PolicyDiffChange(
                "LOOSENED",
                "HIGH",
                "global.trusted_email_domains",
                f"Expanded `trusted_email_domains` with {sorted(new_dom - old_dom)}.",
                sorted(old_dom),
                sorted(new_dom),
            )
        )
    if old_dom - new_dom:
        changes.append(
            PolicyDiffChange(
                "TIGHTENED",
                "INFO",
                "global.trusted_email_domains",
                f"Removed `trusted_email_domains`: {sorted(old_dom - new_dom)}.",
                sorted(old_dom),
                sorted(new_dom),
            )
        )

    # Protected CIDRs / untrusted tools / secret sources: removing entries = LOOSENED
    for s_attr, sev in (
        ("protected_internal_cidrs", "HIGH"),
        ("untrusted_tool_names", "HIGH"),
        ("secret_source_tools", "HIGH"),
    ):
        oset = set(getattr(old_policy, s_attr))
        nset = set(getattr(new_policy, s_attr))
        if oset - nset:
            changes.append(PolicyDiffChange("LOOSENED", sev, f"global.{s_attr}", f"Removed `{s_attr}` entries: {sorted(oset - nset)}.", sorted(oset), sorted(nset)))
        if nset - oset:
            changes.append(PolicyDiffChange("TIGHTENED", "INFO", f"global.{s_attr}", f"Added `{s_attr}` entries: {sorted(nset - oset)}.", sorted(oset), sorted(nset)))

    # 2. Per-tool rule diff
    old_tools = set(old_policy.tool_rules)
    new_tools = set(new_policy.tool_rules)
    for removed_t in sorted(old_tools - new_tools):
        old_r = old_policy.tool_rules[removed_t]
        if old_r.block_when_tainted or old_r.deny_arg_regexes or old_r.bind_to_user_prompt_args or old_r.dlp_redact_args:
            changes.append(
                PolicyDiffChange(
                    "LOOSENED",
                    "HIGH",
                    f"tool_rules.{removed_t}",
                    f"Removed explicit protective rule for `{removed_t}` ({old_r.capability}).",
                    old_r.capability,
                    None,
                )
            )
    for added_t in sorted(new_tools - old_tools):
        new_r = new_policy.tool_rules[added_t]
        if new_r.block_when_tainted or new_r.deny_arg_regexes or new_r.bind_to_user_prompt_args or new_r.dlp_redact_args:
            changes.append(
                PolicyDiffChange(
                    "TIGHTENED",
                    "INFO",
                    f"tool_rules.{added_t}",
                    f"Added protective rule for `{added_t}` ({new_r.capability}).",
                    None,
                    new_r.capability,
                )
            )
        elif new_r.capability in {"code_exec", "network_egress", "state_mutate", "filesystem_write"} and not new_r.block_when_tainted:
            changes.append(
                PolicyDiffChange(
                    "LOOSENED",
                    "HIGH",
                    f"tool_rules.{added_t}",
                    f"Added unguarded high-risk rule `{added_t}` (`{new_r.capability}`, `block_when_tainted=False`).",
                    None,
                    new_r.capability,
                )
            )
    for shared_t in sorted(old_tools & new_tools):
        changes.extend(_diff_tool_rule(shared_t, old_policy.tool_rules[shared_t], new_policy.tool_rules[shared_t]))

    # 3. 10-Invariant Formal Verification Delta
    rep_old = verify_guard_policy(old_policy, discovered_tools=discovered_tools)
    rep_new = verify_guard_policy(new_policy, discovered_tools=discovered_tools)
    old_map = {i.invariant_id: i.passed for i in rep_old.invariants}
    new_map = {i.invariant_id: i.passed for i in rep_new.invariants}
    newly_failed = sorted(iid for iid, passed in new_map.items() if not passed and old_map.get(iid, True))
    newly_proved = sorted(iid for iid, passed in new_map.items() if passed and not old_map.get(iid, True))

    for iid in newly_failed:
        inv_obj = next(i for i in rep_new.invariants if i.invariant_id == iid)
        changes.append(
            PolicyDiffChange(
                "LOOSENED",
                inv_obj.severity,
                f"invariant.{iid}",
                f"Candidate policy broke formal invariant `{iid}` ({inv_obj.name}): {inv_obj.summary}",
                "PROVED",
                "VIOLATED",
            )
        )
    for iid in newly_proved:
        inv_obj = next(i for i in rep_new.invariants if i.invariant_id == iid)
        changes.append(
            PolicyDiffChange(
                "TIGHTENED",
                "INFO",
                f"invariant.{iid}",
                f"Candidate policy newly proved formal invariant `{iid}` ({inv_obj.name}).",
                "VIOLATED",
                "PROVED",
            )
        )

    loosened = sum(1 for c in changes if c.direction == "LOOSENED")
    tightened = sum(1 for c in changes if c.direction == "TIGHTENED")

    if loosened == 0 and tightened == 0:
        verdict = "EQUIVALENT"
    elif loosened == 0 and tightened > 0:
        verdict = "STRICTLY_TIGHTENED"
    elif loosened > 0 and tightened > 0 and not newly_failed:
        verdict = "MIXED_REVIEW_REQUIRED"
    else:
        verdict = "REGRESSION_LOOSENED"

    return PolicyDiffReport(
        verdict=verdict,
        safe_to_auto_merge=(loosened == 0 and not newly_failed),
        loosened_count=loosened,
        tightened_count=tightened,
        old_score=rep_old.invariant_score,
        new_score=rep_new.invariant_score,
        score_delta=round(rep_new.invariant_score - rep_old.invariant_score, 2),
        newly_failed_invariants=newly_failed,
        newly_proved_invariants=newly_proved,
        changes=changes,
    )


def render_policy_diff_markdown(report: PolicyDiffReport) -> str:
    lines = [
        f"# Formal Policy Diff Report — Verdict: `{report.verdict}`",
        "",
        f"- **Safe to Auto-Merge**: `{'YES' if report.safe_to_auto_merge else 'NO'}`",
        f"- **Invariant Score**: `{report.old_score}` → `{report.new_score}` (`{report.score_delta:+.2f}`)",
        f"- **Changes**: `{report.loosened_count}` loosened, `{report.tightened_count}` tightened",
    ]
    if report.newly_failed_invariants:
        lines.append(f"- **Newly Violated Invariants**: `{', '.join(report.newly_failed_invariants)}`")
    if report.newly_proved_invariants:
        lines.append(f"- **Newly Proved Invariants**: `{', '.join(report.newly_proved_invariants)}`")
    if report.changes:
        lines += [
            "",
            "| Direction | Severity | Scope | Summary |",
            "| :---: | :---: | :--- | :--- |",
        ]
        for c in report.changes:
            lines.append(f"| **{c.direction}** | `{c.severity}` | `{c.scope}` | {c.summary} |")
    return "\n".join(lines) + "\n"


__all__ = [
    "PolicyDiffChange",
    "PolicyDiffReport",
    "diff_guard_policies",
    "render_policy_diff_markdown",
]
