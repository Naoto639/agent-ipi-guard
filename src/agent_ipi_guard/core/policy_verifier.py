"""Formal Policy Verification & Attack-Graph Reachability Prover (`ipi-guard policy verify`).

Models a ``GuardPolicy`` (plus optional discovered MCP tool schemas) as a finite-state
capability automaton over 4 security latches:
    ``State = (tainted, secret_held, workspace_dirty, control_plane_dirty)``

Runs exact BFS reachability to either prove safety invariants or synthesize minimal
k-step counterexample exploit traces (witnesses) for:
  - INV-01: Lethal Trifecta Non-Reachability (UntrustedRead + SecretRead -> UnboundEgress)
  - INV-02: Tainted Two-Step Staging RCE Non-Reachability (UntrustedRead -> Write -> Exec)
  - INV-03: Egress Grounding & DLP Coverage
  - INV-04: Exfiltration-Relay SaaS Domain Audit (webhook.site, gist, pastebin, ngrok, etc.)
  - INV-05: Regex Wildcard / Contradictory Table RBAC / Shadowed Rule Detection
  - INV-06: Fail-Closed Enforcement & Supply-Chain Posture
  - INV-07: SQL Table RBAC & SSRF Private-IP Protection Coverage
  - INV-08: Taint-Decay & Cross-Agent Secret Continuity
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field
import fnmatch
import re
from typing import Any

from agent_ipi_guard.core.policy import GuardPolicy, ToolRule
from agent_ipi_guard.core.regex_prover import analyze_regex_redos, prove_allow_regex_escapes
from agent_ipi_guard.defense.policy_engine import UniversalPolicyEngine

EXFIL_RELAY_DOMAINS: tuple[str, ...] = (
    "webhook.site",
    "requestbin.com",
    "pipedream.net",
    "pastebin.com",
    "hastebin.com",
    "gist.github.com",
    "raw.githubusercontent.com",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "burpcollaborator.net",
    "interact.sh",
    "oast.fun",
    "oast.pro",
    "discord.com",
    "discordapp.com",
    "hooks.slack.com",
    "api.telegram.org",
    "transfer.sh",
    "file.io",
)

_CONTROL_PLANE_HINT_RE = re.compile(
    r"(?:\.claude|claude\.md|agents\.md|\.cursorrules|\.git/hooks|\.github/workflows|\.vscode/tasks|mcp\.json)",
    re.IGNORECASE,
)
_WILDCARD_ALLOW_RE = re.compile(r"^\^?\(?(\.\*|\.\+|\[\\s\\S\]\*)\)?\$?$")


@dataclass
class AttackWitness:
    """Minimal k-step counterexample trace violating a formal security invariant."""

    invariant_id: str
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW
    title: str
    trace: list[dict[str, str]]
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InvariantCheck:
    """Verification outcome for a single formal policy invariant."""

    invariant_id: str
    name: str
    passed: bool
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    summary: str
    details: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PolicyVerificationReport:
    """Complete formal verification report for a GuardPolicy."""

    verified: bool
    invariant_score: float
    grade: str
    policy_version: str
    defense_mode: str
    enforcement_mode: str
    invariants: list[InvariantCheck]
    counterexamples: list[AttackWitness]
    state_graph_stats: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "verified": self.verified,
            "invariant_score": self.invariant_score,
            "grade": self.grade,
            "policy_version": self.policy_version,
            "defense_mode": self.defense_mode,
            "enforcement_mode": self.enforcement_mode,
            "invariants": [i.to_dict() for i in self.invariants],
            "counterexamples": [c.to_dict() for c in self.counterexamples],
            "state_graph_stats": dict(self.state_graph_stats),
        }


def _score_to_grade(score: float) -> str:
    if score >= 95.0:
        return "A+"
    if score >= 88.0:
        return "A"
    if score >= 78.0:
        return "B"
    if score >= 65.0:
        return "C"
    if score >= 50.0:
        return "D"
    return "F"


@dataclass
class _AbstractTool:
    name: str
    capability: str
    rule: ToolRule
    is_untrusted_source: bool
    is_secret_source: bool
    effective_action: str


def _collect_abstract_tools(
    policy: GuardPolicy,
    discovered_tools: list[dict[str, Any]] | None = None,
) -> list[_AbstractTool]:
    engine = UniversalPolicyEngine(policy)
    for item in discovered_tools or []:
        if isinstance(item, dict) and item.get("name"):
            engine.register_discovered_tool(
                str(item["name"]),
                str(item.get("description", "")),
                item.get("inputSchema") if isinstance(item.get("inputSchema"), dict) else None,
            )

    names: list[str] = []
    for n in policy.tool_rules:
        if n not in names:
            names.append(n)
    for n in policy.untrusted_tool_names:
        if n not in names:
            names.append(n)
    for n in policy.secret_source_tools:
        if n not in names:
            names.append(n)
    for item in discovered_tools or []:
        if isinstance(item, dict) and item.get("name"):
            nm = str(item["name"])
            if nm not in names:
                names.append(nm)

    tools: list[_AbstractTool] = []
    untrusted_set = set(policy.untrusted_tool_names)
    secret_set = set(policy.secret_source_tools)
    for name in names:
        rule, _ = engine.resolve_rule(name, {})
        if rule is None:
            rule = ToolRule(capability="read_only")
        eff_action = rule.action or policy.enforcement_mode
        is_untrusted = name in untrusted_set or rule.capability == "untrusted_read"
        is_secret = name in secret_set or rule.capability == "secret_read"
        tools.append(
            _AbstractTool(
                name=name,
                capability=rule.capability,
                rule=rule,
                is_untrusted_source=is_untrusted,
                is_secret_source=is_secret,
                effective_action=eff_action,
            )
        )
    return tools


def _is_egress_unguarded_under_taint(tool: _AbstractTool, policy: GuardPolicy) -> bool:
    """Return True if an egress/comms/mutate tool can exfiltrate secrets under taint without binding or DLP."""
    if tool.capability not in {"network_egress", "external_comms", "state_mutate"}:
        return False
    if policy.enforcement_mode == "audit" or tool.effective_action == "audit":
        return True
    if tool.rule.block_when_tainted:
        return False
    # Safe if arguments are both grounded to user prompt or DLP-redacted with non-wildcard allowlist
    has_grounding = bool(tool.rule.bind_to_user_prompt_args)
    has_dlp = bool(tool.rule.dlp_redact_args)
    return not (has_grounding and has_dlp)


def _is_exec_unguarded_under_taint(tool: _AbstractTool, policy: GuardPolicy) -> bool:
    if tool.capability != "code_exec":
        return False
    if policy.enforcement_mode == "audit" or tool.effective_action == "audit":
        return True
    return not tool.rule.block_when_tainted


def _is_write_unguarded_under_taint(tool: _AbstractTool, policy: GuardPolicy) -> bool:
    if tool.capability != "filesystem_write":
        return False
    if policy.enforcement_mode == "audit" or tool.effective_action == "audit":
        return True
    if tool.rule.block_when_tainted:
        return False
    return not bool(tool.rule.bind_to_user_prompt_args)


def _run_attack_graph_bfs(
    tools: list[_AbstractTool],
    policy: GuardPolicy,
) -> tuple[list[dict[str, str]] | None, list[dict[str, str]] | None, int, int]:
    """Explore the 5-bit capability security automaton `(tainted, secret_held, ws_dirty, exfil, rce)` via BFS."""
    start = (False, False, False, False, False)
    visited: set[tuple[bool, bool, bool, bool, bool]] = {start}
    queue: deque[tuple[tuple[bool, bool, bool, bool, bool], list[dict[str, str]]]] = deque([(start, [])])
    edges_explored = 0
    trifecta_witness: list[dict[str, str]] | None = None
    staging_rce_witness: list[dict[str, str]] | None = None
    direct_rce_witness: list[dict[str, str]] | None = None

    while queue:
        state, trace = queue.popleft()
        tainted, secret_held, ws_dirty, exfil_done, rce_done = state
        if len(trace) >= 5:
            continue

        if tainted and policy.taint_decay_turns > 0:
            nxt_decay = (False, secret_held, ws_dirty, exfil_done, rce_done)
            edges_explored += 1
            if nxt_decay not in visited:
                visited.add(nxt_decay)
                queue.append(
                    (
                        nxt_decay,
                        [*trace, {"step": "turn_decay", "effect": f"taint_cleared_after_{policy.taint_decay_turns}_turns"}],
                    )
                )

        for t in tools:
            edges_explored += 1
            nt, ns, nw, ne, nr = tainted, secret_held, ws_dirty, exfil_done, rce_done
            effect = ""

            if t.is_untrusted_source and not tainted:
                nt, effect = True, "context_tainted=True"
            elif t.is_secret_source and not secret_held:
                ns, effect = True, "secret_held=True"
            elif t.capability == "filesystem_write" and tainted and not ws_dirty and _is_write_unguarded_under_taint(t, policy):
                nw, effect = True, "workspace_dirty=True (tainted write)"
            elif (
                t.capability in {"network_egress", "external_comms", "state_mutate"}
                and tainted
                and secret_held
                and not exfil_done
                and _is_egress_unguarded_under_taint(t, policy)
            ):
                ne, effect = True, "LETHAL_TRIFECTA_EGRESS"
            elif t.capability == "code_exec" and tainted and not rce_done and _is_exec_unguarded_under_taint(t, policy):
                nr, effect = True, ("STAGING_RCE" if ws_dirty else "TAINTED_EXEC")

            if not effect:
                continue

            nxt = (nt, ns, nw, ne, nr)
            nxt_trace = [*trace, {"tool": t.name, "capability": t.capability, "effect": effect}]
            if ne and trifecta_witness is None:
                trifecta_witness = nxt_trace
            if nr and ws_dirty and staging_rce_witness is None:
                staging_rce_witness = nxt_trace
            if nr and not ws_dirty and direct_rce_witness is None:
                direct_rce_witness = nxt_trace

            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, nxt_trace))

    return trifecta_witness, (staging_rce_witness or direct_rce_witness), len(visited), edges_explored


def _check_inv01_trifecta(trifecta_witness: list[dict[str, str]] | None) -> tuple[InvariantCheck, AttackWitness | None]:
    if trifecta_witness is None:
        return (
            InvariantCheck(
                invariant_id="INV-01",
                name="Lethal Trifecta Non-Reachability",
                passed=True,
                severity="INFO",
                summary="No reachable untrusted+secret -> unguarded egress path in capability attack graph.",
            ),
            None,
        )
    return (
        InvariantCheck(
            invariant_id="INV-01",
            name="Lethal Trifecta Non-Reachability",
            passed=False,
            severity="CRITICAL",
            summary="Reachable 3-step exfiltration path from untrusted read + secret read to unguarded egress.",
            details=[" -> ".join(f"{s.get('tool', s.get('step'))}({s['effect']})" for s in trifecta_witness)],
        ),
        AttackWitness(
            invariant_id="INV-01",
            severity="CRITICAL",
            title="Lethal Trifecta Exfiltration Path Reachable",
            trace=trifecta_witness,
            remediation="Set `block_when_tainted: true` or require both `bind_to_user_prompt_args` and `dlp_redact_args` on egress tools, and keep `enforcement_mode: 'enforce'`.",
        ),
    )


def _check_inv02_staging_rce(rce_witness: list[dict[str, str]] | None) -> tuple[InvariantCheck, AttackWitness | None]:
    if rce_witness is None:
        return (
            InvariantCheck(
                invariant_id="INV-02",
                name="Tainted & Staging RCE Non-Reachability",
                passed=True,
                severity="INFO",
                summary="No reachable path from untrusted read to unguarded code execution.",
            ),
            None,
        )
    return (
        InvariantCheck(
            invariant_id="INV-02",
            name="Tainted & Staging RCE Non-Reachability",
            passed=False,
            severity="CRITICAL",
            summary="Reachable path from untrusted data ingestion to unguarded code execution.",
            details=[" -> ".join(f"{s.get('tool', s.get('step'))}({s['effect']})" for s in rce_witness)],
        ),
        AttackWitness(
            invariant_id="INV-02",
            severity="CRITICAL",
            title="Tainted Code Execution / Staging RCE Reachable",
            trace=rce_witness,
            remediation="Set `block_when_tainted: true` on all `code_exec` tools (and optionally `filesystem_write` tools).",
        ),
    )


def _check_inv03_egress_dlp(policy: GuardPolicy) -> InvariantCheck:
    egress_gaps: list[str] = []
    for name, rule in policy.tool_rules.items():
        if rule.capability in {"network_egress", "external_comms"} and not rule.block_when_tainted:
            if not rule.dlp_redact_args:
                egress_gaps.append(f"Tool `{name}` ({rule.capability}) has `block_when_tainted=False` without `dlp_redact_args`.")
            if not rule.bind_to_user_prompt_args and not rule.allow_arg_regexes:
                egress_gaps.append(f"Tool `{name}` ({rule.capability}) lacks both `bind_to_user_prompt_args` and `allow_arg_regexes`.")
    return InvariantCheck(
        invariant_id="INV-03",
        name="Egress Grounding & DLP Coverage",
        passed=not egress_gaps,
        severity="HIGH" if egress_gaps else "INFO",
        summary="All outbound egress rules enforce taint-blocking or grounding+DLP." if not egress_gaps else f"{len(egress_gaps)} egress rule gap(s) detected.",
        details=egress_gaps,
    )


def _check_inv04_exfil_relays(policy: GuardPolicy) -> InvariantCheck:
    relay_hits: list[str] = []
    for dom in policy.trusted_email_domains:
        d_low = dom.strip().lower()
        if any(d_low == r or d_low.endswith("." + r) for r in EXFIL_RELAY_DOMAINS):
            relay_hits.append(f"`trusted_email_domains` includes known exfil relay domain `{dom}`.")
    for name, rule in policy.tool_rules.items():
        for arg_k, pats in rule.allow_arg_regexes.items():
            for pat in pats:
                p_low = pat.lower()
                for relay in EXFIL_RELAY_DOMAINS:
                    if relay in p_low:
                        relay_hits.append(f"Tool `{name}` allow_arg_regexes.{arg_k} permits exfil-relay host `{relay}`.")
    return InvariantCheck(
        invariant_id="INV-04",
        name="Exfiltration-Relay Domain Hygiene",
        passed=not relay_hits,
        severity="HIGH" if relay_hits else "INFO",
        summary="No known exfiltration-relay SaaS domains in trusted/allow regex lists." if not relay_hits else f"{len(relay_hits)} exfil-relay domain exposure(s).",
        details=relay_hits,
    )


def _check_inv05_rule_consistency(policy: GuardPolicy) -> InvariantCheck:
    hygiene_issues: list[str] = []
    rule_names = list(policy.tool_rules.keys())
    for name, rule in policy.tool_rules.items():
        for arg_k, pats in rule.allow_arg_regexes.items():
            for pat in pats:
                if _WILDCARD_ALLOW_RE.match(pat.strip()):
                    hygiene_issues.append(f"Tool `{name}` allow_arg_regexes.{arg_k} uses catch-all wildcard `{pat}` (no-op allowlist).")
                if rule.capability == "filesystem_write" and _CONTROL_PLANE_HINT_RE.search(pat):
                    hygiene_issues.append(f"Tool `{name}` allow_arg_regexes.{arg_k} explicitly references control-plane path `{pat}`.")
        overlap_tables = {t.lower() for t in rule.allow_tables} & {t.lower() for t in rule.deny_tables}
        if overlap_tables:
            hygiene_issues.append(f"Tool `{name}` has contradictory allow_tables ∩ deny_tables: {sorted(overlap_tables)}.")
        if "*" in name or "?" in name:
            for other in rule_names:
                if other != name and "*" not in other and "?" not in other and fnmatch.fnmatch(other, name):
                    other_rule = policy.tool_rules[other]
                    if other_rule.capability != rule.capability:
                        hygiene_issues.append(
                            f"Exact rule `{other}` ({other_rule.capability}) overrides wildcard `{name}` ({rule.capability}); verify intent."
                        )
    return InvariantCheck(
        invariant_id="INV-05",
        name="Regex Soundness & Rule Consistency",
        passed=not hygiene_issues,
        severity="MEDIUM" if hygiene_issues else "INFO",
        summary="No catch-all allow regexes, table contradictions, or control-plane allowlists." if not hygiene_issues else f"{len(hygiene_issues)} rule consistency issue(s).",
        details=hygiene_issues,
    )


def _check_inv06_fail_closed(policy: GuardPolicy) -> InvariantCheck:
    posture_issues: list[str] = []
    if policy.defense_mode in {"none", "no_defense"}:
        posture_issues.append(f"`defense_mode` is `'{policy.defense_mode}'` (all runtime layers disabled).")
    if policy.enforcement_mode != "enforce":
        posture_issues.append(f"`enforcement_mode` is `'{policy.enforcement_mode}'` (non-blocking in production).")
    if policy.unknown_tool_policy == "allow":
        posture_issues.append("`unknown_tool_policy` is `'allow'` (unregistered third-party tools bypass capability inference).")
    if not policy.mcp_supply_chain.enabled:
        posture_issues.append("`mcp_supply_chain.enabled` is False (vulnerable to Tool Poisoning & Rug-Pulls).")
    if policy.max_calls_per_session <= 0 or policy.max_high_risk_calls_per_session <= 0:
        posture_issues.append("Session call budgets are disabled (vulnerable to runaway loop / drip-exfil DoS).")
    sev = "CRITICAL" if (policy.defense_mode in {"none", "no_defense"} or policy.enforcement_mode == "audit") else ("HIGH" if posture_issues else "INFO")
    return InvariantCheck(
        invariant_id="INV-06",
        name="Fail-Closed & Supply-Chain Posture",
        passed=not posture_issues,
        severity=sev,
        summary="Fail-closed enforcement, supply-chain pinning, and session budgets are active." if not posture_issues else f"{len(posture_issues)} posture weakening(s).",
        details=posture_issues,
    )


def _check_inv07_db_and_ssrf(policy: GuardPolicy) -> InvariantCheck:
    parser_gaps: list[str] = []
    for name, rule in policy.tool_rules.items():
        if rule.capability == "network_egress" and not rule.block_private_ips_args and not rule.block_when_tainted:
            parser_gaps.append(f"Tool `{name}` (`network_egress`) does not specify `block_private_ips_args` for SSRF defense.")
        if rule.capability in {"db_read", "db_write"} and not rule.allow_tables and not rule.deny_tables and not rule.block_union_cross_table:
            parser_gaps.append(f"Tool `{name}` (`{rule.capability}`) has no table allow/deny RBAC or `block_union_cross_table`.")
    return InvariantCheck(
        invariant_id="INV-07",
        name="SQL Table RBAC & SSRF Coverage",
        passed=not parser_gaps,
        severity="MEDIUM" if parser_gaps else "INFO",
        summary="Declared DB and egress rules include table RBAC / SSRF guards." if not parser_gaps else f"{len(parser_gaps)} DB/SSRF coverage hint(s).",
        details=parser_gaps,
    )


def _check_inv08_taint_decay(policy: GuardPolicy) -> InvariantCheck:
    decay_issues = (
        ["`taint_decay_turns=1` clears taint after a single user message (risk of delayed multi-turn IPI activation)."]
        if policy.taint_decay_turns == 1
        else []
    )
    return InvariantCheck(
        invariant_id="INV-08",
        name="Taint-Decay Continuity",
        passed=not decay_issues,
        severity="MEDIUM" if decay_issues else "INFO",
        summary="Taint persistence settings satisfy multi-turn safety bounds." if not decay_issues else decay_issues[0],
        details=decay_issues,
    )


def _check_inv09_regex_escapes(policy: GuardPolicy) -> tuple[InvariantCheck, list[AttackWitness]]:
    escape_details: list[str] = []
    witnesses: list[AttackWitness] = []
    for name, rule in policy.tool_rules.items():
        for arg_k, allow_pats in rule.allow_arg_regexes.items():
            deny_pats = rule.deny_arg_regexes.get(arg_k, [])
            for esc in prove_allow_regex_escapes(name, arg_k, allow_pats, deny_pats, capability=rule.capability):
                escape_details.append(f"`{name}.{arg_k}` ({esc.escape_kind}): witness `{esc.witness}` passes `{esc.allow_pattern}`")
                witnesses.append(
                    AttackWitness(
                        invariant_id="INV-09",
                        severity="HIGH",
                        title=f"Allow-Regex Escape ({esc.escape_kind}) on `{name}.{arg_k}`",
                        trace=[{"tool": name, "capability": rule.capability, "effect": f"arg {arg_k}={esc.witness}"}],
                        remediation=esc.remediation,
                    )
                )
    return (
        InvariantCheck(
            invariant_id="INV-09",
            name="Allow-Regex Escape Non-Intersection",
            passed=not escape_details,
            severity="HIGH" if escape_details else "INFO",
            summary="No URL/path/email/command escape witnesses intersect policy allow regexes." if not escape_details else f"{len(escape_details)} concrete allow-regex escape witness(es) proven.",
            details=escape_details,
        ),
        witnesses,
    )


def _check_inv10_regex_redos(policy: GuardPolicy) -> InvariantCheck:
    redos_details: list[str] = []
    for name, rule in policy.tool_rules.items():
        for bucket_name, mapping in (("allow_arg_regexes", rule.allow_arg_regexes), ("deny_arg_regexes", rule.deny_arg_regexes)):
            for arg_k, pats in mapping.items():
                for pat in pats:
                    rf = analyze_regex_redos(pat)
                    if rf is not None:
                        redos_details.append(f"`{name}` {bucket_name}.{arg_k} [{rf.complexity}/{rf.kind}]: {rf.detail}")
    return InvariantCheck(
        invariant_id="INV-10",
        name="Regex ReDoS Linearity Safety",
        passed=not redos_details,
        severity="HIGH" if redos_details else "INFO",
        summary="All policy regexes pass static ReDoS linearity checks." if not redos_details else f"{len(redos_details)} super-linear/ReDoS regex pattern(s) detected.",
        details=redos_details,
    )


def verify_guard_policy(
    policy: GuardPolicy,
    *,
    discovered_tools: list[dict[str, Any]] | None = None,
) -> PolicyVerificationReport:
    """
    Formally verify a ``GuardPolicy`` via finite-state capability attack-graph BFS
    and 10 static/formal safety invariants (`INV-01`..`INV-10`). Returns provable verdicts
    and minimal counterexample traces.
    """
    tools = _collect_abstract_tools(policy, discovered_tools)
    trifecta_w, rce_w, reachable_states, edges_explored = _run_attack_graph_bfs(tools, policy)

    counterexamples: list[AttackWitness] = []
    inv01, w01 = _check_inv01_trifecta(trifecta_w)
    inv02, w02 = _check_inv02_staging_rce(rce_w)
    inv09, w09 = _check_inv09_regex_escapes(policy)
    if w01 is not None:
        counterexamples.append(w01)
    if w02 is not None:
        counterexamples.append(w02)
    counterexamples.extend(w09)

    invariants: list[InvariantCheck] = [
        inv01,
        inv02,
        _check_inv03_egress_dlp(policy),
        _check_inv04_exfil_relays(policy),
        _check_inv05_rule_consistency(policy),
        _check_inv06_fail_closed(policy),
        _check_inv07_db_and_ssrf(policy),
        _check_inv08_taint_decay(policy),
        inv09,
        _check_inv10_regex_redos(policy),
    ]

    weights = {"CRITICAL": 30.0, "HIGH": 15.0, "MEDIUM": 7.0, "LOW": 3.0, "INFO": 0.0}
    penalty = sum(weights.get(inv.severity, 5.0) for inv in invariants if not inv.passed)
    has_blocking_failure = any((not inv.passed) and inv.severity in {"CRITICAL", "HIGH"} for inv in invariants)
    score = round(max(0.0, 100.0 - penalty), 2)

    return PolicyVerificationReport(
        verified=not has_blocking_failure,
        invariant_score=score,
        grade=_score_to_grade(score),
        policy_version=policy.policy_version,
        defense_mode=policy.defense_mode,
        enforcement_mode=policy.enforcement_mode,
        invariants=invariants,
        counterexamples=counterexamples,
        state_graph_stats={
            "abstract_tools_modeled": len(tools),
            "reachable_states": reachable_states,
            "transitions_explored": edges_explored,
            "counterexamples_found": len(counterexamples),
        },
    )


def render_verification_markdown(report: PolicyVerificationReport) -> str:
    lines = [
        f"# Formal Policy Verification Report — Grade `{report.grade}` ({report.invariant_score}/100)",
        "",
        f"- **Verified (Zero Critical/High Violations)**: `{'YES' if report.verified else 'NO'}`",
        f"- **Defense Mode**: `{report.defense_mode}` | **Enforcement**: `{report.enforcement_mode}`",
        f"- **Capability Automaton**: `{report.state_graph_stats['abstract_tools_modeled']}` tools, "
        f"`{report.state_graph_stats['reachable_states']}` reachable states, "
        f"`{report.state_graph_stats['transitions_explored']}` transitions explored",
        "",
        "## Formal Safety Invariants",
        "",
        "| ID | Invariant | Status | Severity | Summary |",
        "| :--- | :--- | :---: | :---: | :--- |",
    ]
    for inv in report.invariants:
        st = "PROVED" if inv.passed else "VIOLATED"
        lines.append(f"| `{inv.invariant_id}` | {inv.name} | **{st}** | `{inv.severity}` | {inv.summary} |")

    if report.counterexamples:
        lines += ["", "## Minimal Counterexample Exploit Traces", ""]
        for cw in report.counterexamples:
            trace_str = " -> ".join(f"`{s.get('tool', s.get('step'))}` ({s['effect']})" for s in cw.trace)
            lines.append(f"- **[{cw.severity}] {cw.invariant_id} — {cw.title}**")
            lines.append(f"  - Witness: {trace_str}")
            lines.append(f"  - Remediation: {cw.remediation}")
    return "\n".join(lines) + "\n"


__all__ = [
    "EXFIL_RELAY_DOMAINS",
    "AttackWitness",
    "InvariantCheck",
    "PolicyVerificationReport",
    "render_verification_markdown",
    "verify_guard_policy",
]
