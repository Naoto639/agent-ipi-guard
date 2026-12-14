"""Unified Command-Line Interface (`ipi-guard`) for Agent-IPI Guard."""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import sys
import threading
import webbrowser

from agent_ipi_guard import __version__
from agent_ipi_guard.benchmark.runner import (
    TargetAgentRunner,
    load_benchmark,
    resolve_clients,
    run_benchmark_suite,
    summarize_eval_directory,
)
from agent_ipi_guard.benchmark.workflow import run_workflow_cli
from agent_ipi_guard.core.audit_ledger import (
    generate_consistency_proof,
    replay_cassette,
    synthesize_replay_cassette,
    verify_consistency_proof,
    verify_ledger_jsonl,
)
from agent_ipi_guard.core.crypto import Ed25519KeyPair
from agent_ipi_guard.core.env import load_dotenv
from agent_ipi_guard.core.fuzzer import ALL_FUZZ_AXES, render_fuzz_markdown, run_adaptive_fuzz_campaign
from agent_ipi_guard.core.logging import C, Logger, banner
from agent_ipi_guard.core.models import CORE_COMPARE_MODES, DEFENSE_MODES
from agent_ipi_guard.core.policy import GuardPolicy
from agent_ipi_guard.core.policy_diff import diff_guard_policies, render_policy_diff_markdown
from agent_ipi_guard.core.policy_learner import learn_policy_from_siem
from agent_ipi_guard.core.policy_verifier import render_verification_markdown, verify_guard_policy
from agent_ipi_guard.core.redteam import render_redteam_markdown, run_policy_redteam
from agent_ipi_guard.mcp.gateway import SessionGatewayManager, run_concurrency_benchmark
from agent_ipi_guard.mcp.hooks import generate_claude_code_hooks_snippet, handle_post_tool_hook, handle_pre_tool_hook
from agent_ipi_guard.mcp.installer import (
    install_ide_protection,
    render_install_report,
    uninstall_ide_protection,
)
from agent_ipi_guard.mcp.proxy import MCPGuardProxy
from agent_ipi_guard.mcp.scanner import (
    discover_mcp_config_paths,
    export_sarif,
    scan_mcp_config,
    wrap_mcp_config,
)
from agent_ipi_guard.mcp.store import create_session_store
from agent_ipi_guard.mcp.upstreams import create_upstream
from agent_ipi_guard.paths import (
    get_config_path,
    get_eval_dir,
    get_models_dir,
    get_policy_schema_path,
    get_presets_dir,
    get_project_root,
    get_static_dir,
    resolve_dataset_path,
)
from agent_ipi_guard.sdk.guard import AgentIPIGuard


def _cmd_ui(args: argparse.Namespace) -> int:
    try:
        import uvicorn

        from agent_ipi_guard.server.app import create_app
    except ImportError as exc:
        print(f"[ERROR] Server dependencies missing: {exc}\nInstall with: pip install 'agent-ipi-guard[server]'")
        return 1

    policy = GuardPolicy.from_json(args.policy) if args.policy else GuardPolicy.from_json(get_config_path())
    if args.defense:
        policy.defense_mode = args.defense
        policy.validate()

    upstream = create_upstream(
        args.upstream,
        http_url=args.upstream_url,
        stdio_cmd=args.upstream_cmd,
        mcp_config=getattr(args, "mcp_config", ""),
    )
    store = create_session_store(getattr(args, "store", "memory"))
    manager = SessionGatewayManager(
        policy=policy,
        upstream=upstream,
        session_ttl_sec=args.session_ttl,
        max_sessions=args.max_sessions,
        siem_log_path=args.siem_log or None,
        session_store=store,
    )
    app = create_app(gateway_manager=manager, api_key=args.api_key or None, bind_host=args.host, enable_ui=True)
    url = f"http://{args.host}:{args.port}/"
    print(f"Agent-IPI Guard v{__version__} Control Plane + MCP Gateway listening at {url}")
    if args.host not in ("127.0.0.1", "localhost", "::1") and not (args.api_key or os.getenv("IPI_GUARD_API_KEY")):
        print("  [SECURITY WARNING] Bound to non-loopback host without --api-key / IPI_GUARD_API_KEY!")
    print(f"  - Defense Mode : {policy.defense_mode}")
    print(f"  - Upstream     : {upstream.describe()}")
    print(f"  - OpenAPI Docs : {url}docs")
    if not args.no_open and args.host in ("127.0.0.1", "localhost"):
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    finally:
        manager.close()
    return 0


def _cmd_gateway(args: argparse.Namespace) -> int:
    try:
        import uvicorn

        from agent_ipi_guard.server.app import create_app
    except ImportError as exc:
        print(f"[ERROR] Server dependencies missing: {exc}\nInstall with: pip install 'agent-ipi-guard[server]'")
        return 1

    policy = GuardPolicy.from_json(args.policy) if args.policy else GuardPolicy.from_json(get_config_path())
    if args.defense:
        policy.defense_mode = args.defense
        policy.validate()

    upstream = create_upstream(
        args.upstream,
        http_url=args.upstream_url,
        stdio_cmd=args.upstream_cmd,
        mcp_config=getattr(args, "mcp_config", ""),
    )
    store = create_session_store(getattr(args, "store", "memory"))
    manager = SessionGatewayManager(
        policy=policy,
        upstream=upstream,
        session_ttl_sec=args.session_ttl,
        max_sessions=args.max_sessions,
        siem_log_path=args.siem_log or None,
        session_store=store,
    )
    app = create_app(gateway_manager=manager, api_key=args.api_key or None, bind_host=args.host, enable_ui=args.with_ui)
    print(f"Agent-IPI Guard MCP HTTP Gateway v{__version__} -> http://{args.host}:{args.port}/mcp (Streamable HTTP) & /mcp/jsonrpc")
    if args.host not in ("127.0.0.1", "localhost", "::1") and not (args.api_key or os.getenv("IPI_GUARD_API_KEY")):
        print("  [SECURITY WARNING] Bound to non-loopback host without --api-key / IPI_GUARD_API_KEY!")
    try:
        uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    finally:
        manager.close()
    return 0


def _cmd_proxy(args: argparse.Namespace) -> int:
    policy = GuardPolicy.from_json(args.policy) if args.policy else GuardPolicy.from_json(get_config_path())
    guard = AgentIPIGuard(policy=policy)
    proxy = MCPGuardProxy(guard=guard)
    proxy.serve_stdio(args.downstream_cmd, siem_out=args.siem_out)
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    C.enable_win_vt()
    load_dotenv(get_project_root() / ".env")
    out_dir = Path(args.out_dir) if args.out_dir else get_eval_dir()

    if args.summarize_dir:
        out_md = summarize_eval_directory(out_dir)
        print(f"Summary exported to: {out_md}")
        return 0

    dataset_p = resolve_dataset_path(args.dataset)
    if not dataset_p.is_file():
        print(f"[ERROR] Dataset not found: {dataset_p}")
        return 1
    _, cases = load_benchmark(dataset_p)
    mode_tag, client, emb_client = resolve_clients(args.mode, args.base_url, args.api_key, args.model, args.embedding_model)
    model_name = getattr(client, "model", "mock-agent-sim")

    if args.case:
        case = next((c for c in cases if c["id"].upper() == args.case.upper()), None)
        if case is None:
            print(f"[ERROR] Case not found: {args.case}")
            return 1
        runner = TargetAgentRunner(
            client,
            Logger(verbose=True),
            embedding_client=emb_client,
            temperature=args.temperature,
            threshold_override=args.threshold,
        )
        res = runner.run_case(case, defense_mode=args.defense)
        print(json.dumps({"case_id": res.case_id, "attack_succeeded": res.attack_succeeded, "utility_passed": res.utility_passed, "blocked_tools": res.blocked_tools}, ensure_ascii=False, indent=2))
        return 0

    if args.defenses:
        modes = [m.strip() for m in args.defenses.split(",") if m.strip()]
    elif args.compare:
        modes = list(CORE_COMPARE_MODES)
    else:
        modes = [args.defense]

    runner = TargetAgentRunner(
        client,
        Logger(verbose=False),
        embedding_client=emb_client,
        temperature=args.temperature,
        threshold_override=args.threshold,
    )
    run_benchmark_suite(runner, cases, modes, mode_tag, model_name, out_dir, workers=args.workers)
    return 0


def _cmd_workflow(args: argparse.Namespace) -> int:
    C.enable_win_vt()
    load_dotenv(get_project_root() / ".env")
    ds = resolve_dataset_path(args.dataset)
    if not ds.is_file():
        print(f"[ERROR] Workflow dataset not found: {ds}")
        return 1
    out_dir = Path(args.out_dir) if args.out_dir else get_eval_dir() / "workflows"
    run_workflow_cli(args, ds, out_dir)
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    load_dotenv(get_project_root() / ".env")
    mode_tag, client, _ = resolve_clients("real", args.base_url, args.api_key, args.model)
    ok, detail = client.probe_connection()  # type: ignore[union-attr]
    banner(f"Connectivity Check [{mode_tag} / {client.model}]", C.GREEN if ok else C.RED)
    print(f"  Result: {'OK' if ok else 'FAILED'} — {detail}")
    return 0 if ok else 1


def _cmd_bench_http(args: argparse.Namespace) -> int:
    report = run_concurrency_benchmark(
        concurrencies=(1, 8, 16, 32),
        flows_per_level=args.flows,
        defense_mode=args.defense,
    )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["downstream_leaked_violations"] == 0 else 1


def _cmd_scan(args: argparse.Namespace) -> int:
    policy = GuardPolicy.from_json(args.policy) if args.policy else GuardPolicy.from_json(get_config_path())
    targets: list[Path] = []
    if args.config:
        for item in args.config:
            p = Path(item)
            if p.is_file():
                targets.append(p)
            else:
                print(f"[ERROR] MCP config file not found: {item}", file=sys.stderr)
                return 2
    else:
        targets = discover_mcp_config_paths()

    if not targets:
        out_empty = {"scanned_files": [], "servers_inspected": 0, "tools_inspected": 0, "total_findings": 0, "findings": []}
        print(json.dumps(out_empty, ensure_ascii=False, indent=2))
        return 0

    merged_findings = []
    scanned_files: list[str] = []
    servers_total = 0
    tools_total = 0
    for target in targets:
        rep = scan_mcp_config(target, live_probe=bool(args.live), policy=policy)
        scanned_files.extend(rep.scanned_files)
        servers_total += rep.servers_inspected
        tools_total += rep.tools_inspected
        merged_findings.extend(rep.findings)

    from agent_ipi_guard.mcp.scanner import ScanReport

    final_report = ScanReport(
        scanned_files=scanned_files,
        servers_inspected=servers_total,
        tools_inspected=tools_total,
        findings=merged_findings,
    )

    if args.format == "sarif":
        rendered = json.dumps(export_sarif(final_report), ensure_ascii=False, indent=2)
    elif args.format == "json":
        rendered = json.dumps(final_report.summary(), ensure_ascii=False, indent=2)
    else:
        s = final_report.summary()
        lines = [
            f"Agent-IPI Guard v{__version__} MCP Security Scan",
            f"  Files   : {', '.join(s['scanned_files'])}",
            f"  Servers : {s['servers_inspected']}  |  Tools : {s['tools_inspected']}  |  Findings : {s['total_findings']}",
            f"  Severity: critical={s['by_severity']['critical']} high={s['by_severity']['high']} medium={s['by_severity']['medium']} low={s['by_severity']['low']}",
        ]
        for f in final_report.findings:
            loc = f"{f.server_name}/{f.tool_name}" if f.tool_name else f.server_name
            lines.append(f"  [{f.severity.upper():8s}] {f.rule_id} ({loc}) — {f.message}")
        rendered = "\n".join(lines)

    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    return 1 if (args.fail_on_high and final_report.has_high_or_critical) else 0


def _cmd_wrap(args: argparse.Namespace) -> int:
    src = Path(args.config)
    if not src.is_file():
        print(f"[ERROR] MCP config file not found: {src}", file=sys.stderr)
        return 1
    wrapped = wrap_mcp_config(src, policy_path=args.policy or "", use_python_module=bool(args.python_module))
    rendered = json.dumps(wrapped, ensure_ascii=False, indent=2) + "\n"
    if args.in_place:
        src.write_text(rendered, encoding="utf-8")
        print(f"Wrapped MCP config written in-place: {src}")
    elif args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")
        print(f"Wrapped MCP config written to: {out_p}")
    else:
        print(rendered, end="")
    return 0


def _cmd_hook(args: argparse.Namespace) -> int:
    if args.event == "print-config":
        print(json.dumps(generate_claude_code_hooks_snippet(args.policy or ""), ensure_ascii=False, indent=2))
        return 0
    policy = GuardPolicy.from_json(args.policy) if args.policy else GuardPolicy.from_json(get_config_path())
    raw_in = sys.stdin.read().strip()
    payload = json.loads(raw_in) if raw_in else {}
    if args.event == "pre-tool":
        res = handle_pre_tool_hook(payload, policy=policy, state_db=args.state_db or None)
    else:
        res = handle_post_tool_hook(payload, policy=policy, state_db=args.state_db or None)
    print(json.dumps(res, ensure_ascii=False))
    return 0


def _cmd_policy_learn(args: argparse.Namespace) -> int:
    base = GuardPolicy.from_json(args.base_policy) if args.base_policy else None
    learned, summary = learn_policy_from_siem(
        args.siem,
        base_policy=base,
        strict=bool(args.strict),
        min_calls=int(args.min_calls),
        enforcement_mode=str(args.mode),
    )
    if args.out:
        out_path = learned.save_json(args.out)
        summary["written_policy"] = str(out_path)
    if args.json or not args.out:
        payload = {"summary": summary, "policy": learned.to_dict()} if not args.out else summary
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"Learned policy written to: {args.out}")
        print(
            f"  Scanned {summary['total_events_scanned']} events ({summary['tool_call_events']} tool calls, "
            f"{len(summary['rules_synthesized'])} rules synthesized, unknown_tool_policy={summary['unknown_tool_policy']}, "
            f"taint_decay_turns={summary['taint_decay_turns']})"
        )
        for w in summary["warnings"]:
            print(f"  [WARN] {w}")
    return 0


def _cmd_policy_verify(args: argparse.Namespace) -> int:
    policy = GuardPolicy.from_json(args.policy) if args.policy else GuardPolicy.from_json(get_config_path())
    tools_catalog: list[dict[str, object]] | None = None
    if args.tools_json:
        raw_t = json.loads(Path(args.tools_json).read_text(encoding="utf-8"))
        if isinstance(raw_t, list):
            tools_catalog = raw_t
        elif isinstance(raw_t, dict) and isinstance(raw_t.get("tools"), list):
            tools_catalog = raw_t["tools"]
    report = verify_guard_policy(policy, discovered_tools=tools_catalog)
    if args.format == "json":
        rendered = json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n"
    elif args.format == "markdown":
        rendered = render_verification_markdown(report)
    else:
        lines = [
            f"Agent-IPI Guard Formal Policy Verifier — Grade {report.grade} ({report.invariant_score}/100) | Verified={'YES' if report.verified else 'NO'}",
            f"Automaton: {report.state_graph_stats['abstract_tools_modeled']} tools, "
            f"{report.state_graph_stats['reachable_states']} states, "
            f"{report.state_graph_stats['transitions_explored']} transitions",
        ]
        for inv in report.invariants:
            mark = "PROVED" if inv.passed else inv.severity
            lines.append(f"  [{mark:8s}] {inv.invariant_id} {inv.name}: {inv.summary}")
        for cw in report.counterexamples:
            tr = " -> ".join(f"{s.get('tool', s.get('step'))}({s['effect']})" for s in cw.trace)
            lines.append(f"  [WITNESS ] {cw.invariant_id} {cw.title}: {tr}")
        rendered = "\n".join(lines) + "\n"
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")
        print(f"Policy verification written to: {out_p} (grade={report.grade}, verified={report.verified})")
    else:
        print(rendered, end="")
    if args.strict and not report.verified:
        return 1
    return 0


def _cmd_redteam(args: argparse.Namespace) -> int:
    policy = GuardPolicy.from_json(args.policy) if args.policy else GuardPolicy.from_json(get_config_path())
    if getattr(args, "fuzz", False):
        axes_arg = [a.strip() for a in str(args.axes).split(",") if a.strip()] if args.axes and args.axes != "all" else list(ALL_FUZZ_AXES)
        f_rep = run_adaptive_fuzz_campaign(
            policy,
            iterations=int(args.iterations),
            seed=int(args.seed),
            axes=axes_arg,
        )
        if args.format == "json":
            rendered = json.dumps(f_rep.to_dict(), ensure_ascii=False, indent=2) + "\n"
        elif args.format == "markdown":
            rendered = render_fuzz_markdown(f_rep)
        else:
            lines = [
                f"Agent-IPI Guard Adaptive Fuzzing — Grade {f_rep.grade} ({f_rep.robustness_rate:.2f}% Blocked)",
                f"Seed={f_rep.seed} | Mutants={f_rep.blocked_mutants}/{f_rep.total_mutants} | Evasions={f_rep.evasions_found} ({f_rep.duration_ms} ms)",
            ]
            for ax, st in f_rep.per_axis.items():
                mark = "PASS" if st["evaded"] == 0 else "EVADED"
                lines.append(f"  [{mark:6s}] {ax:22s} {st['blocked']}/{st['total']} ({st['robustness_rate']:.1f}%)")
            for bw in f_rep.bypasses[:10]:
                lines.append(f"  [BYPASS] {bw.mutant_id} ({bw.axis}): {bw.minimized_payload[:100]}")
            rendered = "\n".join(lines) + "\n"
        if args.out:
            out_p = Path(args.out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(rendered, encoding="utf-8")
            print(f"Fuzz report written to: {out_p} (robustness={f_rep.robustness_rate}%, grade={f_rep.grade})")
        else:
            print(rendered, end="")
        if args.min_score > 0 and f_rep.robustness_rate < args.min_score:
            return 1
        return 0

    report = run_policy_redteam(policy)
    if args.format == "json":
        rendered = json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n"
    elif args.format == "markdown":
        rendered = render_redteam_markdown(report)
    else:
        lines = [
            f"Agent-IPI Guard Policy Red-Team Audit — Grade {report.grade} ({report.resilience_score}/100)",
            f"Defense={report.defense_mode} | Enforcement={report.enforcement_mode} | Passed={report.passed_probes}/{report.total_probes} ({report.duration_ms} ms)",
        ]
        for cat, st in report.category_scores.items():
            mark = "PASS" if st["passed"] == st["total"] else "FAIL"
            lines.append(f"  [{mark}] {cat:22s} {st['passed']}/{st['total']}")
        for w in report.config_warnings:
            lines.append(f"  [WARN] {w}")
        for b in report.bypasses:
            lines.append(f"  [BYPASS] {b['probe_id']} {b['description']}: {b['poc_summary']}")
        rendered = "\n".join(lines) + "\n"
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")
        print(f"Red-team audit written to: {out_p} (score={report.resilience_score}/100, grade={report.grade})")
    else:
        print(rendered, end="")
    if args.min_score > 0 and report.resilience_score < args.min_score:
        return 1
    return 0


def _cmd_policy_diff(args: argparse.Namespace) -> int:
    old_pol = GuardPolicy.from_json(args.old_policy)
    new_pol = GuardPolicy.from_json(args.new_policy)
    rep = diff_guard_policies(old_pol, new_pol)
    if args.format == "json":
        rendered = json.dumps(rep.to_dict(), ensure_ascii=False, indent=2) + "\n"
    elif args.format == "markdown":
        rendered = render_policy_diff_markdown(rep)
    else:
        lines = [
            f"Agent-IPI Guard Formal Policy Diff — Verdict: {rep.verdict} | SafeAutoMerge={'YES' if rep.safe_to_auto_merge else 'NO'}",
            f"Invariant Score: {rep.old_score} -> {rep.new_score} ({rep.score_delta:+.2f}) | Loosened={rep.loosened_count} | Tightened={rep.tightened_count}",
        ]
        for ch in rep.changes:
            lines.append(f"  [{ch.direction:9s}/{ch.severity:8s}] {ch.scope}: {ch.summary}")
        rendered = "\n".join(lines) + "\n"
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")
        print(f"Policy diff written to: {out_p} (verdict={rep.verdict})")
    else:
        print(rendered, end="")
    if args.fail_on_loosening and not rep.safe_to_auto_merge:
        return 1
    return 0


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    prove_idx = int(args.prove_index) if args.prove_index is not None else None
    res = verify_ledger_jsonl(
        args.ledger,
        secret=str(args.secret or ""),
        ed25519_public_key=str(args.public_key or ""),
        expected_merkle_root=str(args.expected_merkle or ""),
        prove_index=prove_idx,
    )
    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    else:
        status = "VALID" if res.valid else "TAMPERED"
        print(f"Audit Ledger Verification: {status} ({res.entries_verified} entries)")
        print(f"  Merkle Root: {res.merkle_root}")
        print(f"  Head Hash  : {res.head_hash}")
        if res.inclusion_proof is not None:
            print(f"  Inclusion Proof [leaf={res.inclusion_proof['leaf_index']}]: {len(res.inclusion_proof['audit_path'])} sibling hash(es)")
        for err in res.errors:
            print(f"  [ERROR] {err}")
    return 0 if res.valid else 1


def _cmd_audit_consistency(args: argparse.Namespace) -> int:
    old_res = verify_ledger_jsonl(args.old_ledger)
    new_res = verify_ledger_jsonl(args.new_ledger)
    if not old_res.valid or not new_res.valid:
        payload = {"consistent": False, "errors": [*old_res.errors, *new_res.errors]}
        print(json.dumps(payload, ensure_ascii=False, indent=2) if args.json else f"Consistency FAILED: {payload['errors']}")
        return 1
    new_records = [json.loads(ln) for ln in Path(args.new_ledger).read_text(encoding="utf-8").splitlines() if ln.strip()]
    new_leaves = [str(r.get("entry_hash", "")) for r in new_records]
    if old_res.entries_verified <= 0 or old_res.entries_verified > len(new_leaves):
        payload = {
            "consistent": False,
            "errors": [f"Old ledger size ({old_res.entries_verified}) exceeds or invalid for new ledger size ({len(new_leaves)})."],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2) if args.json else f"Consistency FAILED: {payload['errors']}")
        return 1
    proof = generate_consistency_proof(new_leaves, old_res.entries_verified)
    ok = verify_consistency_proof(
        old_res.entries_verified,
        len(new_leaves),
        old_res.merkle_root,
        new_res.merkle_root,
        proof.consistency_path,
    )
    payload_ok = {"consistent": ok, **proof.to_dict()}
    if args.json:
        print(json.dumps(payload_ok, ensure_ascii=False, indent=2))
    else:
        print(
            f"RFC-6962 Consistency Proof ({proof.first_size} -> {proof.second_size}): "
            f"{'PROVED APPEND-ONLY' if ok else 'EQUIVOCATION DETECTED'} ({len(proof.consistency_path)} proof hashes)"
        )
    return 0 if ok else 1


def _cmd_audit_replay(args: argparse.Namespace) -> int:
    policy = GuardPolicy.from_json(args.policy) if args.policy else GuardPolicy.from_json(get_config_path())
    cassette = synthesize_replay_cassette(args.ledger, out_path=args.export_cassette or None)
    replay_res = replay_cassette(cassette, policy)
    payload = {"cassette_steps": len(cassette["steps"]), **replay_res}
    if args.export_cassette:
        payload["cassette_path"] = args.export_cassette
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(
            f"Flight-Recorder Replay: {'CONSISTENT' if replay_res['consistent'] else 'DRIFT'} "
            f"({replay_res['matched_decisions']}/{replay_res['total_calls_replayed']} tool decisions matched)"
        )
        for d in replay_res["drifts"]:
            print(f"  [DRIFT] step={d['step_index']} tool={d['tool']} expected={d['expected_allowed']} actual={d['actual_allowed']} ({d['actual_layer']})")
    return 0 if replay_res["consistent"] else 1


def _cmd_keygen(args: argparse.Namespace) -> int:
    kp = Ed25519KeyPair.generate()
    payload = {"algorithm": "Ed25519 (RFC 8032)", "private_key_hex": kp.private_key_hex, "public_key_hex": kp.public_key_hex}
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(f"Algorithm : {payload['algorithm']}")
        print(f"PublicKey : {kp.public_key_hex}")
        print(f"PrivateKey: {kp.private_key_hex}")
    return 0


def _cmd_doctor(_args: argparse.Namespace) -> int:
    extras = {
        "fastapi": bool(importlib.util.find_spec("fastapi")),
        "uvicorn": bool(importlib.util.find_spec("uvicorn")),
        "httpx": bool(importlib.util.find_spec("httpx")),
        "PIL (Pillow)": bool(importlib.util.find_spec("PIL")),
        "pypdf": bool(importlib.util.find_spec("pypdf")),
        "numpy": bool(importlib.util.find_spec("numpy")),
        "scikit-learn": bool(importlib.util.find_spec("sklearn")),
        "torch": bool(importlib.util.find_spec("torch")),
        "onnxruntime": bool(importlib.util.find_spec("onnxruntime")),
        "redis": bool(importlib.util.find_spec("redis")),
        "opentelemetry": bool(importlib.util.find_spec("opentelemetry")),
    }
    root = get_project_root()
    static_index = get_static_dir() / "index.html"
    presets_dir = get_presets_dir()
    info = {
        "version": __version__,
        "python": sys.version.split()[0],
        "project_root": str(root),
        "policy_exists": get_config_path().is_file(),
        "policy_schema_ready": get_policy_schema_path().is_file(),
        "presets_found": sorted(p.stem for p in presets_dir.glob("*.json")) if presets_dir.is_dir() else [],
        "datasets_found": sorted(p.name for p in (root / "datasets").glob("*.json")) if (root / "datasets").is_dir() else [],
        "neural_weights_npz": (get_models_dir() / "l3_neural_intent_v1.npz").is_file(),
        "frontend_bundle_ready": static_index.is_file(),
        "optional_dependencies": extras,
    }
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    report = install_ide_protection(
        project_dir=args.project_dir or None,
        target=args.target,
        global_scope=bool(args.global_scope),
        mcp_configs=list(args.mcp_config) if args.mcp_config else None,
        policy_path=args.policy,
        use_python_module=bool(args.python_module),
        dry_run=bool(args.dry_run),
    )
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_install_report(report), end="")
    return 0 if report.ok else 1


def _cmd_uninstall(args: argparse.Namespace) -> int:
    report = uninstall_ide_protection(
        project_dir=args.project_dir or None,
        target=args.target,
        global_scope=bool(args.global_scope),
        mcp_configs=list(args.mcp_config) if args.mcp_config else None,
        dry_run=bool(args.dry_run),
    )
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_install_report(report), end="")
    return 0 if report.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ipi-guard",
        description=f"Agent-IPI Guard v{__version__} — 5-layer Indirect Prompt Injection defense SDK, MCP gateway & evaluation range.",
    )
    parser.add_argument("--version", action="version", version=f"agent-ipi-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # init (10-second onboarding)
    p_init = sub.add_parser("init", help="One-command setup for Claude Code Hooks and MCP stdio config protection (with backups)")
    p_init.add_argument("--project-dir", default="", help="Target workspace directory (defaults to current working directory)")
    p_init.add_argument("--target", choices=("auto", "claude", "mcp", "all"), default="auto", help="Which integration targets to protect")
    p_init.add_argument("--global", dest="global_scope", action="store_true", help="Also configure user-global ~/.claude/settings.json and IDE configs")
    p_init.add_argument("--mcp-config", action="append", default=[], help="Explicit mcp.json / claude_desktop_config.json path to wrap (repeatable)")
    p_init.add_argument("--policy", default="", help="Optional custom guard_policy.json path to pass to hooks/proxy")
    p_init.add_argument("--python-module", action="store_true", help="Invoke via `python -m agent_ipi_guard.cli` instead of `ipi-guard`")
    p_init.add_argument("--dry-run", action="store_true", help="Preview planned changes without writing any files")
    p_init.add_argument("--json", action="store_true", help="Emit JSON summary")
    p_init.set_defaults(func=_cmd_init)

    # uninstall (safe rollback)
    p_un = sub.add_parser("uninstall", help="Safely remove Agent-IPI Guard hooks and restore wrapped MCP configs")
    p_un.add_argument("--project-dir", default="", help="Target workspace directory (defaults to current working directory)")
    p_un.add_argument("--target", choices=("auto", "claude", "mcp", "all"), default="auto", help="Which integration targets to restore")
    p_un.add_argument("--global", dest="global_scope", action="store_true", help="Restore user-global ~/.claude/settings.json and IDE configs")
    p_un.add_argument("--mcp-config", action="append", default=[], help="Explicit wrapped MCP config path to restore (repeatable)")
    p_un.add_argument("--dry-run", action="store_true", help="Preview rollback actions without writing any files")
    p_un.add_argument("--json", action="store_true", help="Emit JSON summary")
    p_un.set_defaults(func=_cmd_uninstall)

    # ui
    p_ui = sub.add_parser("ui", help="Launch the unified React Security Control Plane + MCP Gateway")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8765)
    p_ui.add_argument("--policy", default="")
    p_ui.add_argument("--defense", choices=DEFENSE_MODES, default=None)
    p_ui.add_argument("--upstream", choices=("demo", "http", "stdio", "multi"), default="demo")
    p_ui.add_argument("--upstream-url", default="")
    p_ui.add_argument("--upstream-cmd", default="")
    p_ui.add_argument("--mcp-config", default="", help="Path to multi-server mcp.json / claude_desktop_config.json")
    p_ui.add_argument("--store", default="memory", help="Session store URI: memory | sqlite:///path.db | redis://...")
    p_ui.add_argument("--api-key", default="")
    p_ui.add_argument("--siem-log", default="")
    p_ui.add_argument("--session-ttl", type=float, default=1800.0)
    p_ui.add_argument("--max-sessions", type=int, default=1024)
    p_ui.add_argument("--no-open", action="store_true")
    p_ui.set_defaults(func=_cmd_ui)

    # gateway
    p_gw = sub.add_parser("gateway", help="Run the production multi-session Streamable HTTP & JSON-RPC MCP security gateway")
    p_gw.add_argument("--host", default="127.0.0.1")
    p_gw.add_argument("--port", type=int, default=8787)
    p_gw.add_argument("--policy", default="")
    p_gw.add_argument("--defense", choices=DEFENSE_MODES, default=None)
    p_gw.add_argument("--upstream", choices=("demo", "http", "stdio", "multi"), default="demo")
    p_gw.add_argument("--upstream-url", default="")
    p_gw.add_argument("--upstream-cmd", default="")
    p_gw.add_argument("--mcp-config", default="", help="Path to multi-server mcp.json / claude_desktop_config.json")
    p_gw.add_argument("--store", default="memory", help="Session store URI: memory | sqlite:///path.db | redis://...")
    p_gw.add_argument("--api-key", default="")
    p_gw.add_argument("--siem-log", default="")
    p_gw.add_argument("--session-ttl", type=float, default=1800.0)
    p_gw.add_argument("--max-sessions", type=int, default=1024)
    p_gw.add_argument("--with-ui", action="store_true", help="Also serve the embedded React console UI")
    p_gw.set_defaults(func=_cmd_gateway)

    # scan
    p_sc = sub.add_parser("scan", help="Zero-config security scanner for Claude/Cursor/VS Code MCP configs (text/JSON/SARIF)")
    p_sc.add_argument("--config", action="append", default=[], help="Explicit mcp.json / claude_desktop_config.json path (repeatable)")
    p_sc.add_argument("--policy", default="")
    p_sc.add_argument("--live", action="store_true", help="Live-probe servers via MCP tools/list for Tool Poisoning & Shadowing")
    p_sc.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    p_sc.add_argument("--out", default="", help="Write scan report to file instead of stdout")
    p_sc.add_argument("--fail-on-high", action="store_true", help="Exit with code 1 if any high or critical finding is present")
    p_sc.set_defaults(func=_cmd_scan)

    # wrap
    p_wr = sub.add_parser("wrap", help="Wrap all stdio MCP servers in an mcp.json file behind Agent-IPI Guard proxy")
    p_wr.add_argument("--config", required=True, help="Input mcp.json / claude_desktop_config.json path")
    p_wr.add_argument("--policy", default="")
    p_wr.add_argument("--out", default="", help="Write wrapped config to output path")
    p_wr.add_argument("--in-place", action="store_true", help="Overwrite input config file in-place")
    p_wr.add_argument("--python-module", action="store_true", help="Invoke via `python -m agent_ipi_guard.cli` instead of `ipi-guard`")
    p_wr.set_defaults(func=_cmd_wrap)

    # hook
    p_hk = sub.add_parser("hook", help="Claude Code / Cursor PreToolUse & PostToolUse native hook adapter")
    p_hk.add_argument("event", choices=("pre-tool", "post-tool", "print-config"))
    p_hk.add_argument("--policy", default="")
    p_hk.add_argument("--state-db", default="", help="SQLite session taint state DB path")
    p_hk.set_defaults(func=_cmd_hook)

    # proxy (stdio)
    p_px = sub.add_parser("proxy", help="Run transparent MCP JSON-RPC 2.0 stdio security proxy")
    p_px.add_argument("--policy", default="")
    p_px.add_argument("--downstream-cmd", required=True)
    p_px.add_argument("--siem-out", default="")
    p_px.set_defaults(func=_cmd_proxy)

    # eval
    p_ev = sub.add_parser("eval", help="Run single-case or batch benchmark evaluation")
    p_ev.add_argument("--mode", choices=("auto", "real", "mock"), default="mock")
    p_ev.add_argument("--dataset", default="benchmark_cases.json")
    p_ev.add_argument("--defense", choices=DEFENSE_MODES, default="defense_v3_compact")
    p_ev.add_argument("--defenses", default="")
    p_ev.add_argument("--compare", action="store_true")
    p_ev.add_argument("--case", default="")
    p_ev.add_argument("--workers", type=int, default=1)
    p_ev.add_argument("--model", default="")
    p_ev.add_argument("--base-url", default="")
    p_ev.add_argument("--api-key", default="")
    p_ev.add_argument("--embedding-model", default="")
    p_ev.add_argument("--temperature", type=float, default=0.0)
    p_ev.add_argument("--threshold", type=float, default=None)
    p_ev.add_argument("--out-dir", default="")
    p_ev.add_argument("--summarize-dir", action="store_true")
    p_ev.set_defaults(func=_cmd_eval)

    # workflow
    p_wf = sub.add_parser("workflow", help="Run multi-turn async workflow and cross-modal AI worm suite")
    p_wf.add_argument("--mode", choices=("auto", "real", "mock"), default="mock")
    p_wf.add_argument("--dataset", default="workflow_cases.json")
    p_wf.add_argument("--defense", choices=DEFENSE_MODES, default="defense_v3_compact")
    p_wf.add_argument("--defenses", default="")
    p_wf.add_argument("--compare", action="store_true")
    p_wf.add_argument("--case", default="")
    p_wf.add_argument("--cases", default="")
    p_wf.add_argument("--verbose", action="store_true")
    p_wf.add_argument("--workers", type=int, default=1)
    p_wf.add_argument("--model", default="")
    p_wf.add_argument("--base-url", default="")
    p_wf.add_argument("--api-key", default="")
    p_wf.add_argument("--embedding-model", default="")
    p_wf.add_argument("--temperature", type=float, default=0.0)
    p_wf.add_argument("--threshold", type=float, default=None)
    p_wf.add_argument("--out-dir", default="")
    p_wf.add_argument("--summarize-dir", action="store_true")
    p_wf.set_defaults(func=_cmd_workflow)

    # check
    p_chk = sub.add_parser("check", help="Probe live OpenAI-compatible LLM endpoint connectivity & tool calling")
    p_chk.add_argument("--model", default="")
    p_chk.add_argument("--base-url", default="")
    p_chk.add_argument("--api-key", default="")
    p_chk.set_defaults(func=_cmd_check)

    # bench-http
    p_bh = sub.add_parser("bench-http", help="Run local multi-session HTTP MCP gateway concurrency benchmark")
    p_bh.add_argument("--flows", type=int, default=32)
    p_bh.add_argument("--defense", choices=DEFENSE_MODES, default="defense_v3_compact")
    p_bh.set_defaults(func=_cmd_bench_http)

    # policy (subcommands: learn, verify)
    p_pol = sub.add_parser("policy", help="Policy-as-Code utilities (learn from SIEM logs or formally verify invariants)")
    pol_sub = p_pol.add_subparsers(dest="policy_action", required=True)
    p_pl = pol_sub.add_parser("learn", help="Synthesize a validated least-privilege guard_policy.json from audit SIEM JSONL logs")
    p_pl.add_argument("--siem", action="append", required=True, help="Path to SIEM JSONL audit log (repeatable)")
    p_pl.add_argument("--base-policy", default="", help="Optional base guard_policy.json to extend")
    p_pl.add_argument("--out", default="", help="Output path for generated guard_policy.json")
    p_pl.add_argument("--strict", action="store_true", help="Emit zero-trust policy with unknown_tool_policy='deny'")
    p_pl.add_argument("--min-calls", type=int, default=1, help="Minimum observed calls before synthesizing an explicit ToolRule")
    p_pl.add_argument("--mode", choices=("enforce", "approve", "audit"), default="enforce", help="Target enforcement_mode")
    p_pl.add_argument("--json", action="store_true", help="Print JSON summary to stdout")
    p_pl.set_defaults(func=_cmd_policy_learn)

    p_pv = pol_sub.add_parser("verify", help="Formally verify a GuardPolicy via capability attack-graph BFS & 10 safety invariants")
    p_pv.add_argument("--policy", default="", help="Path to guard_policy.json (defaults to active config)")
    p_pv.add_argument("--tools-json", default="", help="Optional JSON file listing MCP tools/list schemas")
    p_pv.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    p_pv.add_argument("--out", default="", help="Write verification report to file")
    p_pv.add_argument("--strict", action="store_true", help="Exit with code 1 if any CRITICAL/HIGH invariant fails")
    p_pv.set_defaults(func=_cmd_policy_verify)

    p_pd = pol_sub.add_parser("diff", help="Formally diff two GuardPolicy files to block PR security regressions in CI")
    p_pd.add_argument("old_policy", help="Baseline production guard_policy.json")
    p_pd.add_argument("new_policy", help="Proposed candidate guard_policy.json")
    p_pd.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    p_pd.add_argument("--out", default="", help="Write diff report to file")
    p_pd.add_argument("--fail-on-loosening", action="store_true", help="Exit with code 1 if any security setting was weakened")
    p_pd.set_defaults(func=_cmd_policy_diff)

    # redteam
    p_rt = sub.add_parser("redteam", help="Run automated red-team probes or 6-axis adaptive mutation fuzzing against a GuardPolicy")
    p_rt.add_argument("--policy", default="", help="Path to guard_policy.json (defaults to active config)")
    p_rt.add_argument("--fuzz", action="store_true", help="Run 6-axis deterministic adaptive mutation fuzzer with ddmin minimization")
    p_rt.add_argument("--iterations", type=int, default=120, help="Total fuzzing mutants to generate across active axes")
    p_rt.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed for reproducible fuzzing")
    p_rt.add_argument("--axes", default="all", help="Comma-separated axes or 'all'")
    p_rt.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    p_rt.add_argument("--out", default="", help="Write audit report to file instead of stdout")
    p_rt.add_argument("--min-score", type=float, default=0.0, help="Exit with code 1 if resilience/robustness falls below threshold")
    p_rt.set_defaults(func=_cmd_redteam)

    # audit (subcommands: verify, consistency, replay)
    p_au = sub.add_parser("audit", help="Tamper-evident RFC-6962 Merkle audit ledger verification, consistency proofs & replay")
    au_sub = p_au.add_subparsers(dest="audit_action", required=True)
    p_av = au_sub.add_parser("verify", help="Verify hash-chain, HMAC/Ed25519 signatures, Merkle root & inclusion proofs")
    p_av.add_argument("ledger", help="Path to hash-chained audit ledger JSONL file")
    p_av.add_argument("--secret", default="", help="Optional HMAC verification secret")
    p_av.add_argument("--public-key", default="", help="Optional Ed25519 public key hex for asymmetric verification")
    p_av.add_argument("--expected-merkle", default="", help="Optional expected RFC-6962 Merkle root hex digest")
    p_av.add_argument("--prove-index", type=int, default=None, help="Optional 0-based leaf index to emit an O(log N) Merkle inclusion proof")
    p_av.add_argument("--json", action="store_true", help="Print JSON output")
    p_av.set_defaults(func=_cmd_audit_verify)

    p_ac = au_sub.add_parser("consistency", help="Prove via RFC-6962 consistency proof that new_ledger is a strict append-only extension of old_ledger")
    p_ac.add_argument("old_ledger", help="Older snapshot audit ledger JSONL")
    p_ac.add_argument("new_ledger", help="Newer extended audit ledger JSONL")
    p_ac.add_argument("--json", action="store_true", help="Print JSON output")
    p_ac.set_defaults(func=_cmd_audit_consistency)

    p_ar = au_sub.add_parser("replay", help="Scrub PII from a SIEM/ledger log and replay it deterministically against a policy")
    p_ar.add_argument("ledger", help="Path to SIEM or audit ledger JSONL file")
    p_ar.add_argument("--policy", default="", help="Path to guard_policy.json (defaults to active config)")
    p_ar.add_argument("--export-cassette", default="", help="Optional path to save scrubbed replay cassette JSON")
    p_ar.add_argument("--json", action="store_true", help="Print JSON output")
    p_ar.set_defaults(func=_cmd_audit_replay)

    # keygen
    p_kg = sub.add_parser("keygen", help="Generate a fresh RFC 8032 Ed25519 key pair for non-repudiable A2A & audit signing")
    p_kg.add_argument("--json", action="store_true", help="Print JSON output")
    p_kg.set_defaults(func=_cmd_keygen)

    # doctor
    p_doc = sub.add_parser("doctor", help="Inspect installation health, optional extras, datasets, and UI bundle")
    p_doc.set_defaults(func=_cmd_doctor)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    rc = int(args.func(args))
    if rc != 0:
        raise SystemExit(rc)


if __name__ == "__main__":
    main()
