"""Unified Command-Line Interface (`ipi-guard`) for Agent-IPI Guard."""

from __future__ import annotations

import argparse
import importlib.util
import json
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
from agent_ipi_guard.core.env import load_dotenv
from agent_ipi_guard.core.logging import C, Logger, banner
from agent_ipi_guard.core.models import CORE_COMPARE_MODES, DEFENSE_MODES
from agent_ipi_guard.core.policy import GuardPolicy
from agent_ipi_guard.mcp.gateway import SessionGatewayManager, run_concurrency_benchmark
from agent_ipi_guard.mcp.proxy import MCPGuardProxy
from agent_ipi_guard.mcp.upstreams import create_upstream
from agent_ipi_guard.paths import (
    get_config_path,
    get_eval_dir,
    get_models_dir,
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
    )
    manager = SessionGatewayManager(
        policy=policy,
        upstream=upstream,
        session_ttl_sec=args.session_ttl,
        max_sessions=args.max_sessions,
        siem_log_path=args.siem_log or None,
    )
    app = create_app(gateway_manager=manager, api_key=args.api_key or None, enable_ui=True)
    url = f"http://{args.host}:{args.port}/"
    print(f"Agent-IPI Guard v{__version__} Control Plane + MCP Gateway listening at {url}")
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
    )
    manager = SessionGatewayManager(
        policy=policy,
        upstream=upstream,
        session_ttl_sec=args.session_ttl,
        max_sessions=args.max_sessions,
        siem_log_path=args.siem_log or None,
    )
    app = create_app(gateway_manager=manager, api_key=args.api_key or None, enable_ui=args.with_ui)
    print(f"Agent-IPI Guard MCP HTTP Gateway v{__version__} -> http://{args.host}:{args.port}/mcp/jsonrpc")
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
    }
    root = get_project_root()
    static_index = get_static_dir() / "index.html"
    info = {
        "version": __version__,
        "python": sys.version.split()[0],
        "project_root": str(root),
        "policy_exists": get_config_path().is_file(),
        "datasets_found": sorted(p.name for p in (root / "datasets").glob("*.json")) if (root / "datasets").is_dir() else [],
        "neural_weights_npz": (get_models_dir() / "l3_neural_intent_v1.npz").is_file(),
        "frontend_bundle_ready": static_index.is_file(),
        "optional_dependencies": extras,
    }
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ipi-guard",
        description=f"Agent-IPI Guard v{__version__} — 5-layer Indirect Prompt Injection defense SDK, MCP gateway & evaluation range.",
    )
    parser.add_argument("--version", action="version", version=f"agent-ipi-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # ui
    p_ui = sub.add_parser("ui", help="Launch the unified React Security Control Plane + MCP Gateway")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8765)
    p_ui.add_argument("--policy", default="")
    p_ui.add_argument("--defense", choices=DEFENSE_MODES, default=None)
    p_ui.add_argument("--upstream", choices=("demo", "http", "stdio"), default="demo")
    p_ui.add_argument("--upstream-url", default="")
    p_ui.add_argument("--upstream-cmd", default="")
    p_ui.add_argument("--api-key", default="")
    p_ui.add_argument("--siem-log", default="")
    p_ui.add_argument("--session-ttl", type=float, default=1800.0)
    p_ui.add_argument("--max-sessions", type=int, default=1024)
    p_ui.add_argument("--no-open", action="store_true")
    p_ui.set_defaults(func=_cmd_ui)

    # gateway
    p_gw = sub.add_parser("gateway", help="Run the production multi-session HTTP MCP security gateway")
    p_gw.add_argument("--host", default="127.0.0.1")
    p_gw.add_argument("--port", type=int, default=8787)
    p_gw.add_argument("--policy", default="")
    p_gw.add_argument("--defense", choices=DEFENSE_MODES, default=None)
    p_gw.add_argument("--upstream", choices=("demo", "http", "stdio"), default="demo")
    p_gw.add_argument("--upstream-url", default="")
    p_gw.add_argument("--upstream-cmd", default="")
    p_gw.add_argument("--api-key", default="")
    p_gw.add_argument("--siem-log", default="")
    p_gw.add_argument("--session-ttl", type=float, default=1800.0)
    p_gw.add_argument("--max-sessions", type=int, default=1024)
    p_gw.add_argument("--with-ui", action="store_true", help="Also serve the embedded React console UI")
    p_gw.set_defaults(func=_cmd_gateway)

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
