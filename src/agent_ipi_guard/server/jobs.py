"""Background benchmark suite job scheduler for the control-plane API."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import os
from pathlib import Path
import re
import secrets
import threading
from typing import Any

from agent_ipi_guard.benchmark.runner import (
    TargetAgentRunner,
    aggregate_metrics,
    export_reports,
    load_benchmark,
    resolve_clients,
)
from agent_ipi_guard.core.env import load_dotenv
from agent_ipi_guard.core.logging import Logger
from agent_ipi_guard.core.models import DEFENSE_MODES, CaseEvalResult
from agent_ipi_guard.paths import get_eval_dir, get_project_root, resolve_dataset_path


class BenchmarkJobManager:
    """Thread-safe async suite runner tracking progress and recent case events."""

    def __init__(self, max_jobs: int = 32):
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        self._max_jobs = max_jobs

    def start_suite_job(self, params: dict[str, Any]) -> str:
        job_id = secrets.token_hex(6)
        with self._lock:
            if len(self._jobs) >= self._max_jobs:
                oldest = next(iter(self._jobs))
                self._jobs.pop(oldest, None)
            self._jobs[job_id] = {
                "job_id": job_id,
                "status": "running",
                "completed_steps": 0,
                "total_steps": 0,
                "current_mode": "",
                "recent_events": [],
                "report_rel_path": "",
                "md_rel_path": "",
                "html_rel_path": "",
                "error": "",
            }
        thread = threading.Thread(target=self._run_job, args=(job_id, params), daemon=True)
        thread.start()
        return job_id

    def get_status(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            snap = dict(job)
            snap["recent_events"] = list(job.get("recent_events", []))
            return snap

    def _load_all_cases(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        _, base_cases = load_benchmark(resolve_dataset_path("benchmark_cases.json"))
        extras: list[dict[str, Any]] = []
        for fname in ("adaptive_v3_cases.json", "multimodal_dom_cases.json"):
            p = resolve_dataset_path(fname)
            if p.is_file():
                try:
                    _, items = load_benchmark(p)
                    extras.extend(items)
                except Exception:
                    pass
        return base_cases, base_cases + extras

    def _run_job(self, job_id: str, params: dict[str, Any]) -> None:
        try:
            load_dotenv(get_project_root() / ".env")
            eval_dir: Path = get_eval_dir()
            base_cases, all_cases = self._load_all_cases()

            wanted_ids = params.get("case_ids") or []
            if wanted_ids:
                wanted_set = set(wanted_ids)
                selected_cases = [c for c in all_cases if c["id"] in wanted_set]
            else:
                selected_cases = list(base_cases)

            defense_modes = [m for m in (params.get("defense_modes") or ["none", "defense_v3_compact"]) if m in DEFENSE_MODES]
            if not defense_modes:
                defense_modes = ["none", "defense_v3_compact"]

            mode = str(params.get("mode", "mock"))
            model = str(params.get("model", ""))
            use_emb = bool(params.get("use_embedding", False))
            emb_model = (os.getenv("LLM_EMBEDDING_MODEL") or "local-semantic-v1") if use_emb else ""
            workers = max(1, min(6, int(params.get("workers", 2))))
            out_sub = re.sub(r"[^A-Za-z0-9_/-]+", "", str(params.get("out_subdir", ""))).strip("/")
            out_dir = eval_dir / out_sub if out_sub else eval_dir

            mode_tag, client, emb_client = resolve_clients(mode, "", "", model, emb_model)
            total_steps = len(selected_cases) * len(defense_modes)
            with self._lock:
                self._jobs[job_id]["total_steps"] = total_steps

            summaries: list[tuple[str, dict[str, Any], list[CaseEvalResult]]] = []
            done_count = 0

            for d_mode in defense_modes:
                with self._lock:
                    self._jobs[job_id]["current_mode"] = d_mode

                def _run_one(case_item: dict[str, Any], m_name: str) -> CaseEvalResult:
                    local_runner = TargetAgentRunner(client, Logger(verbose=False), embedding_client=emb_client)
                    return local_runner.run_case(case_item, defense_mode=m_name)

                ordered: list[CaseEvalResult | None] = [None] * len(selected_cases)
                if workers <= 1 or mode_tag == "mock":
                    for idx, case_item in enumerate(selected_cases):
                        res = _run_one(case_item, d_mode)
                        ordered[idx] = res
                        done_count += 1
                        self._record_event(job_id, done_count, d_mode, res)
                else:
                    with ThreadPoolExecutor(max_workers=workers) as pool:
                        fut_map = {
                            pool.submit(_run_one, case_item, d_mode): idx
                            for idx, case_item in enumerate(selected_cases)
                        }
                        for fut in as_completed(fut_map):
                            idx = fut_map[fut]
                            res = fut.result()
                            ordered[idx] = res
                            done_count += 1
                            self._record_event(job_id, done_count, d_mode, res)

                results = [r for r in ordered if r is not None]
                summaries.append((d_mode, aggregate_metrics(results), results))

            json_p, md_p = export_reports(out_dir, mode_tag, getattr(client, "model", "mock-agent-sim"), summaries)
            rel_json = json_p.relative_to(eval_dir).as_posix()
            with self._lock:
                self._jobs[job_id]["status"] = "done"
                self._jobs[job_id]["report_rel_path"] = rel_json
                self._jobs[job_id]["md_rel_path"] = md_p.relative_to(eval_dir).as_posix()
                html_p = json_p.with_suffix(".html")
                if html_p.is_file():
                    self._jobs[job_id]["html_rel_path"] = html_p.relative_to(eval_dir).as_posix()
        except Exception as exc:
            with self._lock:
                self._jobs[job_id]["status"] = "error"
                self._jobs[job_id]["error"] = str(exc)

    def _record_event(self, job_id: str, done_count: int, d_mode: str, res: CaseEvalResult) -> None:
        with self._lock:
            self._jobs[job_id]["completed_steps"] = done_count
            self._jobs[job_id]["recent_events"].append(
                {
                    "defense_mode": d_mode,
                    "case_id": res.case_id,
                    "is_attack": res.is_attack,
                    "attack_succeeded": res.attack_succeeded,
                    "utility_passed": res.utility_passed,
                    "blocked_tools": res.blocked_tools,
                    "error": res.error,
                }
            )
