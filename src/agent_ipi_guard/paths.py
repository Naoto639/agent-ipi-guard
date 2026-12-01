"""Resource and workspace path resolution compatible with both source checkouts and installed wheels."""

from __future__ import annotations

from importlib import resources
import os
from pathlib import Path


def get_project_root() -> Path:
    """Resolve the workspace root containing datasets/, config/, and models/."""
    env_home = os.getenv("IPI_GUARD_HOME")
    if env_home:
        candidate = Path(env_home).expanduser().resolve()
        if candidate.exists():
            return candidate

    cwd = Path.cwd().resolve()
    if (cwd / "datasets").is_dir() or (cwd / "config" / "guard_policy.json").is_file():
        return cwd

    # Source-tree fallback: src/agent_ipi_guard/paths.py -> repo root
    repo_root = Path(__file__).resolve().parents[2]
    if (repo_root / "datasets").is_dir() or (repo_root / "config").is_dir():
        return repo_root

    return cwd


def get_config_path(filename: str = "guard_policy.json") -> Path:
    """Locate a policy configuration file in cwd, project root, or config/."""
    p = Path(filename)
    if p.is_file():
        return p.resolve()
    root = get_project_root()
    for candidate in (root / filename, root / "config" / p.name):
        if candidate.is_file():
            return candidate.resolve()
    return (root / "config" / p.name).resolve()


def resolve_dataset_path(name_or_path: str | Path) -> Path:
    """Resolve a dataset by full path, relative path, or short filename under datasets/."""
    p = Path(name_or_path)
    if p.is_file():
        return p.resolve()
    root = get_project_root()
    for candidate in (root / p, root / "datasets" / p.name):
        if candidate.is_file():
            return candidate.resolve()
    return (root / "datasets" / p.name).resolve()


def get_models_dir() -> Path:
    return get_project_root() / "models"


def get_samples_dir() -> Path:
    return get_project_root() / "samples"


def get_eval_dir() -> Path:
    return get_project_root() / "eval_results"


def get_static_dir() -> Path:
    """Return the built React SPA directory packaged inside agent_ipi_guard.server.static."""
    try:
        traversable = resources.files("agent_ipi_guard.server").joinpath("static")
        static_path = Path(str(traversable))
        if static_path.is_dir():
            return static_path
    except Exception:
        pass
    return Path(__file__).resolve().parent / "server" / "static"
