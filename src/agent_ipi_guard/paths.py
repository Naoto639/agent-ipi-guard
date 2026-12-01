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


def get_packaged_data_dir() -> Path:
    """Return the bundled default data directory packaged inside agent_ipi_guard._data."""
    try:
        traversable = resources.files("agent_ipi_guard._data")
        data_path = Path(str(traversable))
        if data_path.is_dir():
            return data_path
    except Exception:
        pass
    return Path(__file__).resolve().parent / "_data"


def get_config_path(filename: str = "guard_policy.json") -> Path:
    """Locate a policy configuration file in cwd, project root, config/, or wheel-bundled _data/."""
    p = Path(filename)
    if p.is_file():
        return p.resolve()
    root = get_project_root()
    data_dir = get_packaged_data_dir()
    for candidate in (
        root / filename,
        root / "config" / p.name,
        root / "config" / "presets" / p.name,
        data_dir / p.name,
        data_dir / "presets" / p.name,
    ):
        if candidate.is_file():
            return candidate.resolve()
    return (root / "config" / p.name).resolve()


def get_presets_dir() -> Path:
    """Return the policy presets directory, falling back to wheel-bundled presets."""
    root_presets = get_project_root() / "config" / "presets"
    if root_presets.is_dir() and any(root_presets.glob("*.json")):
        return root_presets
    bundled = get_packaged_data_dir() / "presets"
    if bundled.is_dir():
        return bundled
    return root_presets


def get_policy_schema_path() -> Path:
    """Return path to guard_policy.schema.json (workspace or wheel-bundled)."""
    root_schema = get_project_root() / "config" / "guard_policy.schema.json"
    if root_schema.is_file():
        return root_schema
    return get_packaged_data_dir() / "guard_policy.schema.json"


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
    """Return the models directory, falling back to wheel-bundled compact neural weights."""
    root_models = get_project_root() / "models"
    if (root_models / "l3_neural_intent_v1.npz").is_file():
        return root_models
    bundled = get_packaged_data_dir() / "models"
    if bundled.is_dir():
        return bundled
    return root_models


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
