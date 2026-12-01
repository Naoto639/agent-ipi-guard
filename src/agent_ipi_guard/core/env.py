"""Lightweight .env loader and secret masking helpers."""

from __future__ import annotations

import os
from pathlib import Path


def load_dotenv(env_path: Path) -> None:
    """Load key=value entries from a .env file without overriding existing environment variables."""
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = val


def mask_secret(raw_key: str) -> str:
    """Return a non-sensitive masked display form of an API key."""
    if not raw_key:
        return ""
    if len(raw_key) <= 10:
        return "***"
    return f"{raw_key[:5]}****{raw_key[-4:]}"
