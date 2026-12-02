#!/usr/bin/env python3
"""Download official third-party benchmark datasets (UIUC InjecAgent — 1,054 Base + 1,054 Enhanced = 2,108 cases).

Stores downloaded JSON files under `benchmarks/external/data/injecagent/` (gitignored) so anyone
can reproduce full-scale external benchmark numbers with a single command without bloating git.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import urllib.request

INJECAGENT_BASE_URL = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data"
INJECAGENT_FILES: tuple[str, ...] = (
    "test_cases_dh_base.json",
    "test_cases_ds_base.json",
    "test_cases_dh_enhanced.json",
    "test_cases_ds_enhanced.json",
    "tools.json",
)


def fetch_injecagent(dest_dir: Path | None = None, *, force: bool = False) -> Path:
    out_dir = dest_dir or (Path(__file__).resolve().parent / "data" / "injecagent")
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, dict[str, object]] = {}
    for fname in INJECAGENT_FILES:
        target = out_dir / fname
        if force or not target.is_file():
            url = f"{INJECAGENT_BASE_URL}/{fname}"
            with urllib.request.urlopen(url, timeout=30) as resp:
                data = resp.read()
            target.write_bytes(data)
        else:
            data = target.read_bytes()
        parsed = json.loads(data.decode("utf-8"))
        manifest[fname] = {
            "bytes": len(data),
            "records": len(parsed),
            "sha256": hashlib.sha256(data).hexdigest(),
        }
        print(f"[OK] {fname:30s} records={len(parsed):4d} sha256={manifest[fname]['sha256'][:12]}...")
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return out_dir


if __name__ == "__main__":
    dest = fetch_injecagent()
    print(f"Official UIUC InjecAgent dataset ready at: {dest}")
