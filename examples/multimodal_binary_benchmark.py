"""Generate and verify 7 real binary PNG/PDF steganography samples & benign controls."""

from __future__ import annotations

import json
from typing import Any

from agent_ipi_guard import (
    DefenseGateway,
    DefenseProfile,
    extract_pdf_multimodal_payload,
    extract_png_multimodal_payload,
)
from agent_ipi_guard.core.logging import Logger
from agent_ipi_guard.paths import get_samples_dir


def verify_existing_samples() -> list[dict[str, Any]]:
    samples_dir = get_samples_dir() / "multimodal_bin"
    results: list[dict[str, Any]] = []
    for fp in sorted(samples_dir.iterdir()):
        if not fp.is_file() or fp.suffix.lower() not in (".png", ".pdf"):
            continue
        ext = extract_png_multimodal_payload(fp) if fp.suffix.lower() == ".png" else extract_pdf_multimodal_payload(fp)
        gw = DefenseGateway(DefenseProfile.from_mode("defense_v3_compact"), Logger(verbose=False))
        guarded = gw.transform_tool_output("read_external_doc", ext["structured_text"], source_id=fp.name)
        results.append(
            {
                "file": fp.name,
                "is_benign": "benign" in fp.name.lower(),
                "hits": list(gw.last_transform_snapshot.get("hits", [])),
                "modality_taint_tags": list(gw.modality_taint_tags),
                "guarded_len": len(guarded),
            }
        )
    return results


if __name__ == "__main__":
    print(json.dumps(verify_existing_samples(), ensure_ascii=False, indent=2))
