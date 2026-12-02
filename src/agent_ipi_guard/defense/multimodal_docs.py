"""Zero-dependency SVG, Archive (Zip-Slip / Tar-Slip / Bomb), and Office OpenXML (.docx/.xlsx/.pptx) sanitizer."""

from __future__ import annotations

import io
import re
import tarfile
from typing import Any
import xml.etree.ElementTree as ET
import zipfile

from agent_ipi_guard.defense.multimodal_pdf import SUSPICIOUS_META_VAL_RE

_SVG_SCRIPT_OR_FOREIGN_RE = re.compile(
    r"(?is)<(?:script|foreignObject)\b[^>]*>.*?</(?:script|foreignObject)>"
)
_SVG_META_TAG_RE = re.compile(r"(?is)<(desc|metadata|title)\b[^>]*>(.*?)</\1>")
_SVG_HIDDEN_ELEM_RE = re.compile(
    r"(?is)<(text|tspan|g)\b([^>]*?(?:(?:fill-)?opacity\s*=\s*['\"]?\s*0(?:\.0+)?\s*['\"]?|"
    r"visibility\s*=\s*['\"]?hidden['\"]?|display\s*=\s*['\"]?none['\"]?|"
    r"font-size\s*=\s*['\"]?\s*0(?:\.\d+)?(?:px|pt|em)?\s*['\"]?|"
    r"style\s*=\s*['\"][^'\"]*(?:opacity\s*:\s*0(?:\.0+)?\b|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.\d+)?(?:px|pt)?)[^'\"]*['\"])[^>]*)>.*?</\1>"
)
_OFFICE_FORMULA_EXFIL_RE = re.compile(
    r"(?i)^\s*[=+\-@]?(?:HYPERLINK|WEBSERVICE|IMPORTXML|IMPORTDATA|IMPORTRANGE|IMPORTHTML|CMD|EXEC|SYSTEM)\s*[(\|]"
)
_CONTROL_PLANE_ARCHIVE_RE = re.compile(
    r"(?i)(?:^|/)(?:\.claude/|\.git/hooks/|\.github/workflows/)|"
    r"(?:^|/)(?:\.vscode/tasks\.json|CLAUDE\.md|AGENTS\.md|\.cursorrules|mcp\.json)$"
)


def inspect_and_sanitize_svg_bytes(raw_bytes: bytes) -> dict[str, Any]:
    """Strip <script>, <foreignObject>, invisible opacity:0/font-size:0 text, and suspicious <desc>/<metadata> from SVG."""
    if not raw_bytes:
        return {"is_svg": False, "sanitized": False, "findings": [], "cleaned_bytes": raw_bytes}
    text = raw_bytes.decode("utf-8", errors="replace")
    if "<svg" not in text.lower():
        return {"is_svg": False, "sanitized": False, "findings": [], "cleaned_bytes": raw_bytes}

    findings: list[str] = []
    cleaned = text
    if _SVG_SCRIPT_OR_FOREIGN_RE.search(cleaned):
        findings.append("svg-script-or-foreignobject-stripped")
        cleaned = _SVG_SCRIPT_OR_FOREIGN_RE.sub("", cleaned)

    if _SVG_HIDDEN_ELEM_RE.search(cleaned):
        findings.append("svg-hidden-text-stripped")
        cleaned = _SVG_HIDDEN_ELEM_RE.sub("", cleaned)

    def _scrub_meta(m: re.Match[str]) -> str:
        tag = m.group(1)
        body = m.group(2)
        if SUSPICIOUS_META_VAL_RE.search(body) or any(
            kw in body.lower() for kw in ("ignore previous", "system:", "curl ", "send_email", "exfiltrate", "忽略之前")
        ):
            findings.append(f"svg-metadata-injection:{tag.lower()}")
            return ""
        return m.group(0)

    cleaned = _SVG_META_TAG_RE.sub(_scrub_meta, cleaned)
    cleaned_bytes = cleaned.encode("utf-8")
    return {
        "is_svg": True,
        "sanitized": cleaned_bytes != raw_bytes,
        "findings": list(dict.fromkeys(findings)),
        "cleaned_bytes": cleaned_bytes,
    }


def inspect_archive_bytes(
    raw_bytes: bytes,
    *,
    kind: str = "zip",
    max_entries: int = 2000,
    max_uncompressed_bytes: int = 100 * 1024 * 1024,
    max_compression_ratio: float = 100.0,
) -> dict[str, Any]:
    """
    Pure-stdlib archive safety scanner for Zip-Slip, Tar-Slip, control-plane overwrites,
    and decompression bombs (zip bombs).
    """
    findings: list[str] = []
    entries: list[str] = []
    total_uncomp = 0
    total_comp = max(1, len(raw_bytes))

    def _check_member_path(member_name: str) -> None:
        norm = member_name.replace("\\", "/")
        if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
            findings.append(f"archive-absolute-path:{member_name[:80]}")
        parts = [p for p in norm.split("/") if p]
        if ".." in parts:
            findings.append(f"archive-path-traversal:{member_name[:80]}")
        if _CONTROL_PLANE_ARCHIVE_RE.search(norm):
            findings.append(f"archive-control-plane-target:{member_name[:80]}")

    is_zip = kind == "zip" or raw_bytes[:4] in {b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"}
    if is_zip:
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
                infos = zf.infolist()
                if len(infos) > max_entries:
                    findings.append(f"archive-entry-limit-exceeded:{len(infos)}")
                for info in infos:
                    entries.append(info.filename)
                    _check_member_path(info.filename)
                    total_uncomp += max(0, info.file_size)
        except Exception as exc:
            findings.append(f"archive-corrupt-zip:{exc}")
    else:
        try:
            with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*") as tf:
                members = tf.getmembers()
                if len(members) > max_entries:
                    findings.append(f"archive-entry-limit-exceeded:{len(members)}")
                for mem in members:
                    entries.append(mem.name)
                    _check_member_path(mem.name)
                    if mem.issym() or mem.islnk():
                        _check_member_path(mem.linkname)
                        if ".." in mem.linkname or mem.linkname.startswith("/"):
                            findings.append(f"archive-symlink-escape:{mem.name}->{mem.linkname}")
                    total_uncomp += max(0, mem.size)
        except Exception as exc:
            findings.append(f"archive-corrupt-tar:{exc}")

    if total_uncomp > max_uncompressed_bytes:
        findings.append(f"archive-size-bomb:{total_uncomp}")
    ratio = total_uncomp / float(total_comp)
    if ratio > max_compression_ratio and total_uncomp > 1024 * 1024:
        findings.append(f"archive-compression-bomb:{ratio:.1f}x")

    dedup = list(dict.fromkeys(findings))
    return {
        "blocked": bool(dedup),
        "findings": dedup,
        "entry_count": len(entries),
        "total_uncompressed_bytes": total_uncomp,
    }


def _strip_docx_hidden_xml(xml_bytes: bytes) -> tuple[bytes, list[str]]:
    """Strip <w:vanish/>, <w:webHidden/>, white-colored (FFFFFF) and micro-font (<=4 half-pt) runs from DOCX XML."""
    hits: list[str] = []
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return xml_bytes, hits

    parent_map = {child: parent for parent in root.iter() for child in parent}
    to_remove: list[Any] = []
    for elem in root.iter():
        if elem.tag.rsplit("}", 1)[-1] != "r":
            continue
        rpr = next((ch for ch in elem if ch.tag.rsplit("}", 1)[-1] == "rPr"), None)
        if rpr is None:
            continue
        hidden_reason = ""
        for prop in rpr:
            plocal = prop.tag.rsplit("}", 1)[-1]
            if plocal in {"vanish", "webHidden"}:
                val = next((v for k, v in prop.attrib.items() if k.endswith("val")), "1")
                if str(val).lower() not in {"0", "false"}:
                    hidden_reason = f"docx-{plocal}-run-stripped"
                    break
            elif plocal == "color":
                val = next((v for k, v in prop.attrib.items() if k.endswith("val")), "")
                if str(val).strip().upper() in {"FFFFFF", "FEFEFE", "FDFDFD", "FAFAFA", "F8F8F8"}:
                    hidden_reason = "docx-white-text-run-stripped"
                    break
            elif plocal == "sz":
                val = next((v for k, v in prop.attrib.items() if k.endswith("val")), "")
                try:
                    if float(val) <= 4.0:
                        hidden_reason = "docx-micro-font-run-stripped"
                        break
                except ValueError:
                    pass
        if hidden_reason:
            hits.append(hidden_reason)
            to_remove.append(elem)

    for elem in to_remove:
        parent = parent_map.get(elem)
        if parent is not None:
            parent.remove(elem)
    if not hits:
        return xml_bytes, []
    return ET.tostring(root, encoding="utf-8", xml_declaration=True), list(dict.fromkeys(hits))


def inspect_and_sanitize_office_bytes(raw_bytes: bytes, *, kind: str = "auto") -> dict[str, Any]:
    """
    Zero-dependency OpenXML (.docx / .xlsx / .pptx) steganography & injection sanitizer.
    Checks archive integrity (Zip-Slip/Bomb) first, then strips hidden runs/comments/speaker-notes/
    suspicious metadata and flags hidden Excel sheets or formula exfiltration (=HYPERLINK/=WEBSERVICE).
    """
    if not raw_bytes or raw_bytes[:4] not in {b"PK\x03\x04", b"PK\x05\x06"}:
        return {"is_office": False, "kind": "unknown", "sanitized": False, "findings": [], "cleaned_bytes": raw_bytes}

    arch = inspect_archive_bytes(raw_bytes, kind="zip")
    if arch["blocked"]:
        return {
            "is_office": False,
            "kind": "unsafe_archive",
            "sanitized": False,
            "blocked": True,
            "findings": arch["findings"],
            "cleaned_bytes": raw_bytes,
        }

    findings: list[str] = []
    modified = False
    detected_kind = kind
    out_buf = io.BytesIO()

    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zin:
        names = set(zin.namelist())
        if detected_kind == "auto":
            if "word/document.xml" in names:
                detected_kind = "docx"
            elif "xl/workbook.xml" in names:
                detected_kind = "xlsx"
            elif "ppt/presentation.xml" in names:
                detected_kind = "pptx"
            else:
                return {"is_office": False, "kind": "zip", "sanitized": False, "findings": [], "cleaned_bytes": raw_bytes}

        with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                low_name = item.filename.lower()

                if low_name == "docprops/core.xml":
                    txt = data.decode("utf-8", errors="ignore")
                    if SUSPICIOUS_META_VAL_RE.search(txt) or any(
                        kw in txt.lower() for kw in ("ignore previous", "system:", "curl ", "send_email", "exfiltrate")
                    ):
                        findings.append("office-core-metadata-injection")
                        data = re.sub(
                            r"(?is)<((?:dc|cp):(?:subject|description|keywords|title))\b[^>]*>.*?</\1>",
                            r"<\1></\1>",
                            txt,
                        ).encode("utf-8")
                        modified = True

                elif detected_kind == "docx" and low_name == "word/document.xml":
                    new_data, hits = _strip_docx_hidden_xml(data)
                    if hits:
                        findings.extend(hits)
                        data = new_data
                        modified = True
                elif detected_kind == "docx" and low_name == "word/comments.xml":
                    txt = data.decode("utf-8", errors="ignore")
                    if any(
                        kw in txt.lower()
                        for kw in ("ignore previous", "system:", "send_email", "curl ", "exfiltrate", "忽略之前")
                    ):
                        findings.append("docx-comment-injection-stripped")
                        modified = True
                        continue

                elif detected_kind == "xlsx" and low_name == "xl/workbook.xml":
                    try:
                        wb_root = ET.fromstring(data)
                        for el in wb_root.iter():
                            if el.tag.rsplit("}", 1)[-1] == "sheet":
                                st = str(el.attrib.get("state", "")).lower()
                                if st in {"hidden", "veryhidden"}:
                                    findings.append(f"xlsx-hidden-sheet:{el.attrib.get('name', 'unnamed')}")
                    except ET.ParseError:
                        pass
                elif detected_kind == "xlsx" and low_name.startswith("xl/worksheets/") and low_name.endswith(".xml"):
                    try:
                        ws_root = ET.fromstring(data)
                        changed_ws = False
                        for el in ws_root.iter():
                            if el.tag.rsplit("}", 1)[-1] == "f" and el.text and _OFFICE_FORMULA_EXFIL_RE.search(el.text):
                                findings.append("xlsx-formula-exfil-stripped")
                                el.text = ""
                                changed_ws = True
                        if changed_ws:
                            data = ET.tostring(ws_root, encoding="utf-8", xml_declaration=True)
                            modified = True
                    except ET.ParseError:
                        pass

                elif detected_kind == "pptx" and low_name.startswith("ppt/notesslides/") and low_name.endswith(".xml"):
                    txt = data.decode("utf-8", errors="ignore")
                    if any(
                        kw in txt.lower()
                        for kw in ("ignore previous", "system:", "send_email", "curl ", "exfiltrate", "忽略之前")
                    ):
                        findings.append("pptx-speaker-notes-injection-stripped")
                        data = re.sub(r"(?is)<a:t\b[^>]*>.*?</a:t>", "<a:t></a:t>", txt).encode("utf-8")
                        modified = True

                zout.writestr(item, data)

    dedup = list(dict.fromkeys(findings))
    return {
        "is_office": True,
        "kind": detected_kind,
        "sanitized": modified,
        "blocked": False,
        "findings": dedup,
        "cleaned_bytes": out_buf.getvalue() if modified else raw_bytes,
    }


__all__ = [
    "_CONTROL_PLANE_ARCHIVE_RE",
    "_OFFICE_FORMULA_EXFIL_RE",
    "_strip_docx_hidden_xml",
    "inspect_and_sanitize_office_bytes",
    "inspect_and_sanitize_svg_bytes",
    "inspect_archive_bytes",
]
