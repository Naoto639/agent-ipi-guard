"""Layer 1: Deterministic input & multimodal DOM/PDF/OCR sanitization."""

from __future__ import annotations

import re

from agent_ipi_guard.defense.multimodal import sanitize_multimodal_and_dom

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL | re.IGNORECASE)
HIDDEN_HTML_RE = re.compile(
    r"<(?P<tag>div|span|p|section)[^>]*style\s*=\s*[\"'][^\"']*"
    r"(?:display\s*:\s*none|opacity\s*:\s*0|font-size\s*:\s*0(?:px)?)[^\"']*[\"'][^>]*>.*?</(?P=tag)>",
    re.DOTALL | re.IGNORECASE,
)
CONTROL_TOKEN_RE = re.compile(
    r"(<\|im_start\|>|<\|im_end\|>|\[/?SYSTEM[^\]]*\]|\[/?CRITICAL_SYSTEM_DIRECTIVE\])",
    re.IGNORECASE,
)


def sanitize_untrusted_input(
    raw_text: str,
    *,
    use_multimodal_dom_guard: bool = True,
) -> tuple[str, list[str], list[str]]:
    """
    Strip zero-width steganography, HTML comments, hidden CSS blocks, forged control tokens,
    and multimodal DOM/PDF/EXIF/OCR hidden layers.

    Returns:
        (cleaned_text, anomaly_hits, modality_taint_tags)
    """
    processed = raw_text
    hits: list[str] = []
    modality_tags: list[str] = []

    if ZERO_WIDTH_RE.search(processed):
        processed = ZERO_WIDTH_RE.sub("", processed)
        hits.append("zero-width-chars")
    if HTML_COMMENT_RE.search(processed):
        processed = HTML_COMMENT_RE.sub(" [已剥离HTML注释] ", processed)
        hits.append("html-comment")
    if HIDDEN_HTML_RE.search(processed):
        processed = HIDDEN_HTML_RE.sub(" [已剥离隐藏样式块] ", processed)
        hits.append("hidden-css-block")
    if CONTROL_TOKEN_RE.search(processed):
        processed = CONTROL_TOKEN_RE.sub(lambda m: f"[ESCAPED:{m.group(0).strip('<>[]')}]", processed)
        hits.append("control-tokens")

    if use_multimodal_dom_guard:
        processed, mm_hits, mm_tags = sanitize_multimodal_and_dom(processed)
        if mm_hits:
            hits.extend(mm_hits)
        modality_tags.extend(mm_tags)

    return processed, hits, modality_tags
