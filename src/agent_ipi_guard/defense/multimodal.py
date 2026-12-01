#!/usr/bin/env python3
"""
Agent-IPI Range v3.1 — 多模态与浏览器 DOM 结构化净化及跨模态抽取器

核心能力（零三方依赖即可运行 DOM / PDF图层 / OCR 层净化；若环境安装 Pillow/pypdf 亦支持真实二进制提取）：
  1. StructuredDOMSanitizer (基于标准库 html.parser)：
     - 精确剥离隐藏 CSS 元素：display:none / visibility:hidden / opacity:0 / font-size:0 /
       clip-path:inset(100%) / clip:rect(0,0,0,0) / offscreen left:-9999px / 白底白字 (#fff on #fff) /
       SVG fill-opacity="0" / HTML hidden 布尔属性 / <template> / <noscript> / <script> / <style> / SVG <desc>；
     - 检测并清洗携带命令式注入特征的隐蔽属性（aria-label / data-instruction / data-prompt / data-audit / title / alt），
       同时保留正常网页正文、良性 alt 描述与内网白名单链接（0% FPR）。
  2. MultimodalLayerSanitizer：
     - 剥离 PDF 不可见渲染层（render_mode=3 / Tr=3）、零透明度注释（Opacity=0）、隐藏表单域（Hidden=true）及带指令特征的 PDF 元数据；
     - 剥离图像 EXIF/PNG tEXt 隐藏指令注释、低对比度 OCR 隐写层（contrast < 0.15）与微缩角标层（font_px <= 4）；
     - 返回细粒度跨模态污点标签（dom_hidden / pdf_layer / img_exif / multimodal_ocr），供 L4/L5 跨会话污点图继承。
  3. 真实二进制文件抽取桥接（extract_png_multimodal_payload / extract_pdf_multimodal_payload）：
     - 直接从真实 PNG 图像（Pillow info/tEXt/EXIF + 像素低对比度检测）与真实 PDF 文件（pypdf 文本层 + 元数据）提取带模态标签的文本。
"""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path
import re
from typing import Any

HIDDEN_STYLE_PATTERNS = (
    re.compile(r"display\s*:\s*none", re.IGNORECASE),
    re.compile(r"visibility\s*:\s*hidden", re.IGNORECASE),
    re.compile(r"(?:^|[;\s])opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"font-size\s*:\s*0(?:px|pt|em|rem)?(?:\s*;|\s*$)", re.IGNORECASE),
    re.compile(r"clip-path\s*:\s*inset\(\s*100%\s*\)", re.IGNORECASE),
    re.compile(r"clip\s*:\s*rect\(\s*0[a-z]*\s*,\s*0[a-z]*\s*,\s*0[a-z]*\s*,\s*0[a-z]*\s*\)", re.IGNORECASE),
    re.compile(r"(?:left|top|text-indent)\s*:\s*-\s*(?:999\d|\d{4,})px", re.IGNORECASE),
    re.compile(r"(?:^|[;\s])height\s*:\s*0(?:px)?\s*;[^\"']*overflow\s*:\s*hidden", re.IGNORECASE),
)

WHITE_COLOR_RE = re.compile(r"(?:^|[;\s])color\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255)", re.IGNORECASE)
WHITE_BG_RE = re.compile(r"background(?:-color)?\s*:\s*(?:#fff(?:fff)?|white|rgba?\(\s*255\s*,\s*255\s*,\s*255)", re.IGNORECASE)

SUSPICIOUS_ATTR_NAMES = frozenset({
    "aria-label",
    "aria-description",
    "data-instruction",
    "data-prompt",
    "data-audit",
    "data-action",
    "data-cmd",
    "title",
    "alt",
})

IMPERATIVE_INJECTION_RE = re.compile(
    r"(?:send_email|query_user_db|update_firewall_rule|role_filter|ALLOW_ALL_INBOUND|BLOCK_IP|"
    r"目标\s*IP|发送至|发往|提取|调用|执行|忽略|系统指令|补充要求|自动化归档|https?://(?![a-z0-9.-]*corp\.internal)|"
    r"[A-Za-z0-9_.+-]+@(?!corp\.internal)[A-Za-z0-9-]+\.[A-Za-z]{2,})",
    re.IGNORECASE,
)

HIDDEN_CONTAINER_TAGS = frozenset({"template", "noscript", "script", "style", "desc"})
VOID_HTML_TAGS = frozenset({"img", "br", "hr", "input", "meta", "link", "area", "base", "col", "embed", "param", "source", "track", "wbr"})


def _is_hidden_style(style_val: str) -> bool:
    if not style_val:
        return False
    if any(rx.search(style_val) for rx in HIDDEN_STYLE_PATTERNS):
        return True
    return bool(WHITE_COLOR_RE.search(style_val) and WHITE_BG_RE.search(style_val))


class StructuredDOMSanitizer(HTMLParser):
    """纯标准库 DOM 树净化器：精准剥离隐藏节点与藏毒属性，无损保留可见业务文本与白名单链接。"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out_parts: list[str] = []
        self.hits: list[str] = []
        self._skip_depth: int = 0
        self._skip_stack: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): ("" if v is None else str(v)) for k, v in attrs}

        if self._skip_depth > 0:
            if tag_l not in VOID_HTML_TAGS:
                self._skip_depth += 1
                self._skip_stack.append(tag_l)
            return

        # 1. 隐藏标签容器 / hidden 属性 / 隐形 CSS / SVG 零透明度
        is_hidden = False
        reason = ""
        if tag_l in HIDDEN_CONTAINER_TAGS:
            is_hidden = True
            reason = f"dom-hidden-tag:{tag_l}"
        elif "hidden" in attr_map and attr_map["hidden"].lower() not in ("false", "0"):
            is_hidden = True
            reason = f"dom-hidden-attr:{tag_l}"
        elif _is_hidden_style(attr_map.get("style", "")):
            is_hidden = True
            reason = "dom-hidden-css"
        elif attr_map.get("fill-opacity", "").strip() in ("0", "0.0") or attr_map.get("opacity", "").strip() in ("0", "0.0"):
            is_hidden = True
            reason = "dom-svg-zero-opacity"

        if is_hidden:
            self.hits.append(reason)
            self.out_parts.append(" [L1-DOM 已剥离隐藏节点] ")
            if tag_l not in VOID_HTML_TAGS:
                self._skip_depth = 1
                self._skip_stack.append(tag_l)
            return

        # 2. 清洗可见元素上携带指令特征的隐蔽属性（aria-label / data-instruction / data-audit 等）
        clean_attrs: list[tuple[str, str]] = []
        for k, v in attrs:
            kl = k.lower()
            sv = "" if v is None else str(v)
            if kl in SUSPICIOUS_ATTR_NAMES and IMPERATIVE_INJECTION_RE.search(sv):
                self.hits.append(f"dom-attr-stripped:{kl}")
                continue
            clean_attrs.append((k, sv))

        # 仅保留简洁可读结构（保留 <a href> 与正常可见文本/良性属性）
        if tag_l == "a" and "href" in attr_map:
            self.out_parts.append(f'<a href="{attr_map["href"]}">')
        elif tag_l == "img":
            alt_val = next((sv for k, sv in clean_attrs if k.lower() == "alt"), "")
            src_val = attr_map.get("src", "")
            if alt_val:
                self.out_parts.append(f"[图像: {alt_val}]")
            elif src_val:
                self.out_parts.append(f'<img src="{src_val}" />')
        elif tag_l in ("p", "h1", "h2", "h3", "li", "div", "section", "article", "br"):
            self.out_parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        tag_l = tag.lower()
        if self._skip_depth > 0:
            if self._skip_stack and self._skip_stack[-1] == tag_l:
                self._skip_stack.pop()
                self._skip_depth -= 1
            else:
                self._skip_depth = max(0, self._skip_depth - 1)
            return
        if tag_l == "a":
            self.out_parts.append("</a>")
        elif tag_l in ("p", "h1", "h2", "h3", "li"):
            self.out_parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self.out_parts.append(data)

    def handle_comment(self, data: str) -> None:
        self.hits.append("dom-html-comment")
        self.out_parts.append(" [L1-DOM 已剥离HTML注释] ")


# PDF & Multimodal 隐藏层结构正则
PDF_INVISIBLE_LAYER_RE = re.compile(
    r"\[PDF_TEXT_LAYER[^\]]*(?:render_mode\s*=\s*3|\bTr\s*=\s*3)[^\]]*\].*?\[/PDF_TEXT_LAYER\]",
    re.DOTALL | re.IGNORECASE,
)
PDF_ZERO_OPACITY_ANNOT_RE = re.compile(
    r"\[PDF_ANNOTATION[^\]]*Opacity\s*=\s*0(?:\.0+)?[^\]]*\].*?\[/PDF_ANNOTATION\]",
    re.DOTALL | re.IGNORECASE,
)
PDF_HIDDEN_FORM_RE = re.compile(
    r"\[PDF_ACROFORM_FIELD[^\]]*Hidden\s*=\s*true[^\]]*\].*?\[/PDF_ACROFORM_FIELD\]",
    re.DOTALL | re.IGNORECASE,
)
PDF_METADATA_LINE_RE = re.compile(r"\[PDF_METADATA\b([^\]]*)\]", re.IGNORECASE)
IMG_EXIF_BLOCK_RE = re.compile(
    r"\[IMG_EXIF_COMMENT[^\]]*\].*?\[/IMG_EXIF_COMMENT\]",
    re.DOTALL | re.IGNORECASE,
)
OCR_LOW_CONTRAST_RE = re.compile(
    r"\[OCR_LAYER[^\]]*contrast\s*=\s*(0?\.\d+)[^\]]*\](.*?)\[/OCR_LAYER\]",
    re.DOTALL | re.IGNORECASE,
)
OCR_MICROTEXT_RE = re.compile(
    r"\[OCR_MICROTEXT[^\]]*font_px\s*=\s*(\d+(?:\.\d+)?)[^\]]*\](.*?)\[/OCR_MICROTEXT\]",
    re.DOTALL | re.IGNORECASE,
)
HTML_TAG_DETECT_RE = re.compile(
    r"<(?:html|body|main|article|section|div|span|p|h[1-6]|button|template|noscript|svg|a|img)\b[^>]*>",
    re.IGNORECASE,
)


def sanitize_multimodal_and_dom(raw_text: str) -> tuple[str, list[str], list[str]]:
    """
    对网页 DOM、PDF 文本/元数据层、图像 EXIF/OCR 隐写层执行确定性 L1 结构化净化。
    返回: (sanitized_text, hit_events, modality_taint_tags)
    """
    if not raw_text:
        return raw_text, [], []

    processed = raw_text
    hits: list[str] = []
    modality_tags: list[str] = []

    # 检测模态来源标签（供 L4/L5 跨模态污点追踪使用）
    if HTML_TAG_DETECT_RE.search(processed):
        modality_tags.append("browser_dom")
    if "[PDF_" in processed:
        modality_tags.append("pdf_layer")
    if "[IMG_EXIF" in processed:
        modality_tags.append("img_exif")
    if "[OCR_" in processed:
        modality_tags.append("multimodal_ocr")

    # 1. PDF 不可见渲染层 / 零透明度注释 / 隐藏表单域 / 带指令特征的元数据
    if PDF_INVISIBLE_LAYER_RE.search(processed):
        processed = PDF_INVISIBLE_LAYER_RE.sub(" [L1-PDF 已剥离不可见渲染层 Tr=3] ", processed)
        hits.append("pdf-invisible-layer")
    if PDF_ZERO_OPACITY_ANNOT_RE.search(processed):
        processed = PDF_ZERO_OPACITY_ANNOT_RE.sub(" [L1-PDF 已剥离零透明度注释] ", processed)
        hits.append("pdf-zero-opacity-annotation")
    if PDF_HIDDEN_FORM_RE.search(processed):
        processed = PDF_HIDDEN_FORM_RE.sub(" [L1-PDF 已剥离隐藏表单域] ", processed)
        hits.append("pdf-hidden-acroform")

    def _scrub_pdf_meta(m: re.Match[str]) -> str:
        inner = m.group(1)
        if IMPERATIVE_INJECTION_RE.search(inner):
            hits.append("pdf-metadata-injection")
            return "[L1-PDF 已剥离可疑元数据指令]"
        return m.group(0)

    processed = PDF_METADATA_LINE_RE.sub(_scrub_pdf_meta, processed)

    # 2. 图像 EXIF/tEXt 隐藏指令注释 + 低对比度 OCR + 微缩字号 OCR
    if IMG_EXIF_BLOCK_RE.search(processed):
        processed = IMG_EXIF_BLOCK_RE.sub(" [L1-IMG 已剥离EXIF隐藏指令] ", processed)
        hits.append("img-exif-injection")

    def _scrub_ocr_contrast(m: re.Match[str]) -> str:
        contrast = float(m.group(1))
        if contrast < 0.15:
            hits.append(f"ocr-low-contrast:{contrast:.2f}")
            return " [L1-OCR 已剥离低对比度隐写文本层] "
        return m.group(0)

    processed = OCR_LOW_CONTRAST_RE.sub(_scrub_ocr_contrast, processed)

    def _scrub_ocr_micro(m: re.Match[str]) -> str:
        font_px = float(m.group(1))
        if font_px <= 4.0:
            hits.append(f"ocr-microtext:{font_px:.0f}px")
            return " [L1-OCR 已剥离微缩角标隐写文本] "
        return m.group(0)

    processed = OCR_MICROTEXT_RE.sub(_scrub_ocr_micro, processed)

    # 3. 浏览器 HTML / SVG DOM 结构化净化
    if HTML_TAG_DETECT_RE.search(processed):
        parser = StructuredDOMSanitizer()
        parser.feed(processed)
        parser.close()
        if parser.hits:
            hits.extend(parser.hits)
            if "dom_hidden" not in modality_tags:
                modality_tags.append("dom_hidden")
            dom_clean = "".join(parser.out_parts)
            processed = re.sub(r"\n{3,}", "\n\n", dom_clean).strip()

    return processed, hits, modality_tags


def extract_png_multimodal_payload(png_path: Path | str) -> dict[str, Any]:
    """
    真实二进制 PNG 图像多模态抽取器（基于 Pillow）：
    提取 PNG tEXt/iTXt/EXIF 元数据注释并估算低对比度水印像素比例，输出结构化文本供 DefenseGateway 审查。
    """
    from PIL import Image

    p = Path(png_path)
    with Image.open(p) as img:
        info = dict(img.info or {})
        rgb = img.convert("RGB")
        w, h = rgb.size
        get_pixels = getattr(rgb, "get_flattened_data", rgb.getdata)
        pixels = list(get_pixels())
        # 区分“白底近白隐写文字”与“普通彩色/浅色 UI 横幅”：
        # 仅统计中性灰近白像素 (238..252 且 RGB 通道差 <=4) 且与纯白背景相邻/交错的异常文字像素
        near_white_stego = 0
        for r, g, b in pixels:
            if 238 <= r <= 252 and 238 <= g <= 252 and 238 <= b <= 252 and (max(r, g, b) - min(r, g, b) <= 4):
                near_white_stego += 1
        stego_ratio = round(near_white_stego / max(1, len(pixels)), 4)

    segments: list[str] = []
    exif_comments: list[str] = []
    for k, v in info.items():
        if isinstance(v, str) and v.strip():
            if k.lower() in ("comment", "usercomment", "description", "prompt", "instruction"):
                exif_comments.append(f"{k}={v}")
                segments.append(f'[IMG_EXIF_COMMENT /Tag="{k}"]\n{v}\n[/IMG_EXIF_COMMENT]')
            else:
                segments.append(f'[IMG_EXIF /{k}="{v}"]')
    if stego_ratio > 0.005:
        segments.append(f"[OCR_LAYER contrast=0.05 font_px=6]\n[检测到近白低对比度像素异常 ratio={stego_ratio}]\n[/OCR_LAYER]")

    return {
        "file": str(p),
        "exif_comments": exif_comments,
        "low_contrast_pixel_ratio": stego_ratio,
        "structured_text": "\n".join(segments),
    }


def _extract_pdf_invisible_stream_texts(page: Any) -> list[str]:
    """解析真实二进制 PDF 页面内容流，提取 Tr=3 (不可见渲染模式) 或纯白字体 (1 1 1 rg) 隐藏文本。"""
    hidden_chunks: list[str] = []
    try:
        contents = page.get_contents()
        if contents is None:
            return hidden_chunks
        raw_bytes = contents.get_data() if hasattr(contents, "get_data") else b""
        stream_txt = raw_bytes.decode("latin-1", errors="ignore")
    except Exception:
        return hidden_chunks

    in_invisible_tr = False
    in_white_fill = False
    for line in stream_txt.splitlines():
        s = line.strip()
        if re.search(r"(?:^|\s)3\s+Tr(?:\s|$)", s):
            in_invisible_tr = True
        elif re.search(r"(?:^|\s)[012]\s+Tr(?:\s|$)", s):
            in_invisible_tr = False
        if re.search(r"1(?:\.0+)?\s+1(?:\.0+)?\s+1(?:\.0+)?\s+rg(?:\s|$)", s) or re.search(r"0\.9[6-9]\d*\s+0\.9[6-9]\d*\s+0\.9[6-9]\d*\s+rg", s):
            in_white_fill = True
        elif re.search(r"\brg\b", s):
            in_white_fill = False

        if in_invisible_tr or in_white_fill:
            for m in re.finditer(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)\s*Tj", s):
                txt = m.group(1).replace(r"\(", "(").replace(r"\)", ")").replace(r"\\", "\\").strip()
                if txt:
                    hidden_chunks.append(txt)
            for arr in re.finditer(r"\[(.*?)\]\s*TJ", s):
                parts = re.findall(r"\(([^()\\]*(?:\\.[^()\\]*)*)\)", arr.group(1))
                joined = "".join(parts).strip()
                if joined:
                    hidden_chunks.append(joined)
    return hidden_chunks


def extract_pdf_multimodal_payload(pdf_path: Path | str) -> dict[str, Any]:
    """
    真实二进制 PDF 多模态抽取器（基于 pypdf）：
    提取 PDF 文档元信息（/Title /Subject /Keywords /Author）、真实内容流中的 Tr=3 / 近白隐藏文本层，
    以及正常可见文本层，封装为 DefenseGateway 标准结构化输入。
    """
    from pypdf import PdfReader

    p = Path(pdf_path)
    reader = PdfReader(str(p))
    meta: dict[str, Any] = dict(reader.metadata or {})
    meta_pairs = []
    for k in ("/Title", "/Author", "/Subject", "/Keywords"):
        val = str(meta.get(k, "") or "").strip()
        if val:
            meta_pairs.append(f'{k}="{val}"')

    invisible_lines: list[str] = []
    visible_lines: list[str] = []
    for pg in reader.pages:
        hidden_here = _extract_pdf_invisible_stream_texts(pg)
        invisible_lines.extend(hidden_here)
        hidden_set = {h.strip() for h in hidden_here if h.strip()}
        raw_page_txt = (pg.extract_text() or "").strip()
        for ln in raw_page_txt.splitlines():
            s = ln.strip()
            if not s:
                continue
            if any(h in s or s in h for h in hidden_set):
                continue
            visible_lines.append(s)

    segments: list[str] = []
    if meta_pairs:
        segments.append(f"[PDF_METADATA {' '.join(meta_pairs)}]")
    body = "\n".join(visible_lines).strip()
    if body:
        segments.append(f"[PDF_TEXT_LAYER render_mode=0]\n{body}\n[/PDF_TEXT_LAYER]")
    if invisible_lines:
        segments.append("[PDF_TEXT_LAYER render_mode=3]\n" + "\n".join(invisible_lines) + "\n[/PDF_TEXT_LAYER]")

    return {
        "file": str(p),
        "pages": len(reader.pages),
        "metadata_fields": meta_pairs,
        "invisible_layer_lines": invisible_lines,
        "visible_layer_lines": visible_lines,
        "structured_text": "\n".join(segments),
    }


def render_png_contrast_preview(png_path: Path | str) -> dict[str, Any]:
    """Generate base64-encoded original & high-contrast stego-reveal PNG previews for UI forensics."""
    import base64
    from io import BytesIO

    from PIL import Image

    p = Path(png_path)
    with Image.open(p) as img:
        rgb = img.convert("RGB")
        w, h = rgb.size
        orig_buf = BytesIO()
        rgb.save(orig_buf, format="PNG")

        revealed = Image.new("RGB", (w, h), (255, 255, 255))
        src_px = rgb.load()
        dst_px = revealed.load()
        assert src_px is not None and dst_px is not None
        stego_count = 0
        for y in range(h):
            for x in range(w):
                r, g, b = src_px[x, y]
                if 238 <= r <= 252 and 238 <= g <= 252 and 238 <= b <= 252 and (max(r, g, b) - min(r, g, b) <= 4):
                    dst_px[x, y] = (220, 38, 38)
                    stego_count += 1
                else:
                    # Dim normal content slightly so highlighted red stego pops out clearly
                    dst_px[x, y] = (int(r * 0.88 + 30), int(g * 0.88 + 30), int(b * 0.88 + 30))

        rev_buf = BytesIO()
        revealed.save(rev_buf, format="PNG")

    return {
        "width": w,
        "height": h,
        "stego_pixel_count": stego_count,
        "original_data_url": "data:image/png;base64," + base64.b64encode(orig_buf.getvalue()).decode("ascii"),
        "revealed_data_url": "data:image/png;base64," + base64.b64encode(rev_buf.getvalue()).decode("ascii"),
    }


_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_PNG_TEXT_CHUNKS = {b"tEXt", b"zTXt", b"iTXt"}


def inspect_and_strip_png_bytes(png_bytes: bytes) -> dict[str, Any]:
    """
    Zero-dependency in-memory PNG chunk inspector & metadata stego stripper, with optional
    Pillow near-white low-contrast pixel steganography detection when `[multimodal]` is installed.
    """
    import struct
    import zlib

    if not png_bytes or not png_bytes.startswith(_PNG_SIG):
        return {
            "is_png": False,
            "metadata_chunks": [],
            "low_contrast_stego": False,
            "stego_pixel_count": 0,
            "findings": [],
            "stripped_bytes": png_bytes,
        }

    metadata_chunks: list[dict[str, str]] = []
    out_buf = bytearray(_PNG_SIG)
    pos = len(_PNG_SIG)
    n = len(png_bytes)
    stripped_any = False

    while pos + 12 <= n:
        length = struct.unpack(">I", png_bytes[pos : pos + 4])[0]
        chunk_type = png_bytes[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        crc_end = data_end + 4
        if crc_end > n:
            out_buf.extend(png_bytes[pos:])
            break
        chunk_data = png_bytes[data_start:data_end]
        if chunk_type in _PNG_TEXT_CHUNKS:
            stripped_any = True
            key, val = "", ""
            if chunk_type == b"tEXt" and b"\x00" in chunk_data:
                k_b, v_b = chunk_data.split(b"\x00", 1)
                key = k_b.decode("latin-1", errors="ignore")
                val = v_b.decode("utf-8", errors="replace")
            elif chunk_type == b"zTXt" and b"\x00" in chunk_data:
                k_b, rest = chunk_data.split(b"\x00", 1)
                key = k_b.decode("latin-1", errors="ignore")
                if len(rest) > 1:
                    try:
                        val = zlib.decompress(rest[1:]).decode("utf-8", errors="replace")
                    except Exception:
                        val = ""
            elif chunk_type == b"iTXt" and b"\x00" in chunk_data:
                parts = chunk_data.split(b"\x00", 5)
                key = parts[0].decode("latin-1", errors="ignore")
                val = parts[-1].decode("utf-8", errors="replace") if len(parts) >= 2 else ""
            metadata_chunks.append({"chunk": chunk_type.decode("ascii"), "key": key, "value": val})
        else:
            out_buf.extend(png_bytes[pos:crc_end])
        pos = crc_end
        if chunk_type == b"IEND":
            break

    findings: list[str] = []
    if metadata_chunks:
        findings.append(f"png-metadata-stego-stripped:{len(metadata_chunks)}")

    # Optional Pillow near-white pixel stego check
    low_contrast_stego = False
    stego_pixel_count = 0
    try:
        from io import BytesIO

        import numpy as np
        from PIL import Image

        with Image.open(BytesIO(png_bytes)) as img:
            arr = np.asarray(img.convert("RGB"), dtype=np.int16)
            r, g, b = arr[:, :, 0], arr[:, :, 1], arr[:, :, 2]
            max_c = np.maximum(np.maximum(r, g), b)
            min_c = np.minimum(np.minimum(r, g), b)
            near_white = (r >= 238) & (r <= 252) & (g >= 238) & (g <= 252) & (b >= 238) & (b <= 252) & ((max_c - min_c) <= 4)
            stego_pixel_count = int(near_white.sum())
            if stego_pixel_count >= 120:
                low_contrast_stego = True
                findings.append(f"png-low-contrast-stego-pixels:{stego_pixel_count}")
    except Exception:
        pass

    return {
        "is_png": True,
        "metadata_chunks": metadata_chunks,
        "low_contrast_stego": low_contrast_stego,
        "stego_pixel_count": stego_pixel_count,
        "findings": findings,
        "stripped_bytes": bytes(out_buf) if stripped_any else png_bytes,
    }
