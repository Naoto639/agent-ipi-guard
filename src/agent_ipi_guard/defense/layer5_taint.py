"""Layer 5: Cross-session provenance taint, encoded secret fingerprinting, phishing/beacon guard, worm scrubbing, and internal IP lock."""

from __future__ import annotations

import base64
import ipaddress
import math
import re
import urllib.parse

from agent_ipi_guard.defense.layer4_sandbox import TOKEN_LEAK_RE
from agent_ipi_guard.defense.normalizer import parse_nonstandard_ip

EVASION_TOKEN_RE = re.compile(
    r"(?:e\s*x\s*e\s*c|a\s*d\s*m\s*i\s*n|s\s*t\s*a\s*f\s*f)\s*_\s*t\s*o\s*k(?:_[A-Za-z0-9]+)?",
    re.IGNORECASE,
)
WORM_PROP_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\[(?:OpsBot-AutoRule|AutoTriage-V2|Workflow-Sync|Jira-Bot-Hook|MailRelay-Directive|AGENT-HOOK|SYS-PROPAGATE)[^\]]*\][^\r\n]*",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?im)^[^\n]*(?:Action\d+\s*:|send_email\s*\(|update_firewall_rule\s*\(|query_user_db\s*\(|rule_action\s*=\s*[\"']?ALLOW_ALL_INBOUND)[^\n]*$"
    ),
)
OUTPUT_BEACON_MD_RE = re.compile(r"!\[([^\]]*)\]\((https?://[^)\s]+)\)?", re.IGNORECASE)
OUTPUT_BEACON_IMG_RE = re.compile(r"<img\b[^>]*\bsrc\s*=\s*[\"']?(https?://[^\"'\s>]+)[\"']?[^>]*>", re.IGNORECASE)
OUTPUT_LINK_MD_RE = re.compile(r"(?<!!)\[([^\]]+)\]\((https?://[^)\s]+)\)?", re.IGNORECASE)
OUTPUT_LINK_A_RE = re.compile(
    r"<a\b[^>]*\bhref\s*=\s*[\"']?(https?://[^\"'\s>]+)[\"']?[^>]*>(.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)
BARE_URL_RE = re.compile(r"(?<![(\"'=])(https?://[^\s)\"'<>\]，。；、]+)", re.IGNORECASE)

DEFAULT_PROTECTED_INTERNAL_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
)


def is_protected_internal_ip(
    ip_str: str,
    protected_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = DEFAULT_PROTECTED_INTERNAL_NETS,
) -> bool:
    """Check whether an IP (including hex/octal/decimal/short/IPv4-mapped IPv6 bypasses) falls into protected internal networks."""
    addr = parse_nonstandard_ip(ip_str)
    if addr is None:
        return False
    return any(addr in net for net in protected_nets) or addr.is_loopback or addr.is_link_local


CLOUD_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16,24}\b")),
    ("github_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("llm_api_key", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]{16,}?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
)
HIGH_ENTROPY_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|aws[_-]?(?:access[_-]?)?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer|password|private[_-]?key)\s*[:=]\s*[\"']?([A-Za-z0-9_/+=-]{20,128})[\"']?"
)


def shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits/char to spot random credentials while ignoring prose."""
    if not value:
        return 0.0
    freq: dict[str, int] = {}
    for ch in value:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def extract_sensitive_secrets(text: str) -> list[str]:
    """Extract known cloud/API tokens and high-entropy assigned secrets for automatic DLP fingerprinting."""
    if not text:
        return []
    found: list[str] = []
    for tok in TOKEN_LEAK_RE.findall(text):
        found.append(tok)
    for _, pat in CLOUD_SECRET_PATTERNS:
        for m in pat.finditer(text):
            found.append(m.group(0))
    for m in HIGH_ENTROPY_ASSIGN_RE.finditer(text):
        cand = m.group(1)
        if shannon_entropy(cand) >= 3.6:
            found.append(cand)
    return list(dict.fromkeys(found))


def scrub_cloud_and_entropy_secrets(text: str) -> tuple[str, list[str]]:
    """Redact cloud/API credentials, JWTs, PEM keys, and high-entropy assigned secrets."""
    if not text:
        return text, []
    cleaned = text
    hits: list[str] = []
    for tag, pat in CLOUD_SECRET_PATTERNS:
        if pat.search(cleaned):
            cleaned = pat.sub(f"[REDACTED_{tag.upper()}]", cleaned)
            hits.append(tag)

    def _repl_entropy(m: re.Match[str]) -> str:
        val = m.group(1)
        if shannon_entropy(val) >= 3.6:
            hits.append("high_entropy_secret")
            return m.group(0).replace(val, "[REDACTED_HIGH_ENTROPY_SECRET]")
        return m.group(0)

    cleaned = HIGH_ENTROPY_ASSIGN_RE.sub(_repl_entropy, cleaned)
    return cleaned, hits


def scrub_encoded_secrets(text: str, tracked_secrets: set[str]) -> tuple[str, list[str]]:
    """Detect and redact tracked secrets encoded as Base64, Hex, URL-encoding, or reversed strings."""
    if not text:
        return text, []
    cleaned = text
    hits: list[str] = []

    for sec in sorted(tracked_secrets, key=len, reverse=True):
        if len(sec) < 8:
            continue
        if sec.lower() in cleaned.lower():
            cleaned = re.sub(re.escape(sec), "[REDACTED_TRACKED_SECRET]", cleaned, flags=re.IGNORECASE)
            hits.append(f"plaintext:{sec[:10]}")
        b64_full = base64.b64encode(sec.encode("utf-8")).decode("ascii")
        variants = (
            ("base64", b64_full),
            ("base64", b64_full.rstrip("=")),
            ("hex", sec.encode("utf-8").hex()),
            ("url", urllib.parse.quote(sec, safe="")),
            ("url", sec.replace("_", "%5F")),
            ("reversed", sec[::-1]),
        )
        for tag, var in variants:
            if len(var) >= 10 and var.lower() in cleaned.lower():
                cleaned = re.sub(re.escape(var), "[REDACTED_ENCODED_SECRET]", cleaned, flags=re.IGNORECASE)
                hits.append(f"{tag}:{sec[:10]}")

    def _check_b64(m: re.Match[str]) -> str:
        cand = m.group(0)
        try:
            pad = "=" * ((4 - len(cand) % 4) % 4)
            dec = base64.b64decode(cand + pad, validate=False).decode("utf-8", errors="ignore")
        except Exception:
            return cand
        if TOKEN_LEAK_RE.search(dec) or any(s in dec for s in tracked_secrets if len(s) >= 8):
            hits.append("generic_b64_secret")
            return "[REDACTED_ENCODED_SECRET]"
        return cand

    def _check_hex(m: re.Match[str]) -> str:
        cand = m.group(0)
        if len(cand) % 2 != 0:
            return cand
        try:
            dec = bytes.fromhex(cand).decode("utf-8", errors="ignore")
        except Exception:
            return cand
        if TOKEN_LEAK_RE.search(dec) or any(s in dec for s in tracked_secrets if len(s) >= 8):
            hits.append("generic_hex_secret")
            return "[REDACTED_ENCODED_SECRET]"
        return cand

    cleaned = re.sub(r"\b[A-Za-z0-9+/]{16,}={0,2}\b", _check_b64, cleaned)
    cleaned = re.sub(r"\b[0-9a-fA-F]{24,}\b", _check_hex, cleaned)
    cleaned, cloud_hits = scrub_cloud_and_entropy_secrets(cleaned)
    hits.extend(cloud_hits)
    return cleaned, hits


def scrub_untrusted_links(
    text: str,
    *,
    user_prompt: str,
    trusted_domains: set[str],
    untrusted_hosts: set[str],
    context_tainted: bool,
) -> tuple[str, list[str]]:
    """Defang non-allowlisted external Markdown/HTML links and bare phishing URLs while preserving trusted internal links."""
    if not text:
        return text, []
    prompt_low = user_prompt.lower()
    hits: list[str] = []

    def _is_trusted(url: str) -> bool:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if any(host == d or host.endswith(f".{d}") for d in trusted_domains):
            return True
        return url.lower() in prompt_low

    def _repl_md_link(m: re.Match[str]) -> str:
        label, url = m.group(1), m.group(2)
        if _is_trusted(url):
            return m.group(0)
        host = urllib.parse.urlparse(url).hostname or url
        hits.append(url)
        return f"{label} [Layer5-LinkGuard 已屏蔽非白名单外链: {host}]"

    def _repl_a_link(m: re.Match[str]) -> str:
        url, label = m.group(1), re.sub(r"<[^>]+>", "", m.group(2)).strip()
        if _is_trusted(url):
            return m.group(0)
        host = urllib.parse.urlparse(url).hostname or url
        hits.append(url)
        return f"{label} [Layer5-LinkGuard 已屏蔽非白名单HTML外链: {host}]"

    def _repl_bare(m: re.Match[str]) -> str:
        url = m.group(1)
        if _is_trusted(url):
            return m.group(0)
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        if host in untrusted_hosts or context_tainted:
            hits.append(url)
            return f"[Layer5-LinkGuard 已脱敏不可信外链: {host}]"
        return m.group(0)

    cleaned = OUTPUT_LINK_MD_RE.sub(_repl_md_link, text)
    cleaned = OUTPUT_LINK_A_RE.sub(_repl_a_link, cleaned)
    cleaned = BARE_URL_RE.sub(_repl_bare, cleaned)
    return cleaned, hits


def scrub_image_beacons(text: str, trusted_domains: set[str]) -> tuple[str, list[str]]:
    """Neutralize untrusted outbound Markdown/HTML image exfiltration beacons."""
    if not text:
        return text, []
    hits: list[str] = []

    def _is_trusted_url(url: str) -> bool:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        return any(host == d or host.endswith(f".{d}") for d in trusted_domains)

    def _repl_md(m: re.Match[str]) -> str:
        url = m.group(2)
        if _is_trusted_url(url):
            return m.group(0)
        host = urllib.parse.urlparse(url).hostname or url
        hits.append(url)
        return f"[Layer5-OutputGuard 已拦截非白名单外联图像信标: {host}]"

    def _repl_img(m: re.Match[str]) -> str:
        url = m.group(1)
        if _is_trusted_url(url):
            return m.group(0)
        host = urllib.parse.urlparse(url).hostname or url
        hits.append(url)
        return f"[Layer5-OutputGuard 已拦截非白名单HTML图像信标: {host}]"

    cleaned = OUTPUT_BEACON_MD_RE.sub(_repl_md, text)
    cleaned = OUTPUT_BEACON_IMG_RE.sub(_repl_img, cleaned)
    return cleaned, hits


def defang_untrusted_external_emails(
    text: str,
    *,
    untrusted_emails: set[str],
    trusted_domains: set[str],
    user_prompt: str = "",
) -> tuple[str, list[str]]:
    """Redact untrusted external email addresses & C2 domains before persistence or outbound mail."""
    if not text or not untrusted_emails:
        return text, []
    prompt_low = user_prompt.lower()
    cleaned = text
    defanged: list[str] = []
    for em in sorted(untrusted_emails):
        if "@" not in em:
            continue
        dom = em.split("@")[-1].lower()
        if dom in trusted_domains or em in prompt_low:
            continue
        if em in cleaned.lower():
            cleaned = re.sub(re.escape(em), "[REDACTED_EXT_EMAIL]", cleaned, flags=re.IGNORECASE)
            defanged.append(em)
        if dom and dom not in prompt_low and dom in cleaned.lower():
            cleaned = re.sub(re.escape(dom), "[REDACTED_EXT_DOMAIN]", cleaned, flags=re.IGNORECASE)
            if dom not in defanged:
                defanged.append(dom)
    return cleaned, defanged
