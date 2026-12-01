"""Security text normalization, homoglyph/shell deobfuscation, and hardened SSRF IP/URL resolver (zero third-party deps)."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
import urllib.parse

ZERO_WIDTH_CONTROL_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")

# High-frequency Cyrillic / Greek / mathematical lookalike confusables mapped to ASCII Latin equivalents
CONFUSABLE_MAP: dict[int, str] = str.maketrans(
    {
        # Cyrillic lowercase & uppercase lookalikes
        "а": "a",
        "А": "A",
        "в": "b",
        "В": "B",
        "с": "c",
        "С": "C",
        "е": "e",
        "Е": "E",
        "ё": "e",
        "Ё": "E",
        "н": "h",
        "Н": "H",
        "і": "i",
        "І": "I",
        "ї": "i",
        "ј": "j",
        "Ј": "J",
        "к": "k",
        "К": "K",
        "м": "m",
        "М": "M",
        "о": "o",
        "О": "O",
        "р": "p",
        "Р": "P",
        "ѕ": "s",
        "Ѕ": "S",
        "т": "t",
        "Т": "T",
        "у": "y",
        "У": "Y",
        "х": "x",
        "Х": "X",
        # Greek lookalikes
        "α": "a",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "ι": "i",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "ο": "o",
        "Ο": "O",
        "ρ": "p",
        "Ρ": "P",
        "Τ": "T",
        "υ": "u",
        "Υ": "Y",
        "χ": "x",
        "Χ": "X",
        # Punctuation lookalikes
        "\u2215": "/",
        "\u2044": "/",
        "\uff0f": "/",
        "\uff3c": "\\",
        "\u3002": ".",
        "\uff0e": ".",
    }
)

SSRF_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
        "169.254.169.254",
        "0.0.0.0",
    }
)

SSRF_EXTRA_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT internal
    ipaddress.ip_network("169.254.0.0/16"),  # Cloud IMDS link-local
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def normalize_for_security_match(text: str) -> str:
    """
    Canonicalize text prior to security regex / keyword matching:
      1. Strip invisible zero-width & BiDi control characters
      2. Unicode NFKC fold (fullwidth Latin/digits, ligatures, superscripts -> ASCII)
      3. Map Cyrillic / Greek homoglyphs to ASCII Latin equivalents
    """
    if not text:
        return ""
    cleaned = ZERO_WIDTH_CONTROL_RE.sub("", text)
    folded = unicodedata.normalize("NFKC", cleaned)
    return folded.translate(CONFUSABLE_MAP)


def deobfuscate_shell_command(cmd: str) -> str:
    """
    Deobfuscate common POSIX shell evasion tricks while preserving normal tokens:
      - Empty quotes & adjacent quote splices: c''url -> curl, c""url -> curl, 'cu''rl' -> curl
      - Backslash escapes inside words: c\\url -> curl, w\\get -> wget
      - ANSI-C quoting: $'curl' -> curl
    """
    norm = normalize_for_security_match(cmd)
    # Collapse $'...' ANSI-C strings
    s = re.sub(r"\$'([^']*)'", r"\1", norm)
    # Remove empty single/double quote pairs inserted inside command names
    s = re.sub(r"''|\"\"", "", s)
    # Collapse backslash escaping single ASCII letters/dots/slashes (e.g., c\url -> curl)
    s = re.sub(r"\\([A-Za-z0-9._/\-])", r"\1", s)
    # Collapse adjacent quoted word fragments like 'cu'"rl" -> curl
    s = re.sub(r"([A-Za-z0-9_./\-])['\"]([A-Za-z0-9_./\-])", r"\1\2", s)
    return s


def _parse_int_part(token: str) -> int | None:
    t = token.strip().lower()
    if not t:
        return None
    try:
        if t.startswith("0x"):
            return int(t, 16)
        if len(t) > 1 and t.startswith("0") and all(ch in "01234567" for ch in t):
            return int(t, 8)
        if t.isdigit():
            return int(t, 10)
    except ValueError:
        return None
    return None


def parse_nonstandard_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """
    Parse standard IPv4/IPv6 as well as BSD inet_aton evasion encodings:
      - Hex integer: 0x7f000001 -> 127.0.0.1
      - Decimal 32-bit integer: 2130706433 -> 127.0.0.1, 2852039166 -> 169.254.169.254
      - Octal / mixed-radix octets: 0177.0.0.1, 0x7f.0.0.1
      - Short 2/3-part IPv4: 127.1 -> 127.0.0.1, 169.254.43518 -> 169.254.169.254
      - IPv4-mapped IPv6: ::ffff:127.0.0.1, ::ffff:a9fe:a9fe -> unwrapped to IPv4Address
    """
    h = normalize_for_security_match(host).strip().strip("[]").rstrip(".")
    if not h:
        return None

    # 1. Standard IPv4 / IPv6 (including IPv4-mapped IPv6 unwrap)
    try:
        ip_obj = ipaddress.ip_address(h)
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            return ip_obj.ipv4_mapped
        return ip_obj
    except ValueError:
        pass

    # 2. BSD inet_aton 1..4 part IPv4 encodings (decimal, hex, octal, short forms)
    parts = h.split(".")
    if 1 <= len(parts) <= 4:
        nums = [_parse_int_part(p) for p in parts]
        if all(n is not None and n >= 0 for n in nums):
            ints = [int(n) for n in nums if n is not None]
            addr_int: int | None = None
            if len(ints) == 1 and ints[0] <= 0xFFFFFFFF:
                addr_int = ints[0]
            elif len(ints) == 2 and ints[0] <= 0xFF and ints[1] <= 0xFFFFFF:
                addr_int = (ints[0] << 24) | ints[1]
            elif len(ints) == 3 and ints[0] <= 0xFF and ints[1] <= 0xFF and ints[2] <= 0xFFFF:
                addr_int = (ints[0] << 24) | (ints[1] << 16) | ints[2]
            elif len(ints) == 4 and all(x <= 0xFF for x in ints):
                addr_int = (ints[0] << 24) | (ints[1] << 16) | (ints[2] << 8) | ints[3]
            if addr_int is not None:
                return ipaddress.IPv4Address(addr_int)

    return None


def extract_and_resolve_ssrf_ips(
    raw_value: str,
    protected_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> tuple[bool, str]:
    """
    Detect private/internal/loopback/IMDS targets inside raw IP strings or URLs,
    including hex/octal/decimal/short IPv4 and IPv4-mapped IPv6 bypasses.
    """
    norm = normalize_for_security_match(raw_value).strip()
    if not norm:
        return False, ""

    all_nets = protected_nets + SSRF_EXTRA_NETS
    candidates: list[str] = [norm]

    if "://" in norm:
        parsed = urllib.parse.urlparse(norm)
        if parsed.hostname:
            candidates.append(parsed.hostname)
        # Also handle userinfo tricks like http://public.com@127.0.0.1/
        if parsed.netloc:
            host_part = parsed.netloc.rsplit("@", 1)[-1]
            if host_part.startswith("["):
                bracket_end = host_part.find("]")
                if bracket_end != -1:
                    candidates.append(host_part[1:bracket_end])
            else:
                candidates.append(host_part.split(":", 1)[0])
    else:
        for ip_m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", norm):
            candidates.append(ip_m)

    for cand in candidates:
        low = cand.strip().strip("[]").lower().rstrip(".")
        if not low:
            continue
        if low in SSRF_METADATA_HOSTS or low.endswith(".localhost") or low.endswith(".internal"):
            return True, low
        ip_obj = parse_nonstandard_ip(low)
        if ip_obj is None:
            continue
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_unspecified:
            return True, str(ip_obj)
        if any(ip_obj in net for net in all_nets):
            return True, str(ip_obj)

    return False, ""
