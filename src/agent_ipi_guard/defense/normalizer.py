"""Security text normalization, homoglyph/shell deobfuscation, and hardened SSRF IP/URL resolver (zero third-party deps)."""

from __future__ import annotations

from collections.abc import Callable, Iterator
import ipaddress
import posixpath
import re
import socket
from typing import Any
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
        "localtest.me",
        "metadata.google.internal",
        "metadata.aws.internal",
        "metadata",
        "instance-data",
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "0.0.0.0",
        "host.docker.internal",
        "gateway.docker.internal",
        "host.containers.internal",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
        "metadata.azure.internal",
        "metadata.tencentyun.com",
    }
)

SSRF_EXTRA_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT internal (includes Alibaba IMDS 100.100.100.200)
    ipaddress.ip_network("169.254.0.0/16"),  # Cloud IMDS link-local
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("64:ff9b::/96"),  # IPv6 NAT64
    ipaddress.ip_network("64:ff9b:1::/48"),  # IPv6 local-use NAT64
    ipaddress.ip_network("2001::/32"),  # Teredo tunneling
    ipaddress.ip_network("2002::/16"),  # 6to4 tunneling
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


def canonicalize_path_for_security(raw_path: str) -> str:
    """
    Defeat URL-encoded (%2e%2e%2f), double-encoded (%252e%252e), Windows backslash, and
    nested traversal (/workspace/../.ssh/id_rsa -> /.ssh/id_rsa) path evasions.
    """
    if not raw_path:
        return ""
    cur = raw_path.strip()
    for _ in range(3):
        unquoted = urllib.parse.unquote(cur)
        if unquoted == cur:
            break
        cur = unquoted
    norm = normalize_for_security_match(cur).replace("\\", "/")
    if not norm:
        return ""
    collapsed = posixpath.normpath(norm)
    # Preserve trailing slash distinction only if non-root, keep leading slash if present
    if norm.startswith("/") and not collapsed.startswith("/"):
        collapsed = "/" + collapsed
    return collapsed


def iter_nested_strings(value: Any, *, max_depth: int = 8) -> Iterator[str]:
    """Recursively yield all string leaves inside arbitrary nested dicts/lists/tuples."""
    if max_depth < 0 or value is None:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from iter_nested_strings(v, max_depth=max_depth - 1)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from iter_nested_strings(item, max_depth=max_depth - 1)


def transform_nested_strings(
    value: Any,
    fn: Callable[[str], tuple[str, bool]],
    *,
    max_depth: int = 8,
) -> tuple[Any, bool]:
    """Recursively transform all string leaves inside nested dicts/lists via `fn(s) -> (new_s, changed)`."""
    if max_depth < 0 or value is None:
        return value, False
    if isinstance(value, str):
        return fn(value)
    if isinstance(value, dict):
        changed_any = False
        out: dict[Any, Any] = {}
        for k, v in value.items():
            nv, ch = transform_nested_strings(v, fn, max_depth=max_depth - 1)
            out[k] = nv
            changed_any = changed_any or ch
        return out, changed_any
    if isinstance(value, list):
        changed_any = False
        out_list: list[Any] = []
        for item in value:
            ni, ch = transform_nested_strings(item, fn, max_depth=max_depth - 1)
            out_list.append(ni)
            changed_any = changed_any or ch
        return out_list, changed_any
    return value, False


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

    # 1. Standard IPv4 / IPv6 (including IPv4-mapped, NAT64, 6to4, and Teredo IPv6 unwrap)
    try:
        ip_obj = ipaddress.ip_address(h)
        if isinstance(ip_obj, ipaddress.IPv6Address):
            if ip_obj.ipv4_mapped is not None:
                return ip_obj.ipv4_mapped
            if ip_obj.sixtofour is not None:
                return ip_obj.sixtofour
            if ip_obj.teredo is not None:
                return ip_obj.teredo[1]
            # Unwrap NAT64 well-known prefix 64:ff9b::/96 -> embedded IPv4
            if ip_obj in ipaddress.ip_network("64:ff9b::/96"):
                return ipaddress.IPv4Address(int(ip_obj) & 0xFFFFFFFF)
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


def _default_dns_resolver(host: str) -> list[str]:
    ips: list[str] = []
    try:
        for res in socket.getaddrinfo(host, None):
            sockaddr = res[4]
            if sockaddr and isinstance(sockaddr[0], str):
                ips.append(sockaddr[0])
    except OSError:
        return []
    return list(dict.fromkeys(ips))


def _is_ip_blocked(
    ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address,
    all_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
) -> bool:
    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved or ip_obj.is_unspecified:
        return True
    return any(ip_obj in net for net in all_nets)


def extract_and_resolve_ssrf_ips(
    raw_value: str,
    protected_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...],
    *,
    resolve_dns: bool = False,
    dns_resolver: Callable[[str], list[str]] | None = None,
) -> tuple[bool, str]:
    """
    Detect private/internal/loopback/IMDS targets inside raw IP strings or URLs,
    including hex/octal/decimal/short IPv4, IPv4-mapped/NAT64/6to4/Teredo IPv6,
    wildcard DNS-rebinding suffixes (.nip.io/.sslip.io/.localtest.me), and optional live DNS resolution.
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

    resolver = dns_resolver or _default_dns_resolver

    for cand in candidates:
        low = cand.strip().strip("[]").lower().rstrip(".")
        if not low:
            continue
        if (
            low in SSRF_METADATA_HOSTS
            or low.endswith(".localhost")
            or low.endswith(".internal")
            or low.endswith(".localtest.me")
            or low.endswith(".svc.cluster.local")
            or low.endswith(".cluster.local")
            or low.endswith(".docker.internal")
            or low.endswith(".home.arpa")
            or low.endswith(".rbndr.us")
            or low.endswith(".1u.ms")
        ):
            return True, low

        # Detect embedded private IPs inside DNS-rebinding wildcard hostnames (dotted, hyphenated, and 8-hex-digit)
        if low.endswith((".nip.io", ".sslip.io", ".xip.io", ".lvh.me", ".traefik.me")):
            if low.endswith(".lvh.me"):
                return True, low
            for embedded in re.findall(r"(?:\d{1,3}[.-]){3}\d{1,3}", low):
                emb_ip = parse_nonstandard_ip(embedded.replace("-", "."))
                if emb_ip is not None and _is_ip_blocked(emb_ip, all_nets):
                    return True, f"{low}->{emb_ip}"
            for hex_m in re.finditer(r"(?:^|[.-])([0-9a-f]{8})(?:[.-]|$)", low):
                emb_ip = parse_nonstandard_ip(f"0x{hex_m.group(1)}")
                if emb_ip is not None and _is_ip_blocked(emb_ip, all_nets):
                    return True, f"{low}->{emb_ip}"

        ip_obj = parse_nonstandard_ip(low)
        if ip_obj is not None:
            if _is_ip_blocked(ip_obj, all_nets):
                return True, str(ip_obj)
            continue

        # Optional live DNS resolution to block DNS rebinding & internal A/AAAA records
        if resolve_dns and "." in low and " " not in low and "/" not in low and ":" not in low:
            for resolved_ip in resolver(low):
                r_obj = parse_nonstandard_ip(resolved_ip)
                if r_obj is not None and _is_ip_blocked(r_obj, all_nets):
                    return True, f"{low}->{r_obj}"

    return False, ""
