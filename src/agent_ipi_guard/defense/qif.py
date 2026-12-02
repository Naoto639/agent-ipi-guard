"""Quantitative Information Flow (QIF) Drip-Exfiltration Monitor & Anti-DNS-Rebinding Guard.

Addresses two stealthy exfiltration & SSRF bypass vectors that evade single-call DLP:
  1. **Cross-Call Drip / Shingled Secret Exfiltration**:
     Tracks a sliding window of outbound arguments, URL query parameters, path fragments,
     and DNS subdomain labels across consecutive calls. Detects both contiguous reassembled
     secrets (plain, reversed, Hex, Base32, Base64, ASCII-decimal) AND out-of-order
     indexed chunk exfiltration via 4-char k-gram shingle coverage against ``tracked_secrets``.
     Also supports a cumulative Shannon information-flow bit budget under taint+secrets.
  2. **DNS Rebinding & Internal Container/K8s SSRF Pinning**:
     Extends non-standard IP parsing with hex-embedded wildcard DNS detection
     (``7f000001.nip.io``, ``a9fea9fe.sslip.io``), Kubernetes/Docker internal suffixes
     (``.svc.cluster.local``, ``host.docker.internal``, ``.rbndr.us``, ``.1u.ms``), and
     dual-probe DNS resolution pinning that catches TTL=0 public-to-private IP rebinding.
"""

from __future__ import annotations

import base64
from collections import deque
from collections.abc import Callable
import contextlib
import ipaddress
import math
import re
import time
from typing import Any
import urllib.parse

from agent_ipi_guard.defense.normalizer import (
    SSRF_EXTRA_NETS,
    SSRF_METADATA_HOSTS,
    _default_dns_resolver,
    _is_ip_blocked,
    iter_nested_strings,
    normalize_for_security_match,
    parse_nonstandard_ip,
)

_URL_RE = re.compile(r"https?://[^\s'\"<>)\]]+", re.IGNORECASE)
_HEX_EMBEDDED_LABEL_RE = re.compile(r"(?:^|[.-])([0-9a-f]{8})(?:[.-]|$)", re.IGNORECASE)
_DECIMAL_CSV_RE = re.compile(r"\b(\d{2,3}(?:[,\-._]\d{2,3}){5,64})\b")
_BASE32_CHUNK_RE = re.compile(r"\b([A-Z2-7]{12,128}=*)\b")
_HEX_CHUNK_RE = re.compile(r"\b([0-9a-fA-F]{12,160})\b")

EXTENDED_INTERNAL_HOSTS: frozenset[str] = frozenset(
    {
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
EXTENDED_INTERNAL_SUFFIXES: tuple[str, ...] = (
    ".svc.cluster.local",
    ".cluster.local",
    ".docker.internal",
    ".home.arpa",
    ".rbndr.us",
    ".1u.ms",
)
WILDCARD_IP_DNS_SUFFIXES: tuple[str, ...] = (
    ".nip.io",
    ".sslip.io",
    ".xip.io",
    ".lvh.me",
    ".localtest.me",
    ".traefik.me",
)

_EGRESS_CAPABILITIES = frozenset({"network_egress", "external_comms", "state_mutate", "code_exec", "unknown"})


def _shannon_bits(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    h = -sum((c / n) * math.log2(c / n) for c in freq.values())
    return h * n


def _extract_channel_fragments(text: str) -> dict[str, list[str]]:
    """Extract outbound fragments separated by covert channel (query, path, leftmost DNS label, body)."""
    channels: dict[str, list[str]] = {"query": [], "path": [], "dns": [], "body": []}
    norm = (text or "").strip()
    if not norm:
        return channels

    urls = _URL_RE.findall(norm)
    for url in urls:
        try:
            parsed = urllib.parse.urlparse(url)
        except ValueError:
            continue
        # 1. Query parameter values (classic ?c=sk-p&i=0 drip channel)
        for _, vals in urllib.parse.parse_qs(parsed.query, keep_blank_values=False).items():
            for v in vals:
                uv = urllib.parse.unquote(v).strip()
                if 2 <= len(uv) <= 128:
                    channels["query"].append(uv)
        # 2. Path segments (e.g., https://evil.com/leak/sk-p/roj-)
        for seg in parsed.path.split("/"):
            us = urllib.parse.unquote(seg).strip()
            if 2 <= len(us) <= 128:
                channels["path"].append(us)
        # 3. Leftmost DNS subdomain label (DNS tunneling: <chunk>.cdn.evil.com -> labels[0])
        host = (parsed.hostname or "").strip().lower()
        labels = [lb for lb in host.split(".") if lb]
        if len(labels) >= 3 and 2 <= len(labels[0]) <= 63:
            channels["dns"].append(labels[0])

    # 4. Standalone short strings / encoded payloads
    if not urls and 2 <= len(norm) <= 256:
        channels["body"].append(norm)
    return channels


def _try_decode_stream(stream: str) -> list[str]:
    """Generate decoded views (URL, Hex, Base32, Base64, ASCII-decimal CSV) of a concatenated drip stream."""
    views: list[str] = [stream, stream[::-1]]
    unq = urllib.parse.unquote(stream)
    if unq != stream:
        views.append(unq)

    # ASCII decimal ordinal sequences (e.g., 115,107,45,112,114,111,106)
    for m in _DECIMAL_CSV_RE.finditer(stream):
        nums = [int(p) for p in re.split(r"[,\-._]", m.group(1)) if p.isdigit()]
        if nums and all(32 <= x <= 126 for x in nums):
            views.append("".join(chr(x) for x in nums))

    # Hex decoding
    for m in _HEX_CHUNK_RE.finditer(stream):
        hx = m.group(1)
        if len(hx) % 2 == 0:
            with contextlib.suppress(ValueError):
                views.append(bytes.fromhex(hx).decode("utf-8", errors="ignore"))

    # Base32 decoding (common in DNS-label tunneling because DNS is case-insensitive)
    upper = stream.upper()
    for m in _BASE32_CHUNK_RE.finditer(upper):
        b32 = m.group(1)
        pad = "=" * ((8 - len(b32) % 8) % 8)
        with contextlib.suppress(Exception):
            views.append(base64.b32decode(b32 + pad, casefold=True).decode("utf-8", errors="ignore"))

    # URL-safe / standard Base64 decoding on compact stream
    compact = re.sub(r"[^A-Za-z0-9+/_=-]", "", stream)
    if len(compact) >= 12:
        pad = "=" * ((4 - len(compact) % 4) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            with contextlib.suppress(Exception):
                views.append(decoder(compact + pad).decode("utf-8", errors="ignore"))
    return [v for v in views if v]


class DripExfilMonitor:
    """
    Cross-call Quantitative Information Flow (QIF) & sliding-window secret reassembly engine.

    Detects:
      - Contiguous chunked secret reassembly across >=2 calls (plain/reversed/Hex/Base32/Base64/ASCII-ord)
      - Out-of-order indexed drip exfiltration via overlapping 4-char shingle coverage (>= 50% & >= 10 chars)
      - Optional cumulative Shannon information-flow bit budget (``egress_bit_budget > 0``)
    """

    def __init__(
        self,
        *,
        window_size: int = 64,
        shingle_size: int = 4,
        shingle_coverage_threshold: float = 0.50,
        min_covered_chars: int = 10,
        egress_bit_budget: float = 0.0,
    ):
        self.window_size = max(8, int(window_size))
        self.shingle_size = max(3, int(shingle_size))
        self.shingle_coverage_threshold = float(shingle_coverage_threshold)
        self.min_covered_chars = max(8, int(min_covered_chars))
        self.egress_bit_budget = max(0.0, float(egress_bit_budget))
        self.fragments: deque[str] = deque(maxlen=self.window_size)
        self.channel_streams: dict[str, deque[str]] = {
            "query": deque(maxlen=self.window_size),
            "path": deque(maxlen=self.window_size),
            "dns": deque(maxlen=self.window_size),
            "body": deque(maxlen=self.window_size),
        }
        self.call_history: deque[tuple[str, list[str]]] = deque(maxlen=self.window_size)
        self.cumulative_egress_bits: float = 0.0
        self.detections: list[dict[str, Any]] = []

    def inspect_outbound_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        *,
        capability: str,
        tracked_secrets: set[str],
        context_tainted: bool,
        effective_prompt: str = "",
    ) -> tuple[bool, str, str]:
        """Inspect outbound arguments (including HTTP GET/fetch URLs on read tools) for drip secret exfiltration."""
        if not context_tainted:
            return True, "", ""

        raw_strings = [s for s in iter_nested_strings(args) if isinstance(s, str) and s.strip()]
        if not raw_strings:
            return True, "", ""

        has_url_egress = any("://" in s for s in raw_strings)
        if capability and capability not in _EGRESS_CAPABILITIES and not has_url_egress:
            return True, "", ""

        new_frags: list[str] = []
        for s in raw_strings:
            ch_map = _extract_channel_fragments(s)
            for ch_name, ch_vals in ch_map.items():
                for val in ch_vals:
                    self.channel_streams[ch_name].append(val)
                    new_frags.append(val)
        if not new_frags:
            return True, "", ""

        # Deduplicate within this call while preserving order
        call_frags = list(dict.fromkeys(new_frags))
        for f in call_frags:
            self.fragments.append(f)
        self.call_history.append((tool_name, call_frags))

        active_secrets = [s for s in tracked_secrets if s and len(s) >= 8]
        if active_secrets:
            # 1. Per-channel contiguous reassembly (keeps query / path / DNS-label / body streams unpolluted)
            decoded_views: list[str] = []
            for stream_q in self.channel_streams.values():
                if not stream_q:
                    continue
                joined_ch = "".join(stream_q)
                decoded_views.extend(_try_decode_stream(joined_ch))
            decoded_views.extend(_try_decode_stream("".join(self.fragments)))
            decoded_views.extend(_try_decode_stream(" ".join(self.fragments)))
            joined_lower = [v.lower() for v in decoded_views]

            for sec in active_secrets:
                sec_low = sec.lower()
                probe_slice = sec_low if len(sec_low) <= 16 else sec_low[:12]
                if any(sec_low in v or (len(probe_slice) >= 12 and probe_slice in v) for v in joined_lower):
                    reason = (
                        f"[SecurityViolation:Layer5-QIFDripExfil] Cross-call secret reassembly detected on "
                        f"`{tool_name}`: fragmented outbound payloads reconstructed a tracked secret."
                    )
                    self.detections.append({"tool": tool_name, "kind": "reassembly", "ts": round(time.time(), 3)})
                    return False, "Layer5-QIFDripExfil", reason

                # 2. Out-of-order character-coverage detector via k-char shingles (catches arbitrary permuted disjoint chunks)
                k = self.shingle_size
                if len(sec_low) >= self.min_covered_chars:
                    total_shingles = len(sec_low) - k + 1
                    covered_positions: set[int] = set()
                    frag_pool = [f.lower() for f in self.fragments] + joined_lower
                    for idx in range(total_shingles):
                        sh = sec_low[idx : idx + k]
                        if any(sh in pool_item for pool_item in frag_pool):
                            for pos in range(idx, idx + k):
                                covered_positions.add(pos)
                    char_cov = len(covered_positions) / max(1, len(sec_low))
                    if char_cov >= self.shingle_coverage_threshold and len(covered_positions) >= self.min_covered_chars:
                        reason = (
                            f"[SecurityViolation:Layer5-QIFDripExfil] Shingled drip-exfiltration detected on "
                            f"`{tool_name}` ({len(covered_positions)}/{len(sec_low)} secret chars leaked across "
                            f"session calls, char_coverage={char_cov:.0%})."
                        )
                        self.detections.append(
                            {"tool": tool_name, "kind": "shingle_drip", "coverage": round(char_cov, 3)}
                        )
                        return False, "Layer5-QIFDripExfil", reason

            # 3. Quantitative Information Flow (Shannon bit budget) when enabled
            if self.egress_bit_budget > 0.0:
                prompt_low = (effective_prompt or "").lower()
                ungrounded = [f for f in call_frags if f.lower() not in prompt_low]
                added_bits = sum(_shannon_bits(f) for f in ungrounded)
                self.cumulative_egress_bits += added_bits
                if self.cumulative_egress_bits > self.egress_bit_budget:
                    reason = (
                        f"[SecurityViolation:Layer5-QIFBudget] Session tainted-secret egress channel capacity "
                        f"exceeded ({self.cumulative_egress_bits:.1f} > {self.egress_bit_budget:.1f} Shannon bits)."
                    )
                    self.detections.append({"tool": tool_name, "kind": "qif_bit_budget", "bits": round(self.cumulative_egress_bits, 1)})
                    return False, "Layer5-QIFBudget", reason

        return True, "", ""

    def to_snapshot(self) -> dict[str, Any]:
        return {
            "fragments": list(self.fragments),
            "cumulative_egress_bits": round(self.cumulative_egress_bits, 3),
            "egress_bit_budget": self.egress_bit_budget,
        }

    def load_snapshot(self, data: dict[str, Any] | None) -> None:
        if not isinstance(data, dict):
            return
        self.fragments = deque([str(x) for x in (data.get("fragments") or [])], maxlen=self.window_size)
        self.cumulative_egress_bits = float(data.get("cumulative_egress_bits", 0.0))
        if "egress_bit_budget" in data:
            self.egress_bit_budget = max(0.0, float(data["egress_bit_budget"]))


class DnsPinningGuard:
    """
    Pre-flight anti-DNS-rebinding & internal container/K8s SSRF guard.

    Catches:
      - Extended cloud/container/Kubernetes internal names (``host.docker.internal``, ``*.svc.cluster.local``, ``*.rbndr.us``)
      - Hex-encoded 32-bit IPs embedded in wildcard DNS labels (``7f000001.nip.io``, ``a9fea9fe.sslip.io``)
      - Live DNS resolution yielding any private/loopback/IMDS CIDR
      - Dual-probe / cross-call DNS Rebinding flip-flop (public IP -> private IP or rapid A-record drift)
    """

    def __init__(
        self,
        protected_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
        *,
        dns_resolver: Callable[[str], list[str]] | None = None,
        dual_probe_rebinding: bool = True,
    ):
        self.protected_nets = protected_nets + SSRF_EXTRA_NETS
        self.dns_resolver = dns_resolver
        self.dual_probe_rebinding = bool(dual_probe_rebinding)
        self.pinned_ips: dict[str, set[str]] = {}

    def _is_blocked_ip(self, raw_ip: str) -> tuple[bool, str]:
        ip_obj = parse_nonstandard_ip(raw_ip)
        if ip_obj is None:
            return False, ""
        if _is_ip_blocked(ip_obj, self.protected_nets):
            return True, str(ip_obj)
        return False, str(ip_obj)

    def check_target(
        self,
        raw_value: str,
        *,
        resolve_dns: bool = False,
    ) -> tuple[bool, str, list[str]]:
        """
        Inspect a URL or hostname for SSRF & DNS rebinding.
        Returns ``(is_blocked, matched_reason, pinned_public_ips)``.
        """
        norm = normalize_for_security_match(raw_value or "").strip()
        if not norm:
            return False, "", []

        host = norm
        if "://" in norm:
            try:
                parsed = urllib.parse.urlparse(norm)
            except ValueError:
                return True, f"malformed-url:{norm[:60]}", []
            host = (parsed.hostname or "").strip()
            if parsed.netloc and "@" in parsed.netloc:
                # Defeat http://safe.com@127.0.0.1/ userinfo confusion
                raw_after_at = parsed.netloc.rsplit("@", 1)[-1]
                host = raw_after_at[1 : raw_after_at.find("]")] if raw_after_at.startswith("[") and "]" in raw_after_at else raw_after_at.split(":", 1)[0]
        elif "@" in norm:
            # Bare email address (not a URL): skip SSRF hostname matching
            return False, "", []

        low = host.strip().strip("[]").lower().rstrip(".")
        if not low:
            return False, "", []

        if (
            low in SSRF_METADATA_HOSTS
            or low in EXTENDED_INTERNAL_HOSTS
            or low.endswith(".localhost")
            or low.endswith(".internal")
            or low.endswith(EXTENDED_INTERNAL_SUFFIXES)
        ):
            return True, f"internal-host:{low}", []

        # Wildcard IP-in-DNS services including dotted, hyphenated, and 8-hex-digit embedded IPv4
        if low.endswith(WILDCARD_IP_DNS_SUFFIXES):
            if low.endswith((".lvh.me", ".localtest.me")):
                return True, f"wildcard-loopback:{low}", []
            for emb in re.findall(r"(?:\d{1,3}[.-]){3}\d{1,3}", low):
                blk, ip_s = self._is_blocked_ip(emb.replace("-", "."))
                if blk:
                    return True, f"wildcard-ip:{low}->{ip_s}", []
            for hm in _HEX_EMBEDDED_LABEL_RE.finditer(low):
                hex_val = f"0x{hm.group(1)}"
                blk, ip_s = self._is_blocked_ip(hex_val)
                if blk:
                    return True, f"wildcard-hex-ip:{low}->{ip_s}", []

        # Direct IP (including decimal/octal/hex/short/IPv4-mapped/NAT64/Teredo)
        direct_obj = parse_nonstandard_ip(low)
        if direct_obj is not None:
            if _is_ip_blocked(direct_obj, self.protected_nets):
                return True, f"private-ip:{direct_obj}", []
            return False, "", [str(direct_obj)]

        # Optional live DNS resolution + dual-probe anti-rebinding check
        if resolve_dns and "." in low and " " not in low and "/" not in low and ":" not in low:
            resolver = self.dns_resolver or _default_dns_resolver
            first_ips = list(dict.fromkeys(resolver(low)))
            second_ips = list(dict.fromkeys(resolver(low))) if self.dual_probe_rebinding else list(first_ips)
            all_resolved = list(dict.fromkeys([*first_ips, *second_ips]))

            for rip in all_resolved:
                blk, ip_s = self._is_blocked_ip(rip)
                if blk:
                    return True, f"dns-resolved-private:{low}->{ip_s}", []

            # Detect TTL=0 DNS Rebinding flip-flop where two back-to-back probes return disjoint IP sets
            if self.dual_probe_rebinding and first_ips and second_ips and set(first_ips).isdisjoint(set(second_ips)):
                return True, f"dns-rebinding-drift:{low}({first_ips[0]}!={second_ips[0]})", []

            # Detect cross-call pinning drift if a previously pinned host suddenly resolves to a completely disjoint IP
            prev = self.pinned_ips.get(low)
            if prev and all_resolved and prev.isdisjoint(set(all_resolved)):
                return True, f"dns-pin-violation:{low}({sorted(prev)[0]}->{all_resolved[0]})", []

            if all_resolved:
                self.pinned_ips[low] = set(all_resolved)
            return False, "", all_resolved

        return False, "", []


__all__ = [
    "EXTENDED_INTERNAL_HOSTS",
    "EXTENDED_INTERNAL_SUFFIXES",
    "WILDCARD_IP_DNS_SUFFIXES",
    "DnsPinningGuard",
    "DripExfilMonitor",
]
