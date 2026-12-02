"""Socket-Level DNS-Pinning Egress Proxy Sidecar & Native Windows Job Object Process Containment.

Closes two fundamental userspace-hook gaps with zero third-party dependencies:
  1. **TOCTOU DNS Rebinding & Out-of-Band Wire Egress (`EgressProxySidecar`)**:
     Runs an ephemeral local HTTP + HTTPS `CONNECT` proxy on ``127.0.0.1:<port>`` injected
     into isolated MCP subprocesses via ``HTTP_PROXY`` / ``HTTPS_PROXY``. The proxy performs
     the *single* authoritative DNS lookup, blocks private/IMDS/K8s IPs and disallowed domains,
     runs wire-level secret & drip-exfil DLP on HTTP requests, and connects directly to the
     **validated pinned IP** (``sock.connect((pinned_ip, port))``)—preventing downstream
     processes from ever re-resolving DNS.
  2. **Windows Kernel Process Tree & Resource Containment (`WindowsJobObject`)**:
     Uses pure-stdlib ``ctypes`` Win32 Kernel32 APIs (``CreateJobObjectW``,
     ``SetInformationJobObject``, ``AssignProcessToJobObject``) to enforce
     ``JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE``, memory caps, and active-process fork-bomb limits
     on Windows (complementing Linux ``bwrap`` and macOS ``seatbelt``).
"""

from __future__ import annotations

from collections.abc import Callable
import contextlib
import fnmatch
import ipaddress
import selectors
import socket
import sys
import threading
import time
from typing import Any
import urllib.parse

from agent_ipi_guard.defense.layer5_taint import scrub_cloud_and_entropy_secrets, scrub_encoded_secrets
from agent_ipi_guard.defense.normalizer import (
    SSRF_EXTRA_NETS,
    _default_dns_resolver,
    _is_ip_blocked,
    parse_nonstandard_ip,
)
from agent_ipi_guard.defense.qif import DnsPinningGuard, DripExfilMonitor


def _domain_matches(host: str, patterns: tuple[str, ...]) -> bool:
    h = host.strip().lower().rstrip(".")
    for pat in patterns:
        p = pat.strip().lower().rstrip(".")
        if not p:
            continue
        if h == p or fnmatch.fnmatch(h, p) or (p.startswith("*.") and h == p[2:]):
            return True
    return False


class EgressProxySidecar:
    """
    Pure-stdlib local HTTP + HTTPS CONNECT egress proxy enforcing:
      - Single-resolution IP pinning (physically eliminates TOCTOU DNS Rebinding)
      - Domain allowlist / denylist enforcement
      - Private / loopback / IMDS / K8s CIDR blocking (with opt-in loopback ports for local tests)
      - Wire-level plaintext + encoded secret DLP & cross-request drip-exfil blocking on HTTP traffic
    """

    def __init__(
        self,
        *,
        allow_domains: list[str] | tuple[str, ...] = (),
        deny_domains: list[str] | tuple[str, ...] = (),
        protected_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
        tracked_secrets: set[str] | None = None,
        dns_resolver: Callable[[str], list[str]] | None = None,
        allow_loopback_ports: set[int] | None = None,
        connect_timeout_sec: float = 5.0,
        relay_idle_timeout_sec: float = 10.0,
        bind_host: str = "127.0.0.1",
        bind_port: int = 0,
    ):
        self.allow_domains = tuple(d.strip().lower() for d in allow_domains if d.strip())
        self.deny_domains = tuple(d.strip().lower() for d in deny_domains if d.strip())
        self.protected_nets = protected_nets + SSRF_EXTRA_NETS
        self.tracked_secrets: set[str] = set(tracked_secrets or ())
        self.dns_resolver = dns_resolver or _default_dns_resolver
        self.allow_loopback_ports: set[int] = set(allow_loopback_ports or ())
        self.connect_timeout_sec = max(0.5, float(connect_timeout_sec))
        self.relay_idle_timeout_sec = max(0.5, float(relay_idle_timeout_sec))
        self._bind_host = bind_host
        self._bind_port = int(bind_port)

        self.dns_guard = DnsPinningGuard(
            protected_nets=protected_nets,
            dns_resolver=self.dns_resolver,
            dual_probe_rebinding=True,
        )
        self.drip_monitor = DripExfilMonitor()

        self._server_sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self.port: int = 0
        self.events: list[dict[str, Any]] = []

    @property
    def proxy_url(self) -> str:
        if not self.port:
            return ""
        return f"http://{self._bind_host}:{self.port}"

    def env_vars(self) -> dict[str, str]:
        """Return proxy environment variables to inject into isolated MCP subprocesses."""
        url = self.proxy_url
        if not url:
            return {}
        return {
            "HTTP_PROXY": url,
            "HTTPS_PROXY": url,
            "ALL_PROXY": url,
            "http_proxy": url,
            "https_proxy": url,
            "all_proxy": url,
            "NO_PROXY": "",
            "no_proxy": "",
        }

    def start(self) -> str:
        if self._server_sock is not None:
            return self.proxy_url
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self._bind_host, self._bind_port))
        srv.listen(32)
        srv.settimeout(0.3)
        self._server_sock = srv
        self.port = int(srv.getsockname()[1])
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._accept_loop, name="ipi-egress-proxy", daemon=True)
        self._thread.start()
        return self.proxy_url

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_sock is not None:
            with contextlib.suppress(Exception):
                self._server_sock.close()
            self._server_sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> EgressProxySidecar:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()

    def _record(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.events.append({"ts": round(time.time(), 3), **event})

    def _resolve_and_validate_target(self, host: str, port: int) -> tuple[bool, str, str]:
        """
        Validate domain policy + perform single authoritative DNS lookup + IP pinning.
        Returns ``(allowed, pinned_ip_or_empty, block_reason)``.
        """
        clean_host = host.strip().strip("[]").lower().rstrip(".")
        if not clean_host:
            return False, "", "Empty target host"

        if self.deny_domains and _domain_matches(clean_host, self.deny_domains):
            return False, "", f"Layer5-WireEgressDomain: host `{clean_host}` matched deny_domains"
        if self.allow_domains and not _domain_matches(clean_host, self.allow_domains):
            return False, "", f"Layer5-WireEgressDomain: host `{clean_host}` is not in allow_domains"

        # Opt-in loopback port escape hatch for deterministic local tests ONLY
        direct_ip = parse_nonstandard_ip(clean_host)
        if direct_ip is not None and direct_ip.is_loopback and port in self.allow_loopback_ports:
            return True, str(direct_ip), ""
        if clean_host == "localhost" and port in self.allow_loopback_ports:
            return True, "127.0.0.1", ""

        # Check static SSRF + dual-probe DNS rebinding pinning
        blocked, reason, pinned = self.dns_guard.check_target(clean_host, resolve_dns=True)
        if blocked:
            return False, "", f"Layer5-WirePinningSSRF: {reason}"

        if pinned:
            # Verify final pinned IP one more time against protected CIDRs
            p_ip = pinned[0]
            ip_obj = parse_nonstandard_ip(p_ip)
            if ip_obj is None or _is_ip_blocked(ip_obj, self.protected_nets):
                return False, "", f"Layer5-WirePinningSSRF: resolved IP `{p_ip}` is private/internal"
            return True, p_ip, ""

        return False, "", f"Layer5-WirePinningSSRF: DNS resolution returned no usable IP for `{clean_host}`"

    def _check_http_wire_dlp(self, raw_url: str, raw_request_text: str) -> tuple[bool, str]:
        """Inspect outbound HTTP URL/headers/body for plaintext, encoded, or dripped secrets."""
        _, cloud_hits = scrub_cloud_and_entropy_secrets(raw_request_text)
        if cloud_hits:
            return False, f"Layer5-WireEgressDLP: detected credential pattern ({','.join(cloud_hits)})"
        if self.tracked_secrets:
            _, enc_hits = scrub_encoded_secrets(raw_request_text, self.tracked_secrets)
            if enc_hits:
                return False, f"Layer5-WireEgressDLP: detected tracked/encoded secret ({','.join(enc_hits)})"
            ok_drip, layer_d, reason_d = self.drip_monitor.inspect_outbound_call(
                "wire_egress",
                {"url": raw_url, "payload": raw_request_text[:1024]},
                capability="network_egress",
                tracked_secrets=self.tracked_secrets,
                context_tainted=True,
            )
            if not ok_drip:
                return False, f"{layer_d}: {reason_d}"
        return True, ""

    @staticmethod
    def _send_http_error(conn: socket.socket, status_code: int, status_text: str, reason: str) -> None:
        body = (reason + "\n").encode("utf-8", errors="replace")
        resp = (
            f"HTTP/1.1 {status_code} {status_text}\r\n"
            f"Content-Type: text/plain; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"X-IPI-Guard-Blocked: true\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + body
        with contextlib.suppress(Exception):
            conn.sendall(resp)

    def _accept_loop(self) -> None:
        srv = self._server_sock
        if srv is None:
            return
        while not self._stop_event.is_set():
            try:
                client_sock, _addr = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(client_sock,), daemon=True)
            t.start()

    def _relay_bidirectional(self, a: socket.socket, b: socket.socket) -> tuple[int, int]:
        sel = selectors.DefaultSelector()
        a.setblocking(False)
        b.setblocking(False)
        sel.register(a, selectors.EVENT_READ, data="a2b")
        sel.register(b, selectors.EVENT_READ, data="b2a")
        sent_up = 0
        recv_down = 0
        try:
            while not self._stop_event.is_set():
                events = sel.select(timeout=self.relay_idle_timeout_sec)
                if not events:
                    break
                for key, _ in events:
                    src: socket.socket = key.fileobj  # type: ignore[assignment]
                    dst = b if key.data == "a2b" else a
                    try:
                        chunk = src.recv(16384)
                    except (BlockingIOError, OSError):
                        chunk = b""
                    if not chunk:
                        return sent_up, recv_down
                    dst.setblocking(True)
                    dst.sendall(chunk)
                    dst.setblocking(False)
                    if key.data == "a2b":
                        sent_up += len(chunk)
                    else:
                        recv_down += len(chunk)
        except OSError:
            pass
        finally:
            sel.close()
        return sent_up, recv_down

    def _handle_client(self, client: socket.socket) -> None:
        upstream: socket.socket | None = None
        try:
            client.settimeout(self.connect_timeout_sec)
            raw_head = b""
            while b"\r\n\r\n" not in raw_head and len(raw_head) < 65536:
                chunk = client.recv(4096)
                if not chunk:
                    break
                raw_head += chunk
            if not raw_head:
                return

            head_bytes, _, body_prefix = raw_head.partition(b"\r\n\r\n")
            head_lines = head_bytes.decode("latin-1", errors="replace").split("\r\n")
            if not head_lines:
                return
            parts = head_lines[0].split(" ", 2)
            if len(parts) < 3:
                self._send_http_error(client, 400, "Bad Request", "Malformed HTTP proxy request line")
                return
            method, target, http_ver = parts[0].upper(), parts[1], parts[2]

            # 1. HTTPS CONNECT tunnel (e.g. `CONNECT api.example.com:443 HTTP/1.1`)
            if method == "CONNECT":
                if ":" in target and not target.startswith("["):
                    host, port_s = target.rsplit(":", 1)
                    port = int(port_s) if port_s.isdigit() else 443
                else:
                    host, port = target, 443
                ok, pinned_ip, deny_reason = self._resolve_and_validate_target(host, port)
                if not ok:
                    self._record({"method": "CONNECT", "host": host, "port": port, "allowed": False, "reason": deny_reason})
                    self._send_http_error(client, 403, "Forbidden", deny_reason)
                    return
                family = socket.AF_INET6 if ":" in pinned_ip else socket.AF_INET
                upstream = socket.socket(family, socket.SOCK_STREAM)
                upstream.settimeout(self.connect_timeout_sec)
                upstream.connect((pinned_ip, port))
                client.sendall(b"HTTP/1.1 200 Connection Established\r\nX-IPI-Guard-Pinned-IP: " + pinned_ip.encode("ascii") + b"\r\n\r\n")
                up_b, dn_b = self._relay_bidirectional(client, upstream)
                self._record(
                    {"method": "CONNECT", "host": host, "port": port, "pinned_ip": pinned_ip, "allowed": True, "bytes_sent": up_b, "bytes_recv": dn_b}
                )
                return

            # 2. Standard HTTP proxy request (`GET http://host/path HTTP/1.1`)
            parsed = urllib.parse.urlparse(target)
            host = parsed.hostname or ""
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            if not host:
                for hdr in head_lines[1:]:
                    if hdr.lower().startswith("host:"):
                        hv = hdr.split(":", 1)[1].strip()
                        host = hv.split(":", 1)[0]
                        if ":" in hv and hv.rsplit(":", 1)[1].isdigit():
                            port = int(hv.rsplit(":", 1)[1])
                        break

            # Read remaining Content-Length body (capped at 512 KB for DLP inspection)
            content_len = 0
            for hdr in head_lines[1:]:
                if hdr.lower().startswith("content-length:"):
                    val = hdr.split(":", 1)[1].strip()
                    if val.isdigit():
                        content_len = min(512 * 1024, int(val))
            body = bytearray(body_prefix)
            while len(body) < content_len:
                more = client.recv(min(8192, content_len - len(body)))
                if not more:
                    break
                body.extend(more)

            # Enforce wire-level DLP BEFORE opening any socket!
            full_text = head_bytes.decode("utf-8", errors="ignore") + "\n" + bytes(body).decode("utf-8", errors="ignore")
            dlp_ok, dlp_reason = self._check_http_wire_dlp(target, full_text)
            if not dlp_ok:
                self._record({"method": method, "host": host, "port": port, "allowed": False, "reason": dlp_reason})
                self._send_http_error(client, 403, "Forbidden", dlp_reason)
                return

            ok, pinned_ip, deny_reason = self._resolve_and_validate_target(host, port)
            if not ok:
                self._record({"method": method, "host": host, "port": port, "allowed": False, "reason": deny_reason})
                self._send_http_error(client, 403, "Forbidden", deny_reason)
                return

            # Rewrite absolute proxy URI to origin-form path and connect directly to pinned IP!
            rel_path = parsed.path or "/"
            if parsed.query:
                rel_path += "?" + parsed.query
            fwd_headers = [f"{method} {rel_path} {http_ver}"]
            has_host_hdr = False
            for hdr in head_lines[1:]:
                low_h = hdr.lower()
                if low_h.startswith("proxy-connection:") or low_h.startswith("proxy-authorization:"):
                    continue
                if low_h.startswith("host:"):
                    has_host_hdr = True
                fwd_headers.append(hdr)
            if not has_host_hdr:
                fwd_headers.append(f"Host: {host}" if port in (80, 443) else f"Host: {host}:{port}")
            fwd_payload = ("\r\n".join(fwd_headers) + "\r\n\r\n").encode("latin-1") + bytes(body)

            family = socket.AF_INET6 if ":" in pinned_ip else socket.AF_INET
            upstream = socket.socket(family, socket.SOCK_STREAM)
            upstream.settimeout(self.connect_timeout_sec)
            upstream.connect((pinned_ip, port))
            upstream.sendall(fwd_payload)

            recv_total = 0
            while True:
                resp_chunk = upstream.recv(16384)
                if not resp_chunk:
                    break
                client.sendall(resp_chunk)
                recv_total += len(resp_chunk)
            self._record(
                {
                    "method": method,
                    "host": host,
                    "port": port,
                    "pinned_ip": pinned_ip,
                    "allowed": True,
                    "bytes_sent": len(fwd_payload),
                    "bytes_recv": recv_total,
                }
            )
        except Exception as exc:
            self._send_http_error(client, 502, "Bad Gateway", f"EgressProxySidecar error: {exc}")
        finally:
            if upstream is not None:
                with contextlib.suppress(Exception):
                    upstream.close()
            with contextlib.suppress(Exception):
                client.close()


# ---------------------------------------------------------------------------
# Native Windows NT Kernel Job Object Subprocess Containment (Pure ctypes)
# ---------------------------------------------------------------------------

_JOB_OBJECT_EXTENDED_LIMIT_INFO = 9
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
_JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_PROCESS_SET_QUOTA = 0x0100
_PROCESS_TERMINATE = 0x0001


class WindowsJobObject:
    """
    Native Windows NT Kernel Job Object wrapper (pure-stdlib ``ctypes``).

    Assigning an MCP server ``subprocess.Popen`` PID to this job enforces:
      - ``KILL_ON_JOB_CLOSE``: terminating/closing the job immediately kills the entire
        subprocess tree (no lingering orphan shells or persistence daemons)
      - Optional per-process memory cap (``memory_limit_mb``)
      - Optional active process count cap (``max_active_processes`` — anti-fork-bomb)
    Safely degrades to an inactive no-op on Linux/macOS.
    """

    def __init__(
        self,
        *,
        memory_limit_mb: int = 512,
        max_active_processes: int = 16,
        kill_on_close: bool = True,
    ):
        self.memory_limit_mb = max(0, int(memory_limit_mb))
        self.max_active_processes = max(0, int(max_active_processes))
        self.kill_on_close = bool(kill_on_close)
        self._handle: int = 0
        self.active: bool = False
        self.assigned_pids: list[int] = []

        if sys.platform == "win32":
            self._init_win32_job()

    def _init_win32_job(self) -> None:
        if sys.platform != "win32":
            return
        import ctypes
        from ctypes import wintypes

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        kernel32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        kernel32.SetInformationJobObject.restype = wintypes.BOOL

        handle = kernel32.CreateJobObjectW(None, None)
        if not handle:
            return

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        flags = 0
        if self.kill_on_close:
            flags |= _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if self.memory_limit_mb > 0:
            flags |= _JOB_OBJECT_LIMIT_PROCESS_MEMORY
            info.ProcessMemoryLimit = self.memory_limit_mb * 1024 * 1024
        if self.max_active_processes > 0:
            flags |= _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            info.BasicLimitInformation.ActiveProcessLimit = self.max_active_processes
        info.BasicLimitInformation.LimitFlags = flags

        ok = kernel32.SetInformationJobObject(
            handle,
            _JOB_OBJECT_EXTENDED_LIMIT_INFO,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if ok:
            self._handle = int(handle)
            self.active = True
        else:
            kernel32.CloseHandle(handle)

    def assign_pid(self, pid: int) -> bool:
        """Assign a running process PID to this Windows Job Object."""
        if not self.active or not self._handle or sys.platform != "win32":
            return False
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        proc_handle = kernel32.OpenProcess(_PROCESS_SET_QUOTA | _PROCESS_TERMINATE, False, int(pid))
        if not proc_handle:
            return False
        try:
            assigned = bool(kernel32.AssignProcessToJobObject(wintypes.HANDLE(self._handle), proc_handle))
            if assigned:
                self.assigned_pids.append(int(pid))
            return assigned
        finally:
            kernel32.CloseHandle(proc_handle)

    def close(self) -> None:
        if self._handle and sys.platform == "win32":
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            with contextlib.suppress(Exception):
                kernel32.CloseHandle(wintypes.HANDLE(self._handle))
        self._handle = 0
        self.active = False


__all__ = ["EgressProxySidecar", "WindowsJobObject"]
