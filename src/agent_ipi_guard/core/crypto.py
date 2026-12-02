"""Zero-Dependency RFC 8032 Ed25519 Asymmetric Public-Key Cryptography.

Provides non-repudiable asymmetric signing and public-key verification for:
  - Cross-organization A2A ``DelegationEnvelope`` federation (Org A signs with private key;
    Org B verifies with Org A's public key and cannot forge trust watermarks)
  - External third-party verification of ``AuditLedger`` Merkle logs (auditors hold only the public key)
  - Asymmetric provenance attestation in ``SignedMemoryGuard``

Uses optional C-accelerated ``cryptography`` if installed, and transparently falls back to a
100% RFC 8032 Section 7.1 compliant pure-Python Edwards25519 implementation (zero external dependencies).
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import importlib
import secrets
from typing import Any

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 over twisted Edwards curve -x^2 + y^2 = 1 + d*x^2*y^2
# ---------------------------------------------------------------------------

_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)  # sqrt(-1) mod p

_ExtPoint = tuple[int, int, int, int]  # Extended coordinates (X, Y, Z, T) with x=X/Z, y=Y/Z, x*y=T/Z


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = (4 * pow(5, _P - 2, _P)) % _P
_BX = _xrecover(_BY)
_B: _ExtPoint = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)
_NEUTRAL: _ExtPoint = (0, 1, 1, 0)


def _point_add(p1: _ExtPoint, p2: _ExtPoint) -> _ExtPoint:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _point_mul(scalar: int, point: _ExtPoint) -> _ExtPoint:
    acc = _NEUTRAL
    cur = point
    k = scalar
    while k > 0:
        if k & 1:
            acc = _point_add(acc, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return acc


def _point_compress(pt: _ExtPoint) -> bytes:
    x, y, z, _ = pt
    z_inv = pow(z, _P - 2, _P)
    ax = (x * z_inv) % _P
    ay = (y * z_inv) % _P
    encoded = ay | ((ax & 1) << 255)
    return encoded.to_bytes(32, "little")


def _point_decompress(data: bytes) -> _ExtPoint | None:
    if len(data) != 32:
        return None
    val = int.from_bytes(data, "little")
    sign = (val >> 255) & 1
    y = val & ((1 << 255) - 1)
    if y >= _P:
        return None
    u = (y * y - 1) % _P
    v = (_D * y * y + 1) % _P
    v3 = (v * v * v) % _P
    v7 = (v3 * v3 * v) % _P
    x = (u * v3 * pow((u * v7) % _P, (_P - 5) // 8, _P)) % _P
    check = (v * x * x) % _P
    if check == u:
        pass
    elif check == (-u) % _P:
        x = (x * _I) % _P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = _P - x
    return (x, y, 1, (x * y) % _P)


def _point_equal(p1: _ExtPoint, p2: _ExtPoint) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % _P == 0 and (y1 * z2 - y2 * z1) % _P == 0


def _clamp_scalar(digest_low32: bytes) -> int:
    buf = bytearray(digest_low32)
    buf[0] &= 248
    buf[31] &= 127
    buf[31] |= 64
    return int.from_bytes(buf, "little")


def _pure_ed25519_public_key(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes.")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    return _point_compress(_point_mul(a, _B))


def _pure_ed25519_sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes.")
    h = hashlib.sha512(seed).digest()
    a = _clamp_scalar(h[:32])
    prefix = h[32:]
    pub = _point_compress(_point_mul(a, _B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _point_compress(_point_mul(r, _B))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def _pure_ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    r_bytes = signature[:32]
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    a_pt = _point_decompress(public_key)
    r_pt = _point_decompress(r_bytes)
    if a_pt is None or r_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(r_bytes + public_key + message).digest(), "little") % _L
    lhs = _point_mul(s, _B)
    rhs = _point_add(r_pt, _point_mul(k, a_pt))
    return _point_equal(lhs, rhs)


# Optional C-accelerated backend via `cryptography` (falls back seamlessly to pure-Python RFC 8032 above)
_cg_ed25519: Any = None
_CG_ENC: Any = None
_CG_PUB: Any = None
_HAS_CRYPTOGRAPHY = False
try:
    _cg_ed25519 = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ed25519")
    _cg_ser = importlib.import_module("cryptography.hazmat.primitives.serialization")
    _CG_ENC = _cg_ser.Encoding
    _CG_PUB = _cg_ser.PublicFormat
    _HAS_CRYPTOGRAPHY = True
except Exception:
    _HAS_CRYPTOGRAPHY = False


def ed25519_public_key_from_seed(seed: bytes, *, force_pure_python: bool = False) -> bytes:
    """Derive the 32-byte RFC 8032 Ed25519 public key from a 32-byte private seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes.")
    if _HAS_CRYPTOGRAPHY and not force_pure_python:
        priv = _cg_ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        return bytes(priv.public_key().public_bytes(_CG_ENC.Raw, _CG_PUB.Raw))
    return _pure_ed25519_public_key(seed)


def ed25519_sign(seed: bytes, message: bytes, *, force_pure_python: bool = False) -> bytes:
    """Produce a 64-byte deterministic RFC 8032 Ed25519 signature over `message`."""
    if len(seed) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes.")
    if _HAS_CRYPTOGRAPHY and not force_pure_python:
        priv = _cg_ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        return bytes(priv.sign(message))
    return _pure_ed25519_sign(seed, message)


def ed25519_verify(
    public_key: bytes,
    message: bytes,
    signature: bytes,
    *,
    force_pure_python: bool = False,
) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature against a 32-byte public key."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    if _HAS_CRYPTOGRAPHY and not force_pure_python:
        try:
            pub = _cg_ed25519.Ed25519PublicKey.from_public_bytes(public_key)
            pub.verify(signature, message)
            return True
        except Exception:
            return False
    return _pure_ed25519_verify(public_key, message, signature)


@dataclass(frozen=True)
class Ed25519KeyPair:
    """Hex-encoded RFC 8032 Ed25519 key pair for zero-trust non-repudiable signing."""

    private_key_hex: str  # 64 hex chars (32-byte seed)
    public_key_hex: str  # 64 hex chars (32-byte public key)

    @classmethod
    def generate(cls) -> Ed25519KeyPair:
        seed = secrets.token_bytes(32)
        return cls.from_seed(seed)

    @classmethod
    def from_seed(cls, seed: bytes | str) -> Ed25519KeyPair:
        raw = bytes.fromhex(seed.strip()) if isinstance(seed, str) else bytes(seed)
        pub = ed25519_public_key_from_seed(raw)
        return cls(private_key_hex=raw.hex(), public_key_hex=pub.hex())

    def sign(self, message: bytes | str) -> str:
        msg_bytes = message.encode("utf-8") if isinstance(message, str) else message
        return ed25519_sign(bytes.fromhex(self.private_key_hex), msg_bytes).hex()

    @staticmethod
    def verify(public_key_hex: str, message: bytes | str, signature_hex: str) -> bool:
        try:
            pub = bytes.fromhex(public_key_hex.strip())
            sig = bytes.fromhex(signature_hex.strip())
        except ValueError:
            return False
        if not pub or not sig:
            return False
        msg_bytes = message.encode("utf-8") if isinstance(message, str) else message
        return ed25519_verify(pub, msg_bytes, sig)

    @staticmethod
    def constant_time_equal(a: str, b: str) -> bool:
        return hmac.compare_digest(a, b)


__all__ = [
    "Ed25519KeyPair",
    "ed25519_public_key_from_seed",
    "ed25519_sign",
    "ed25519_verify",
]
