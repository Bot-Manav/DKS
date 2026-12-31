"""
Dynamic Key-State Encryption (DKS) - v4.

Base idea (unchanged): a 256-bit master key and per-message random salt initialize
a state chain that advances once per 32 bytes of body length (length-indexed, NOT
content-dependent). The final state is expanded via HKDF-SHA256 into a one-time
ChaCha20-Poly1305 message key. Decryption rebuilds the same chain from the key.

Standard primitives (see REQUIREMENTS.md):
  * Extract / Expand: HKDF-SHA256, RFC 5869 (Extract = HMAC-SHA256(salt, IKM),
    Expand via cryptography's HKDFExpand).
  * AEAD: ChaCha20-Poly1305, RFC 8439 (32-byte key, 96-bit nonce unique per key,
    full 128-bit tag, domain-separated header + caller AAD authenticated).
  * Password keys: PBKDF2-HMAC-SHA256, NIST SP 800-132 (salt >= 128 bits,
    derived key >= 112 bits, approved PRF; default 600,000 iterations per OWASP).

Non-standard parts (no standard approves them):
  * The length-indexed HMAC-SHA256 state chain. Its security is argued in
    SPEC.md, not proven, and it adds overhead without a proven advantage over
    plain HKDF-Expand with the step count encoded in `info`.
  * The optional Stage-5 decoy-return mode (`open()` / `decrypt_decoy()`),
    which returns deterministic context-bound gibberish instead of raising on
    authentication failure.

Safe-by-default API (v4):
  * `decrypt()` RAISES `DKSAuthError` on wrong key, wrong version, wrong AAD,
    truncated, or tampered blobs. It never silently returns unauthenticated data.
  * `open()` runs a single ChaCha20 pass (with RFC 8439 Poly1305 tag verification)
    and returns `(plaintext_or_decoy, is_valid)`.
  * `decrypt_decoy()` exposes the explicit Stage-5 decoy-return mode.
  * `verify()` returns `bool` using `open()`.

Wire format (version 0x04):
  blob     = version(1) || salt(32) || nonce(12) || ciphertext || tag(16)
  header   = version(1) || salt(32) || nonce(12)   (45 bytes)
  full_aad = header || uint64_be(len(aad)) || aad

Research prototype. Not reviewed by a cryptographer.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.poly1305 import Poly1305

VERSION = 0x04
VERSION_LEGACY_V3 = 0x03  # unsupported for decryption in v4 (raises DKSAuthError / decoy)

KEY_LEN = 32            # RFC 8439 section 2.8: 256-bit key
NONCE_LEN = 12          # RFC 8439 section 2.8: 96-bit nonce
TAG_LEN = 16            # RFC 8439 section 2.8: full 128-bit tag, no truncation
SALT_LEN = 32           # RFC 5869 section 3.1: salt ideally HashLen (32 bytes)
HASH_LEN = 32           # SHA-256 output length
BLOCK_LEN = 32          # state advances once per 32 bytes of body
HEADER_LEN = 1 + SALT_LEN + NONCE_LEN
OVERHEAD = HEADER_LEN + TAG_LEN

DEFAULT_MAX_BYTES = 64 * 1024 * 1024  # 64 MiB default DoS cap per payload / AAD
_SELECT_CHUNK = 65536                 # bound temporary bigint memory inside _select()

PBKDF_MIN_SALT_LEN = 16             # SP 800-132 section 5.1: >= 128 bits random salt
PBKDF_MIN_ITERATIONS = 100_000      # hardened floor above SP 800-132's legacy 1,000 minimum
PBKDF_DEFAULT_ITERATIONS = 600_000  # OWASP PBKDF2-HMAC-SHA256 recommendation
PASSWORD_MIN_CHARS = 20             # SP 800-132 Appendix A.1: passphrases under 20 chars are weak
PBKDF_OUT_LEN = KEY_LEN             # 256 bits >= 112 bits required (SP 800-132 section 5)

_LABEL_STATE = b"DKS-v4 state"
_LABEL_RATCHET = b"DKS-v4 ratchet"
_LABEL_MSG_KEY = b"DKS-v4 message key"
_LABEL_DECOY = b"DKS-v4 decoy"

__all__ = [
    "BLOCK_LEN",
    "DEFAULT_MAX_BYTES",
    "DKSAuthError",
    "HASH_LEN",
    "HEADER_LEN",
    "KEY_LEN",
    "NONCE_LEN",
    "OVERHEAD",
    "PASSWORD_MIN_CHARS",
    "PBKDF_DEFAULT_ITERATIONS",
    "PBKDF_MIN_ITERATIONS",
    "PBKDF_MIN_SALT_LEN",
    "PBKDF_OUT_LEN",
    "SALT_LEN",
    "TAG_LEN",
    "VERSION",
    "VERSION_LEGACY_V3",
    "decrypt",
    "decrypt_decoy",
    "derive_master_key",
    "encrypt",
    "hkdf",
    "open",
    "verify",
]


class DKSAuthError(ValueError):
    """Raised when ciphertext authentication, version, or framing checks fail."""


def _check_bytes(value: object, name: str) -> bytes:
    """Require strict bytes or bytearray (rejects int, str, None, etc.) and return immutable bytes."""
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{name} must be bytes or bytearray")
    return bytes(value)


def _check_int(value: object, name: str) -> int:
    """Require an int and reject bool (since bool subclasses int in Python)."""
    if not isinstance(value, int) or isinstance(value, bool):
        raise TypeError(f"{name} must be int")
    return value


def _check_max_bytes(max_bytes: object) -> int:
    limit = _check_int(max_bytes, "max_bytes")
    if limit < 0:
        raise ValueError("max_bytes must be non-negative")
    return limit


def _check_length(data: bytes, name: str, max_bytes: int) -> None:
    if len(data) > max_bytes:
        raise ValueError(f"{name} exceeds max_bytes ({len(data)} > {max_bytes})")


def _check_key(key: object) -> bytes:
    key_b = _check_bytes(key, "key")
    if len(key_b) != KEY_LEN:
        raise ValueError(f"key must be exactly {KEY_LEN} bytes (256 bits)")
    return key_b


def _wipe(buf: bytearray) -> None:
    """Best-effort overwrite of a mutable bytearray.

    Pure Python cannot securely erase immutable `bytes` objects or prevent
    garbage-collector / interpreter copies from persisting in memory.
    """
    for i in range(len(buf)):
        buf[i] = 0


def _build_full_aad(header: bytes, aad: bytes) -> bytes:
    """Bind header and caller AAD with unambiguous length framing.

    Format: header(45) || uint64_be(len(aad)) || aad
    """
    return header + struct.pack(">Q", len(aad)) + aad


def _extract(salt: bytes, key: bytes) -> bytes:
    """HKDF-Extract, RFC 5869 section 2.2: PRK = HMAC-SHA256(salt, IKM)."""
    return hmac.new(salt, key, hashlib.sha256).digest()


def _expand(prk: bytes, info: bytes, length: int = HASH_LEN) -> bytes:
    """HKDF-Expand, RFC 5869 section 2.3."""
    return HKDFExpand(algorithm=hashes.SHA256(), length=length, info=info).derive(prk)


def hkdf(salt: bytes | bytearray, ikm: bytes | bytearray, info: bytes | bytearray, length: int) -> bytes:
    """Full HKDF-SHA256 (Extract then Expand). Exposed for Wycheproof testing."""
    salt_b = _check_bytes(salt, "salt")
    ikm_b = _check_bytes(ikm, "ikm")
    info_b = _check_bytes(info, "info")
    length_i = _check_int(length, "length")
    if length_i < 0:
        raise ValueError("HKDF output length must be non-negative")
    if length_i > 255 * HASH_LEN:
        raise ValueError("HKDF output length limit is 255 * HashLen (RFC 5869 section 2.3)")
    if length_i == 0:
        return b""
    return _expand(_extract(salt_b, ikm_b), info_b, length_i)


def _ratchet(state: bytes, i: int) -> bytes:
    """One state transition: S_{i+1} = HMAC-SHA256(S_i, label || uint64_be(i))."""
    return hmac.new(state, _LABEL_RATCHET + struct.pack(">Q", i), hashlib.sha256).digest()


def _state_after(prk: bytes, steps: int) -> bytes:
    """Return S_steps. S_0 = HKDF-Expand(PRK, state label).

    Note: Python `bytes` are immutable and cannot be securely zeroized in pure Python.
    """
    state = _expand(prk, _LABEL_STATE)
    for i in range(steps):
        state = _ratchet(state, i)
    return state


def _message_key(prk: bytes, body_len: int) -> bytes:
    """Per-message AEAD key: the state after ceil(body_len / 32) steps, then Expand."""
    steps = -(-body_len // BLOCK_LEN)
    return _expand(_state_after(prk, steps), _LABEL_MSG_KEY)


def _state_stream(prk: bytes, n_bytes: int) -> bytes:
    """The raw state sequence S_1, S_2, ... concatenated. Used by randomness tests."""
    n = _check_int(n_bytes, "n_bytes")
    if n < 0:
        raise ValueError("n_bytes must be non-negative")
    out = bytearray()
    state = _expand(prk, _LABEL_STATE)
    i = 0
    while len(out) < n:
        state = _ratchet(state, i)
        out += state
        i += 1
    return bytes(out[:n])


def _decoy_info(blob: bytes, aad: bytes) -> bytes:
    """Context-bound HKDF info for decoy derivation.

    Binds the decoy key to the domain label, AAD length and content, and full blob
    length and content so distinct malformed/truncated blobs or AAD contexts never
    share a decoy keystream prefix.
    """
    digest = hashlib.sha256(
        _LABEL_DECOY
        + struct.pack(">Q", len(aad))
        + aad
        + struct.pack(">Q", len(blob))
        + blob
    ).digest()
    return _LABEL_DECOY + digest


def _decoy(prk: bytes, n: int, blob: bytes, aad: bytes = b"") -> bytes:
    """Deterministic gibberish of length n bound to (key, blob, aad)."""
    if n == 0:
        return b""
    key = _expand(prk, _decoy_info(blob, aad))
    enc = Cipher(algorithms.ChaCha20(key, bytes(16)), mode=None).encryptor()
    return enc.update(bytes(n))


def _pad16(data: bytes) -> bytes:
    rem = len(data) & 15
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def _poly1305_tag(mk: bytes, nonce: bytes, ct: bytes, full_aad: bytes) -> bytes:
    """Compute the RFC 8439 section 2.8 Poly1305 tag without re-encrypting plaintext."""
    otk = (
        Cipher(algorithms.ChaCha20(mk, b"\x00\x00\x00\x00" + nonce), mode=None)
        .encryptor()
        .update(bytes(32))
    )
    mac = Poly1305(otk)
    mac.update(full_aad)
    pad = _pad16(full_aad)
    if pad:
        mac.update(pad)
    mac.update(ct)
    pad = _pad16(ct)
    if pad:
        mac.update(pad)
    mac.update(struct.pack("<QQ", len(full_aad), len(ct)))
    return mac.finalize()


def _keystream_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    """ChaCha20 with block counter 1, as used for the AEAD payload (RFC 8439 section 2.8)."""
    if not data:
        return b""
    enc = Cipher(algorithms.ChaCha20(key, b"\x01\x00\x00\x00" + nonce), mode=None).encryptor()
    return enc.update(data)


def _select(valid: bool, real: bytes, decoy: bytes) -> bytes:
    """Return real if valid else decoy using a bitmask over fixed-size chunks.

    Chunks bound temporary bigint memory to O(_SELECT_CHUNK) instead of expanding
    a multi-megabyte payload into a single Python integer. Note: pure Python cannot
    guarantee constant-time execution.
    """
    n = len(real)
    if len(decoy) != n:
        raise ValueError("real and decoy must have equal length")
    if n == 0:
        return b""
    sel = int(not valid)  # 0 if valid, 1 if invalid
    out = bytearray(n)
    for off in range(0, n, _SELECT_CHUNK):
        end = min(n, off + _SELECT_CHUNK)
        m = end - off
        sentinel = 1 << (8 * m)
        mask = (-sel) & (sentinel - 1)
        a = sentinel | int.from_bytes(real[off:end], "big")
        b = sentinel | int.from_bytes(decoy[off:end], "big")
        # XOR with sentinel | ((a ^ b) & mask) keeps the top bit fixed until masked off.
        # Note: (a ^ b) itself cancels matching leading bytes inside CPython bigints.
        c = a ^ (sentinel | ((a ^ b) & mask))
        out[off:end] = c.to_bytes(m, "big")
    return bytes(out)


def encrypt(
    key: bytes | bytearray,
    plaintext: bytes | bytearray,
    *,
    aad: bytes | bytearray = b"",
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> bytes:
    """Encrypt plaintext under key with optional associated data.

    Returns version(1) || salt(32) || nonce(12) || ciphertext || tag(16).
    """
    _check_key(key)
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    return _encrypt(key, salt, nonce, plaintext, aad=aad, max_bytes=max_bytes)


def _encrypt(
    key: bytes | bytearray,
    salt: bytes | bytearray,
    nonce: bytes | bytearray,
    plaintext: bytes | bytearray,
    *,
    aad: bytes | bytearray = b"",
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> bytes:
    """Deterministic encryption core, exposed for tests and known-answer vectors."""
    key_b = _check_key(key)
    salt_b = _check_bytes(salt, "salt")
    if len(salt_b) != SALT_LEN:
        raise ValueError(f"salt must be exactly {SALT_LEN} bytes")
    nonce_b = _check_bytes(nonce, "nonce")
    if len(nonce_b) != NONCE_LEN:
        raise ValueError(f"nonce must be exactly {NONCE_LEN} bytes")
    pt_b = _check_bytes(plaintext, "plaintext")
    aad_b = _check_bytes(aad, "aad")
    limit = _check_max_bytes(max_bytes)
    _check_length(pt_b, "plaintext", limit)
    _check_length(aad_b, "aad", limit)

    header = bytes([VERSION]) + salt_b + nonce_b
    full_aad = _build_full_aad(header, aad_b)
    prk = _extract(salt_b, key_b)
    mk = _message_key(prk, len(pt_b) + TAG_LEN)
    ct = ChaCha20Poly1305(mk).encrypt(nonce_b, pt_b, full_aad)
    return header + ct


def decrypt(
    key: bytes | bytearray,
    blob: bytes | bytearray,
    *,
    aad: bytes | bytearray = b"",
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> bytes:
    """Decrypt and authenticate blob under key.

    Raises DKSAuthError if the blob is malformed, wrong version, tampered,
    decrypted with the wrong key, or paired with mismatched AAD.
    """
    key_b = _check_key(key)
    blob_b = _check_bytes(blob, "blob")
    aad_b = _check_bytes(aad, "aad")
    limit = _check_max_bytes(max_bytes)
    _check_length(aad_b, "aad", limit)
    _check_length(blob_b, "blob", limit + OVERHEAD)

    if len(blob_b) < OVERHEAD or blob_b[0] != VERSION:
        raise DKSAuthError("authentication failed")

    header = blob_b[:HEADER_LEN]
    salt = header[1:1 + SALT_LEN]
    nonce = header[1 + SALT_LEN:HEADER_LEN]
    body = blob_b[HEADER_LEN:]

    prk = _extract(salt, key_b)
    mk = _message_key(prk, len(body))
    full_aad = _build_full_aad(header, aad_b)
    try:
        return ChaCha20Poly1305(mk).decrypt(nonce, body, full_aad)
    except InvalidTag:
        raise DKSAuthError("authentication failed") from None


def open(  # noqa: A001 - intentional public API matching task spec
    key: bytes | bytearray,
    blob: bytes | bytearray,
    *,
    aad: bytes | bytearray = b"",
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[bytes, bool]:
    """Single-pass uniform-result decryption returning (output, is_valid).

    Returns (plaintext, True) when authentic, or (decoy, False) otherwise,
    where decoy is deterministic gibberish of length max(0, len(blob) - OVERHEAD)
    bound to (key, blob, aad). Pure Python cannot guarantee constant time.
    """
    key_b = _check_key(key)
    blob_b = _check_bytes(blob, "blob")
    aad_b = _check_bytes(aad, "aad")
    limit = _check_max_bytes(max_bytes)
    _check_length(aad_b, "aad", limit)
    _check_length(blob_b, "blob", limit + OVERHEAD)

    well_formed = len(blob_b) >= OVERHEAD and blob_b[0] == VERSION
    padded = blob_b.ljust(HEADER_LEN, b"\x00")
    header = padded[:HEADER_LEN]
    salt = header[1:1 + SALT_LEN]
    nonce = header[1 + SALT_LEN:HEADER_LEN]
    body = blob_b[HEADER_LEN:]

    prk = _extract(salt, key_b)
    n_ct = max(0, len(body) - TAG_LEN)
    decoy = _decoy(prk, n_ct, blob_b, aad_b)
    if not well_formed:
        # Length and version are public; branching on them leaks nothing secret.
        return decoy, False

    mk = _message_key(prk, len(body))
    ct, tag = body[:-TAG_LEN], body[-TAG_LEN:]
    full_aad = _build_full_aad(header, aad_b)
    expected = _poly1305_tag(mk, nonce, ct, full_aad)
    valid = hmac.compare_digest(expected, tag)
    candidate = _keystream_xor(mk, nonce, ct)
    return _select(valid, candidate, decoy), valid


_open = open


def decrypt_decoy(
    key: bytes | bytearray,
    blob: bytes | bytearray,
    *,
    aad: bytes | bytearray = b"",
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> bytes:
    """Explicit Stage-5 decoy-return mode.

    Returns plaintext if authentic, otherwise deterministic context-bound gibberish
    of length max(0, len(blob) - OVERHEAD). Prefer `decrypt()` unless you
    explicitly require decoy-on-failure behavior.
    """
    return open(key, blob, aad=aad, max_bytes=max_bytes)[0]


def verify(
    key: bytes | bytearray,
    blob: bytes | bytearray,
    *,
    aad: bytes | bytearray = b"",
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> bool:
    """True only if blob was produced by encrypt() with this key and AAD and is untampered."""
    return open(key, blob, aad=aad, max_bytes=max_bytes)[1]


def derive_master_key(
    password: str,
    kdf_salt: bytes | bytearray,
    iterations: int = PBKDF_DEFAULT_ITERATIONS,
) -> bytes:
    """Derive a 256-bit master key from a passphrase using PBKDF2-HMAC-SHA256.

    Store kdf_salt and iterations alongside the ciphertext. Enforces
    PASSWORD_MIN_CHARS, non-trivial characters (not whitespace-only or a single
    repeated character), PBKDF_MIN_SALT_LEN (16 bytes), and PBKDF_MIN_ITERATIONS
    (100,000; default 600,000 per OWASP PBKDF2-HMAC-SHA256 guidance).
    """
    if not isinstance(password, str):
        raise TypeError("password must be str")
    if len(password) < PASSWORD_MIN_CHARS:
        raise ValueError(f"password must be at least {PASSWORD_MIN_CHARS} characters")
    if not password.strip():
        raise ValueError("password must not be whitespace-only")
    if len(set(password)) < 2:
        raise ValueError("password must contain at least 2 distinct characters")
    salt_b = _check_bytes(kdf_salt, "kdf_salt")
    if len(salt_b) < PBKDF_MIN_SALT_LEN:
        raise ValueError(f"kdf_salt must be at least {PBKDF_MIN_SALT_LEN} bytes")
    iters = _check_int(iterations, "iterations")
    if iters < PBKDF_MIN_ITERATIONS:
        raise ValueError(
            f"iterations must be at least {PBKDF_MIN_ITERATIONS} "
            f"(default {PBKDF_DEFAULT_ITERATIONS} per OWASP PBKDF2-HMAC-SHA256 guidance)"
        )
    return PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=PBKDF_OUT_LEN,
        salt=salt_b,
        iterations=iters,
    ).derive(password.encode("utf-8"))
