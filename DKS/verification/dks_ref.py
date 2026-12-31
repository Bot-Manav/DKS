"""Independent pure-stdlib reference implementation of DKS v4 (written from SPEC.md).

Spec sections implemented: 2 (parameters), 3 (derivations), 4 (encryption),
5 (decryption, DKSAuthError semantics, and Stage-5 context-bound decoy mode).
Section 6 (PBKDF2 password keys) is not implemented here. Pure stdlib: ChaCha20,
Poly1305, RFC 8439 AEAD, and HKDF-Extract/Expand (RFC 5869) are written by hand.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct

VERSION = b"\x04"
HEADER_LEN = 45
TAG_LEN = 16
OVERHEAD = HEADER_LEN + TAG_LEN
BLOCK = 32
M32 = 0xFFFFFFFF

LABEL_STATE = b"DKS-v4 state"
LABEL_RATCHET = b"DKS-v4 ratchet"
LABEL_MSG_KEY = b"DKS-v4 message key"
LABEL_DECOY = b"DKS-v4 decoy"


# ---------------- ChaCha20 (RFC 8439 s2.3, 2.4) ----------------
def _rotl(v: int, n: int) -> int:
    return ((v << n) & M32) | (v >> (32 - n))


def _qr(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & M32
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & M32
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & M32
    s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    st += list(struct.unpack("<8I", key))
    st += [counter & M32]
    st += list(struct.unpack("<3I", nonce))
    w = st[:]
    for _ in range(10):
        _qr(w, 0, 4, 8, 12)
        _qr(w, 1, 5, 9, 13)
        _qr(w, 2, 6, 10, 14)
        _qr(w, 3, 7, 11, 15)
        _qr(w, 0, 5, 10, 15)
        _qr(w, 1, 6, 11, 12)
        _qr(w, 2, 7, 8, 13)
        _qr(w, 3, 4, 9, 14)
    return struct.pack("<16I", *[(w[i] + st[i]) & M32 for i in range(16)])


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, counter + i // 64, nonce)
        chunk = data[i:i + 64]
        out += bytes(a ^ b for a, b in zip(chunk, ks, strict=False))
    return bytes(out)


# ---------------- Poly1305 (RFC 8439 s2.5) ----------------
def poly1305_mac(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    return b"\x00" * (-len(b) % 16)


def _aead_mac(otk: bytes, aad: bytes, ct: bytes) -> bytes:
    data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return poly1305_mac(otk, data)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    otk = chacha20_block(key, 0, nonce)[:32]
    ct = chacha20_xor(key, 1, nonce, plaintext)
    return ct + _aead_mac(otk, aad, ct)


def aead_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, aad: bytes) -> bytes | None:
    """Returns plaintext or None."""
    if len(ct_tag) < TAG_LEN:
        return None
    ct, tag = ct_tag[:-TAG_LEN], ct_tag[-TAG_LEN:]
    otk = chacha20_block(key, 0, nonce)[:32]
    if not hmac.compare_digest(_aead_mac(otk, aad, ct), tag):
        return None
    return chacha20_xor(key, 1, nonce, ct)


# ---------------- HKDF (RFC 5869) ----------------
def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac_sha256(prk, t + info + bytes([i]))
        out += t
        i += 1
    return out[:length]


# ---------------- DKS v4 ----------------
def _check_bytes(val: object, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray)):
        raise TypeError(f"{name} must be bytes or bytearray")
    return bytes(val)


def _check(
    key: object,
    salt: object | None = None,
    nonce: object | None = None,
) -> tuple[bytes, bytes, bytes]:
    key_b = _check_bytes(key, "key")
    if len(key_b) != 32:
        raise ValueError("key must be 32 bytes")
    salt_b = b""
    nonce_b = b""
    if salt is not None:
        salt_b = _check_bytes(salt, "salt")
        if len(salt_b) != 32:
            raise ValueError("salt must be 32 bytes")
    if nonce is not None:
        nonce_b = _check_bytes(nonce, "nonce")
        if len(nonce_b) != 12:
            raise ValueError("nonce must be 12 bytes")
    return key_b, salt_b, nonce_b


def _full_aad(header: bytes, aad: bytes) -> bytes:
    return header + struct.pack(">Q", len(aad)) + aad


def _prk(key: bytes, salt: bytes) -> bytes:
    return hkdf_extract(salt, key)


def _state_from_prk(prk: bytes, steps: int) -> bytes:
    s = hkdf_expand(prk, LABEL_STATE, 32)
    for i in range(steps):
        s = hmac_sha256(s, LABEL_RATCHET + struct.pack(">Q", i))
    return s


def state_after(key: bytes | bytearray, salt: bytes | bytearray, steps: int) -> bytes:
    key_b, salt_b, _ = _check(key, salt)
    return _state_from_prk(_prk(key_b, salt_b), steps)


def message_key(key: bytes | bytearray, salt: bytes | bytearray, body_len: int) -> bytes:
    key_b, salt_b, _ = _check(key, salt)
    steps = -(-body_len // BLOCK)
    return hkdf_expand(state_after(key_b, salt_b, steps), LABEL_MSG_KEY, 32)


def _decoy(prk: bytes, n: int, blob: bytes, aad: bytes) -> bytes:
    if n == 0:
        return b""
    digest = hashlib.sha256(
        LABEL_DECOY + struct.pack(">Q", len(aad)) + aad + struct.pack(">Q", len(blob)) + blob
    ).digest()
    decoy_key = hkdf_expand(prk, LABEL_DECOY + digest, 32)
    return chacha20_xor(decoy_key, 0, b"\x00" * 12, b"\x00" * n)


def encrypt_with_params(
    key: bytes | bytearray,
    salt: bytes | bytearray,
    nonce: bytes | bytearray,
    plaintext: bytes | bytearray,
    *,
    aad: bytes | bytearray = b"",
) -> bytes:
    key_b, salt_b, nonce_b = _check(key, salt, nonce)
    pt_b = _check_bytes(plaintext, "plaintext")
    aad_b = _check_bytes(aad, "aad")
    header = VERSION + salt_b + nonce_b
    mk = message_key(key_b, salt_b, len(pt_b) + TAG_LEN)
    return header + aead_encrypt(mk, nonce_b, pt_b, _full_aad(header, aad_b))


def encrypt(
    key: bytes | bytearray,
    plaintext: bytes | bytearray,
    *,
    aad: bytes | bytearray = b"",
) -> bytes:
    return encrypt_with_params(key, os.urandom(32), os.urandom(12), plaintext, aad=aad)


def decrypt(
    key: bytes | bytearray,
    blob: bytes | bytearray,
    *,
    aad: bytes | bytearray = b"",
) -> tuple[bool, bytes]:
    """Returns (valid, output). Matches dks.open() semantics per SPEC.md section 5."""
    key_b, _, _ = _check(key)
    blob_b = _check_bytes(blob, "blob")
    aad_b = _check_bytes(aad, "aad")
    padded = blob_b.ljust(HEADER_LEN, b"\x00")
    salt, nonce = padded[1:33], padded[33:45]
    prk = _prk(key_b, salt)
    if len(blob_b) >= OVERHEAD and blob_b[0:1] == VERSION:
        header, body = blob_b[:HEADER_LEN], blob_b[HEADER_LEN:]
        steps = -(-len(body) // BLOCK)
        mk = hkdf_expand(_state_from_prk(prk, steps), LABEL_MSG_KEY, 32)
        pt = aead_decrypt(mk, nonce, body, _full_aad(header, aad_b))
        if pt is not None:
            return (True, pt)
    n = max(0, len(blob_b) - OVERHEAD)
    return (False, _decoy(prk, n, blob_b, aad_b))
