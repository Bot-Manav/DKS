"""Verification suite for DKS v4. Each group maps to a requirement in REQUIREMENTS.md."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import random
from collections import Counter
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

import dks

VECTORS = Path(__file__).parent / "vectors"

KEY = bytes(range(32))
SALT = bytes(range(32))
NONCE = bytes(range(12))
PRK = dks._extract(SALT, KEY)

# Known-answer vectors for DKS v4 (version 0x04). A change here means the construction changed.
KAT_STATE_STREAM = bytes.fromhex(
    "e45e134e51cf3c777492450b39a3de1e69a03cd47409507348e6a69d5320d1b8"
    "215911e3c68e42072758cfd711e91712f7856dced88b69377455ef45925eb2e5"
)
KAT_MESSAGE_KEY = bytes.fromhex(
    "21eee575fc725f6894e499cea9051620d037481d56897285f3fac3eb5e886932"
)
KAT_CT = bytes.fromhex(
    "04000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "000102030405060708090a0b255bf60ac1f9713ac6f7ee60e62af8ec3b6bcf9889"
    "2fb322e338cf164c9c69087fc09677f80bf83c8891c0"
)
KAT_CT_AAD = bytes.fromhex(
    "04000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "000102030405060708090a0b255bf60ac1f9713ac6f7ee60e62af8ec3b6bcf9889"
    "2fb322e338cff3d6a8866f79a32f75d197c2e4a6c5be"
)
KAT_LEGACY_V3_CT = bytes.fromhex(
    "03000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
    "000102030405060708090a0b5bf2c47cfd1b63dd4af8a0219b3a8bad126c553cf7"
    "8e0edcd96e81b94b66a41ccddce7c62ffd6a62bf5d84"
)


def _load(name: str) -> dict:
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


def shannon_entropy_per_byte(data: bytes) -> float:
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def hamming_fraction(a: bytes, b: bytes) -> float:
    return sum((x ^ y).bit_count() for x, y in zip(a, b, strict=True)) / (8 * len(a))


# ---------- A. Wycheproof vectors for the standard primitives (RFC 8439, RFC 5869, HMAC) ----------

def _wycheproof_aead_cases():
    for g in _load("chacha20_poly1305_test.json")["testGroups"]:
        if g["keySize"] != 256 or g["ivSize"] != 96 or g["tagSize"] != 128:
            continue
        for t in g["tests"]:
            yield pytest.param(t, id=f"tc{t['tcId']}-{t['result']}")


@pytest.mark.parametrize("t", list(_wycheproof_aead_cases()))
def test_wycheproof_chacha20_poly1305(t):
    """RFC 8439 vectors: verify both cryptography AEAD and dks._poly1305_tag."""
    key, iv = bytes.fromhex(t["key"]), bytes.fromhex(t["iv"])
    aad, msg = bytes.fromhex(t["aad"]), bytes.fromhex(t["msg"])
    ct, tag = bytes.fromhex(t["ct"]), bytes.fromhex(t["tag"])
    aead = ChaCha20Poly1305(key)
    if t["result"] == "valid":
        assert aead.encrypt(iv, msg, aad) == ct + tag
        assert aead.decrypt(iv, ct + tag, aad) == msg
        assert dks._poly1305_tag(key, iv, ct, aad) == tag
    elif t["result"] == "invalid":
        with pytest.raises(InvalidTag):
            aead.decrypt(iv, ct + tag, aad)
        assert dks._poly1305_tag(key, iv, ct, aad) != tag


def _wycheproof_hkdf_cases():
    for g in _load("hkdf_sha256_test.json")["testGroups"]:
        for t in g["tests"]:
            yield pytest.param(t, id=f"tc{t['tcId']}-{t['result']}")


@pytest.mark.parametrize("t", list(_wycheproof_hkdf_cases()))
def test_wycheproof_hkdf_sha256(t):
    """RFC 5869 requirements, through dks.hkdf (Extract then Expand)."""
    args = {
        "salt": bytes.fromhex(t["salt"]),
        "ikm": bytes.fromhex(t["ikm"]),
        "info": bytes.fromhex(t["info"]),
        "length": t["size"],
    }
    okm = bytes.fromhex(t["okm"])
    if t["result"] == "valid":
        assert dks.hkdf(**args) == okm
    elif t["result"] == "invalid":
        try:
            out = dks.hkdf(**args)
        except ValueError:
            return
        assert out != okm


def _wycheproof_hmac_cases():
    for g in _load("hmac_sha256_test.json")["testGroups"]:
        for t in g["tests"]:
            yield pytest.param(g["tagSize"], t, id=f"tc{t['tcId']}-{t['result']}")


@pytest.mark.parametrize("tag_bits,t", list(_wycheproof_hmac_cases()))
def test_wycheproof_hmac_sha256(tag_bits, t):
    """Exercise dks._extract and dks._ratchet HMAC-SHA256 primitives against Wycheproof."""
    key, msg = bytes.fromhex(t["key"]), bytes.fromhex(t["msg"])
    tag = bytes.fromhex(t["tag"])
    full_extract = dks._extract(key, msg)
    full_stdlib = hmac.new(key, msg, hashlib.sha256).digest()
    assert full_extract == full_stdlib
    n = tag_bits // 8
    if t["result"] == "valid":
        assert full_extract[:n] == tag
    elif t["result"] == "invalid":
        assert full_extract[:n] != tag


# ---------- B. Requirements on sizes, types, and DoS caps ----------

def test_key_must_be_exactly_32_bytes():
    for bad in (b"", b"x" * 16, b"x" * 31, b"x" * 33):
        with pytest.raises(ValueError):
            dks.encrypt(bad, b"m")
    for bad_type in ("string key", 10**9, None, [0] * 32):
        with pytest.raises(TypeError, match="bytes or bytearray"):
            dks.encrypt(bad_type, b"m")


def test_strict_type_checks_reject_int_and_non_bytes():
    blob = dks.encrypt(KEY, b"hello")
    for bad in (10**9, "text", None, memoryview(b"abc")):
        with pytest.raises(TypeError):
            dks.encrypt(KEY, bad)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            dks.encrypt(KEY, b"hi", aad=bad)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            dks.decrypt(KEY, bad)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            dks.decrypt(KEY, blob, aad=bad)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            dks.open(KEY, bad)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            dks.decrypt_decoy(KEY, bad)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            dks.verify(KEY, bad)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            dks.hkdf(bad, KEY, b"", 32)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            dks.hkdf(SALT, bad, b"", 32)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            dks.hkdf(SALT, KEY, bad, 32)  # type: ignore[arg-type]


def test_bytearray_accepted_everywhere():
    key = bytearray(KEY)
    pt = bytearray(b"mutable payload")
    aad = bytearray(b"ctx:1")
    blob = dks.encrypt(key, pt, aad=aad)
    assert dks.decrypt(key, bytearray(blob), aad=aad) == bytes(pt)
    assert dks.open(key, bytearray(blob), aad=aad) == (bytes(pt), True)
    assert dks.decrypt_decoy(key, bytearray(blob), aad=aad) == bytes(pt)
    assert dks.verify(key, bytearray(blob), aad=aad) is True
    assert dks.hkdf(bytearray(SALT), bytearray(KEY), bytearray(b"info"), 32) == dks.hkdf(
        SALT, KEY, b"info", 32
    )
    kdf_salt = bytearray(os.urandom(16))
    assert len(dks.derive_master_key("correct horse battery staple!", kdf_salt, iterations=100_000)) == 32


def test_internal_encrypt_validates_salt_and_nonce():
    for bad_salt in (b"", b"s" * 31, b"s" * 33):
        with pytest.raises(ValueError, match="salt"):
            dks._encrypt(KEY, bad_salt, NONCE, b"msg")
    with pytest.raises(TypeError, match="salt"):
        dks._encrypt(KEY, 32, NONCE, b"msg")  # type: ignore[arg-type]
    for bad_nonce in (b"", b"n" * 11, b"n" * 13):
        with pytest.raises(ValueError, match="nonce"):
            dks._encrypt(KEY, SALT, bad_nonce, b"msg")
    with pytest.raises(TypeError, match="nonce"):
        dks._encrypt(KEY, SALT, 12, b"msg")  # type: ignore[arg-type]


def test_max_bytes_dos_protection():
    pt = b"x" * 100
    blob = dks.encrypt(KEY, pt, max_bytes=100)
    assert dks.decrypt(KEY, blob, max_bytes=100) == pt
    assert dks.open(KEY, blob, max_bytes=100) == (pt, True)

    with pytest.raises(ValueError, match="max_bytes"):
        dks.encrypt(KEY, b"x" * 101, max_bytes=100)
    with pytest.raises(ValueError, match="max_bytes"):
        dks.encrypt(KEY, b"ok", aad=b"a" * 101, max_bytes=100)
    with pytest.raises(ValueError, match="max_bytes"):
        dks.decrypt(KEY, blob, max_bytes=99)
    with pytest.raises(ValueError, match="max_bytes"):
        dks.open(KEY, blob, max_bytes=99)
    with pytest.raises(ValueError, match="max_bytes"):
        dks.decrypt_decoy(KEY, blob, max_bytes=99)
    with pytest.raises(ValueError, match="max_bytes"):
        dks.verify(KEY, blob, max_bytes=99)

    for bad_limit in (None, True, False, "100"):
        with pytest.raises(TypeError, match="max_bytes"):
            dks.encrypt(KEY, b"x", max_bytes=bad_limit)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_bytes"):
        dks.encrypt(KEY, b"x", max_bytes=-1)

    empty_blob = dks.encrypt(KEY, b"", max_bytes=0)
    assert dks.decrypt(KEY, empty_blob, max_bytes=0) == b""


def test_salt_is_32_bytes_and_nonce_is_12_bytes():
    blob = dks.encrypt(KEY, b"hello")
    assert blob[0] == dks.VERSION == 0x04
    assert len(blob) == 1 + 32 + 12 + 5 + 16


def test_tag_is_full_16_bytes_and_not_truncated():
    blob = dks.encrypt(KEY, b"hello")
    assert len(blob) - dks.HEADER_LEN - 5 == 16


def test_hkdf_length_validation():
    assert dks.hkdf(SALT, KEY, b"", 0) == b""
    assert len(dks.hkdf(SALT, KEY, b"", 255 * 32)) == 255 * 32
    with pytest.raises(ValueError):
        dks.hkdf(SALT, KEY, b"", 255 * 32 + 1)
    with pytest.raises(ValueError):
        dks.hkdf(SALT, KEY, b"", -1)
    with pytest.raises(TypeError):
        dks.hkdf(SALT, KEY, b"", True)  # type: ignore[arg-type]


def test_password_requirements():
    salt = os.urandom(16)
    good_pw = "correct horse battery staple!"
    with pytest.raises(ValueError):
        dks.derive_master_key("short", salt, iterations=100_000)
    with pytest.raises(ValueError):
        dks.derive_master_key(" " * 25, salt, iterations=100_000)
    with pytest.raises(ValueError):
        dks.derive_master_key("a" * 20, salt, iterations=100_000)
    with pytest.raises(ValueError):
        dks.derive_master_key(good_pw, os.urandom(15), iterations=100_000)
    with pytest.raises(ValueError):
        dks.derive_master_key(good_pw, salt, iterations=99_999)
    with pytest.raises(TypeError):
        dks.derive_master_key(b"correct horse battery staple!", salt)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        dks.derive_master_key(good_pw, salt, iterations=True)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        dks.derive_master_key(good_pw, 16, iterations=100_000)  # type: ignore[arg-type]
    k = dks.derive_master_key(good_pw, salt, iterations=100_000)
    assert len(k) == 32
    assert dks.PBKDF_DEFAULT_ITERATIONS == 600_000
    assert dks.PBKDF_MIN_ITERATIONS == 100_000


def test_password_key_is_deterministic_for_same_salt():
    salt = bytes(range(16))
    a = dks.derive_master_key("correct horse battery staple!", salt, iterations=100_000)
    b = dks.derive_master_key("correct horse battery staple!", salt, iterations=100_000)
    c = dks.derive_master_key("correct horse battery staple?", salt, iterations=100_000)
    assert a == b and a != c


def test_password_key_round_trip():
    salt = os.urandom(16)
    mk = dks.derive_master_key("correct horse battery staple!", salt, iterations=100_000)
    blob = dks.encrypt(mk, b"ACCOUNT 1", aad=b"user:alice")
    assert dks.decrypt(mk, blob, aad=b"user:alice") == b"ACCOUNT 1"


# ---------- C. Functional behaviour & v4 KAT ----------

@pytest.mark.parametrize("n", [0, 1, 15, 16, 17, 31, 32, 33, 100, 4096])
def test_roundtrip(n):
    p = os.urandom(n)
    blob = dks.encrypt(KEY, p)
    assert len(blob) == n + dks.OVERHEAD
    assert dks.verify(KEY, blob)
    assert dks.decrypt(KEY, blob) == p
    assert dks.open(KEY, blob) == (p, True)
    assert dks.decrypt_decoy(KEY, blob) == p


def test_aad_binding_and_roundtrip():
    pt = b"balance=100"
    aad = b"acct:42|epoch:7"
    blob = dks.encrypt(KEY, pt, aad=aad)
    assert dks.decrypt(KEY, blob, aad=aad) == pt
    assert dks.open(KEY, blob, aad=aad) == (pt, True)
    assert dks.verify(KEY, blob, aad=aad)

    for wrong_aad in (b"", b"acct:42|epoch:8", aad + b"\x00", b" " + aad):
        with pytest.raises(dks.DKSAuthError):
            dks.decrypt(KEY, blob, aad=wrong_aad)
        assert not dks.verify(KEY, blob, aad=wrong_aad)
        out, ok = dks.open(KEY, blob, aad=wrong_aad)
        assert not ok and len(out) == len(pt) and out != pt


def test_encryption_is_randomised():
    assert dks.encrypt(KEY, b"same") != dks.encrypt(KEY, b"same")


def test_known_answer_state_stream():
    assert dks._state_stream(PRK, 64) == KAT_STATE_STREAM


def test_known_answer_message_key():
    assert dks._message_key(PRK, 24 + 16) == KAT_MESSAGE_KEY
    assert dks._message_key(PRK, 27 + 16) == KAT_MESSAGE_KEY


def test_known_answer_ciphertext_and_aad():
    msg = b"TRANSFER 50000 TO ACCOUNT A"
    assert dks._encrypt(KEY, SALT, NONCE, msg) == KAT_CT
    assert dks.verify(KEY, KAT_CT)
    assert dks.decrypt(KEY, KAT_CT) == msg

    assert dks._encrypt(KEY, SALT, NONCE, msg, aad=b"record:42") == KAT_CT_AAD
    assert dks.verify(KEY, KAT_CT_AAD, aad=b"record:42")
    assert dks.decrypt(KEY, KAT_CT_AAD, aad=b"record:42") == msg
    with pytest.raises(dks.DKSAuthError):
        dks.decrypt(KEY, KAT_CT_AAD)


def test_legacy_v3_blob_rejected():
    assert KAT_LEGACY_V3_CT[0] == dks.VERSION_LEGACY_V3
    with pytest.raises(dks.DKSAuthError):
        dks.decrypt(KEY, KAT_LEGACY_V3_CT)
    assert not dks.verify(KEY, KAT_LEGACY_V3_CT)
    out, ok = dks.open(KEY, KAT_LEGACY_V3_CT)
    assert not ok and len(out) == len(KAT_LEGACY_V3_CT) - dks.OVERHEAD


def test_poly1305_helper_matches_aead():
    for n in (0, 1, 15, 16, 17, 31, 32, 63, 64, 65, 200):
        pt = os.urandom(n)
        aad = os.urandom(n % 37)
        blob = dks._encrypt(KEY, SALT, NONCE, pt, aad=aad)
        header = blob[:dks.HEADER_LEN]
        body = blob[dks.HEADER_LEN:]
        ct, tag = body[:-dks.TAG_LEN], body[-dks.TAG_LEN:]
        mk = dks._message_key(PRK, len(body))
        full_aad = dks._build_full_aad(header, aad)
        assert dks._poly1305_tag(mk, NONCE, ct, full_aad) == tag


def test_ratchet_matches_hmac_definition():
    state = dks._expand(PRK, dks._LABEL_STATE)
    expected = hmac.new(state, dks._LABEL_RATCHET + (0).to_bytes(8, "big"), hashlib.sha256).digest()
    assert dks._ratchet(state, 0) == expected


def test_select_chunked_and_edge_cases():
    assert dks._select(True, b"", b"") == b""
    assert dks._select(False, b"", b"") == b""
    real = os.urandom(dks._SELECT_CHUNK * 2 + 123)
    decoy = os.urandom(len(real))
    assert dks._select(True, real, decoy) == real
    assert dks._select(False, real, decoy) == decoy
    zeros = bytes(1024)
    assert dks._select(True, zeros, decoy[:1024]) == zeros
    assert dks._select(False, zeros, decoy[:1024]) == decoy[:1024]
    with pytest.raises(ValueError):
        dks._select(True, b"ab", b"a")


# ---------- D. Safe-by-default errors and explicit Stage-5 decoy mode ----------

def test_wrong_key_raises_and_decoy_is_gibberish():
    p = b"TRANSFER 50000 TO ACCOUNT A" * 20
    blob = dks.encrypt(KEY, p)
    wrong = bytes([KEY[0] ^ 1]) + KEY[1:]
    with pytest.raises(dks.DKSAuthError):
        dks.decrypt(wrong, blob)
    assert not dks.verify(wrong, blob)
    out, ok = dks.open(wrong, blob)
    assert not ok and len(out) == len(p) and out != p
    assert dks.decrypt_decoy(wrong, blob) == out
    assert shannon_entropy_per_byte(out) > 4.5


def test_decoy_binding_prevents_shared_prefix():
    p = b"A" * 128
    blob = bytearray(dks.encrypt(KEY, p))
    # Two distinct corruptions sharing the exact same header (salt + nonce + version).
    bad1 = bytes(blob[:-1] + bytes([blob[-1] ^ 0x01]))
    bad2 = bytes(blob[:-1] + bytes([blob[-1] ^ 0x02]))
    trunc = bytes(blob[:-10])
    d1 = dks.decrypt_decoy(KEY, bad1)
    d2 = dks.decrypt_decoy(KEY, bad2)
    d3 = dks.decrypt_decoy(KEY, trunc)
    d4 = dks.decrypt_decoy(KEY, bad1, aad=b"different-context")
    # Deterministic for identical inputs.
    assert d1 == dks.decrypt_decoy(KEY, bad1)
    # Independent streams: no shared 16-byte prefix across distinct blobs or AAD.
    assert d1[:16] != d2[:16]
    assert d1[:16] != d3[:16]
    assert d1[:16] != d4[:16]


def test_every_single_bit_flip_rejected():
    p = b"x" * 24
    blob = dks.encrypt(KEY, p)
    for byte_i in range(len(blob)):
        for bit in range(8):
            t = bytearray(blob)
            t[byte_i] ^= 1 << bit
            tb = bytes(t)
            with pytest.raises(dks.DKSAuthError):
                dks.decrypt(KEY, tb)
            assert not dks.verify(KEY, tb), (byte_i, bit)


def test_tampered_blob_decoy_never_returns_plaintext():
    p = b"ACCOUNT STATEMENT 2026"
    blob = bytearray(dks.encrypt(KEY, p))
    blob[-1] ^= 1
    assert dks.decrypt_decoy(KEY, bytes(blob)) != p


def test_truncated_and_empty_inputs():
    blob = dks.encrypt(KEY, b"hello")
    for n in range(len(blob)):
        with pytest.raises(dks.DKSAuthError):
            dks.decrypt(KEY, blob[:n])
        assert not dks.verify(KEY, blob[:n])
        out, ok = dks.open(KEY, blob[:n])
        assert not ok and len(out) == max(0, n - dks.OVERHEAD)
    with pytest.raises(dks.DKSAuthError):
        dks.decrypt(KEY, b"")
    assert not dks.verify(KEY, b"")
    assert dks.decrypt_decoy(KEY, b"") == b""


def test_appended_data_rejected():
    bad = dks.encrypt(KEY, b"hello") + b"\x00"
    with pytest.raises(dks.DKSAuthError):
        dks.decrypt(KEY, bad)
    assert not dks.verify(KEY, bad)


def test_header_swap_rejected():
    a = dks.encrypt(KEY, b"message A")
    b = dks.encrypt(KEY, b"message B")
    franken = a[:1] + b[1:dks.HEADER_LEN] + a[dks.HEADER_LEN:]
    with pytest.raises(dks.DKSAuthError):
        dks.decrypt(KEY, franken)
    assert not dks.verify(KEY, franken)


# ---------- E. Avalanche and key sensitivity ----------

def test_key_bit_flip_avalanche():
    rng = random.Random(1234)
    fractions = []
    for _ in range(200):
        key = rng.randbytes(32)
        bit = rng.randrange(256)
        k2 = bytearray(key)
        k2[bit // 8] ^= 1 << (bit % 8)
        salt = rng.randbytes(32)
        s1 = dks._state_stream(dks._extract(salt, key), 1024)
        s2 = dks._state_stream(dks._extract(salt, bytes(k2)), 1024)
        fractions.append(hamming_fraction(s1, s2))
    mean = sum(fractions) / len(fractions)
    assert 0.495 < mean < 0.505, mean
    assert min(fractions) > 0.45 and max(fractions) < 0.55


def test_salt_bit_flip_avalanche():
    rng = random.Random(99)
    fractions = []
    for _ in range(200):
        salt = rng.randbytes(32)
        s2 = bytearray(salt)
        bit = rng.randrange(256)
        s2[bit // 8] ^= 1 << (bit % 8)
        key = rng.randbytes(32)
        s1 = dks._state_stream(dks._extract(salt, key), 1024)
        t = dks._state_stream(dks._extract(bytes(s2), key), 1024)
        fractions.append(hamming_fraction(s1, t))
    mean = sum(fractions) / len(fractions)
    assert 0.495 < mean < 0.505, mean


def test_plaintext_bit_flip_maps_to_one_ciphertext_bit():
    """Stream-cipher property: flipping 1 plaintext bit flips exactly 1 ciphertext bit."""
    rng = random.Random(7)
    for _ in range(200):
        p = bytearray(rng.randbytes(256))
        p2 = bytearray(p)
        bit = rng.randrange(256 * 8)
        p2[bit // 8] ^= 1 << (bit % 8)
        c1 = dks._encrypt(KEY, SALT, NONCE, bytes(p))
        c2 = dks._encrypt(KEY, SALT, NONCE, bytes(p2))
        ct1 = c1[dks.HEADER_LEN:-dks.TAG_LEN]
        ct2 = c2[dks.HEADER_LEN:-dks.TAG_LEN]
        assert sum((x ^ y).bit_count() for x, y in zip(ct1, ct2, strict=True)) == 1


def test_tag_avalanche_on_plaintext_bit():
    rng = random.Random(8)
    fractions = []
    for _ in range(200):
        p = bytearray(rng.randbytes(256))
        p2 = bytearray(p)
        bit = rng.randrange(256 * 8)
        p2[bit // 8] ^= 1 << (bit % 8)
        c1 = dks._encrypt(KEY, SALT, NONCE, bytes(p))
        c2 = dks._encrypt(KEY, SALT, NONCE, bytes(p2))
        fractions.append(hamming_fraction(c1[-dks.TAG_LEN:], c2[-dks.TAG_LEN:]))
    mean = sum(fractions) / len(fractions)
    assert 0.46 < mean < 0.54, mean


# ---------- F. Basic state-stream sanity (full SP 800-22 suite lives in test_sp800_22.py) ----------

def test_no_repeated_blocks():
    data = dks._state_stream(PRK, 32 * 10_000)
    blocks = {data[i:i + 32] for i in range(0, len(data), 32)}
    assert len(blocks) == 10_000


def test_different_salts_give_unrelated_streams():
    a = dks._state_stream(dks._extract(os.urandom(32), KEY), 4096)
    b = dks._state_stream(dks._extract(os.urandom(32), KEY), 4096)
    assert abs(hamming_fraction(a, b) - 0.5) < 0.02


def test_ciphertext_looks_random():
    c = dks.encrypt(KEY, bytes(8192))
    assert shannon_entropy_per_byte(c[dks.HEADER_LEN:-dks.TAG_LEN]) > 7.9
