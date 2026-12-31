"""Hypothesis property-based tests for DKS v4."""

from __future__ import annotations

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st

import dks

keys = st.binary(min_size=dks.KEY_LEN, max_size=dks.KEY_LEN)
messages = st.binary(max_size=512)
aads = st.binary(max_size=128)


@settings(max_examples=200, deadline=None)
@given(keys, messages, aads)
def test_roundtrip_property(key, msg, aad):
    blob = dks.encrypt(key, msg, aad=aad)
    assert dks.verify(key, blob, aad=aad)
    assert dks.decrypt(key, blob, aad=aad) == msg
    assert dks.open(key, blob, aad=aad) == (msg, True)
    assert dks.decrypt_decoy(key, blob, aad=aad) == msg


@settings(max_examples=200, deadline=None)
@given(keys, keys, messages, aads)
def test_wrong_key_property(key, other, msg, aad):
    assume(key != other)
    blob = dks.encrypt(key, msg, aad=aad)
    with pytest.raises(dks.DKSAuthError):
        dks.decrypt(other, blob, aad=aad)
    assert not dks.verify(other, blob, aad=aad)
    out, ok = dks.open(other, blob, aad=aad)
    assert not ok
    assert len(out) == len(msg)
    assert dks.decrypt_decoy(other, blob, aad=aad) == out


@settings(max_examples=200, deadline=None)
@given(keys, messages, aads, st.data())
def test_single_flip_property(key, msg, aad, data):
    blob = bytearray(dks.encrypt(key, msg, aad=aad))
    idx = data.draw(st.integers(min_value=0, max_value=len(blob) - 1))
    bit = data.draw(st.integers(min_value=0, max_value=7))
    blob[idx] ^= 1 << bit
    tampered = bytes(blob)
    with pytest.raises(dks.DKSAuthError):
        dks.decrypt(key, tampered, aad=aad)
    assert not dks.verify(key, tampered, aad=aad)
    out, ok = dks.open(key, tampered, aad=aad)
    assert not ok
    assert len(out) == max(0, len(tampered) - dks.OVERHEAD)


@settings(max_examples=200, deadline=None)
@given(keys, messages, aads, aads)
def test_wrong_aad_property(key, msg, aad, other_aad):
    assume(aad != other_aad)
    blob = dks.encrypt(key, msg, aad=aad)
    with pytest.raises(dks.DKSAuthError):
        dks.decrypt(key, blob, aad=other_aad)
    assert not dks.verify(key, blob, aad=other_aad)


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=200), aads)
def test_arbitrary_blob_decoy_never_raises(blob, aad):
    key = b"k" * dks.KEY_LEN
    out, ok = dks.open(key, blob, aad=aad)
    assert isinstance(out, bytes)
    assert len(out) == max(0, len(blob) - dks.OVERHEAD)
    assert dks.decrypt_decoy(key, blob, aad=aad) == out
    if not ok:
        with pytest.raises(dks.DKSAuthError):
            dks.decrypt(key, blob, aad=aad)
    else:
        assert len(blob) >= dks.OVERHEAD
