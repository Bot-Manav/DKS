"""Coverage-guided fuzzing of dks.py with Atheris.

Run from the DKS/ package directory, for example:
    python -m verification.fuzz_atheris -max_total_time=300 -artifact_prefix=/tmp/dks_fuzz/

Properties checked on every input:
  * `decrypt()` raises `DKSAuthError` on any invalid blob and returns exact plaintext otherwise.
  * `open()` and `decrypt_decoy()` return bytes of length max(0, len(blob) - OVERHEAD).
  * Round trip with arbitrary AAD succeeds cleanly.
  * Any single-bit flip makes `verify()` False, `decrypt()` raise, and never returns plaintext.
  * Arbitrary bytes must not authenticate (an accepted random blob would be a forgery).
"""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    import dks


def one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    key = fdp.ConsumeBytes(32).ljust(32, b"\x00")
    aad = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 64))

    if fdp.ConsumeBool():
        pt = fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 2048))
        blob = dks.encrypt(key, pt, aad=aad)
        assert len(blob) == len(pt) + dks.OVERHEAD
        assert dks.verify(key, blob, aad=aad)
        assert dks.decrypt(key, blob, aad=aad) == pt
        assert dks.open(key, blob, aad=aad) == (pt, True)

        idx = fdp.ConsumeIntInRange(0, len(blob) - 1)
        bit = fdp.ConsumeIntInRange(0, 7)
        mutated = bytearray(blob)
        mutated[idx] ^= 1 << bit
        mutated_b = bytes(mutated)
        assert not dks.verify(key, mutated_b, aad=aad)
        try:
            dks.decrypt(key, mutated_b, aad=aad)
            raise AssertionError("tampered blob decrypted without raising DKSAuthError")
        except dks.DKSAuthError:
            pass
        out = dks.decrypt_decoy(key, mutated_b, aad=aad)
        assert isinstance(out, bytes)
        assert len(out) == max(0, len(mutated_b) - dks.OVERHEAD)
        if len(pt) >= 8:
            assert out != pt
    else:
        blob = fdp.ConsumeBytes(fdp.remaining_bytes())
        out, ok = dks.open(key, blob, aad=aad)
        assert isinstance(out, bytes)
        assert not ok, "random bytes authenticated: forgery"
        assert len(out) == max(0, len(blob) - dks.OVERHEAD)
        try:
            dks.decrypt(key, blob, aad=aad)
            raise AssertionError("random bytes decrypted without raising DKSAuthError")
        except dks.DKSAuthError:
            pass

    try:
        dks.encrypt(fdp.ConsumeBytes(fdp.ConsumeIntInRange(0, 40)), b"x")
    except ValueError:
        pass


def main() -> None:
    atheris.Setup(sys.argv, one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
