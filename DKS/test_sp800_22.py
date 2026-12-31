"""Optional NIST SP 800-22 Rev 1a statistical tests (requires nistrng, numpy, scipy)."""

from __future__ import annotations

import random

import pytest

pytest.importorskip("nistrng")
pytest.importorskip("numpy")
pytest.importorskip("scipy")

import dks  # noqa: E402
import sp800_22  # noqa: E402

KEY = bytes(range(32))
SALT = bytes(range(32))
PRK = dks._extract(SALT, KEY)


def _lfsr(n: int, taps: list[int], init: list[int]) -> list[int]:
    s = list(init)
    while len(s) < n:
        s.append(sum(s[-t] for t in taps) & 1)
    return s


@pytest.mark.parametrize(
    "taps,init,n,expected",
    [
        ([2, 5], [1, 0, 0, 1, 1], 60, 5),
        ([3, 8], [1, 0, 1, 1, 0, 0, 1, 0], 80, 8),
    ],
)
def test_berlekamp_massey_known_lfsr(taps, init, n, expected):
    """Validates the linear complexity routine on sequences whose complexity is known.

    nistrng's own routine fails this (it reports 30 for the first case).
    """
    assert sp800_22.berlekamp_massey_gf2(_lfsr(n, taps, init)) == expected


def test_linear_complexity_rejects_too_short_input():
    with pytest.raises(ValueError, match="at least"):
        sp800_22.linear_complexity_test([0, 1] * 100)


def test_linear_complexity_on_fixed_random_passes():
    bits = sp800_22.bits_from_bytes(random.Random(42).randbytes(125_000))
    p, ok = sp800_22.linear_complexity_test(bits)
    assert ok, p


@pytest.fixture(scope="module")
def sp800_22_results():
    """One 1,000,000-bit DKS state-stream sequence through every available test."""
    stream = dks._state_stream(PRK, 125_000)
    return sp800_22.run_battery(sp800_22.bits_from_bytes(stream))


@pytest.mark.slow
def test_sp800_22_battery_returns_valid_p_values(sp800_22_results):
    """Single sequence checks harness health and p-value bounds only."""
    eligible = [r for r in sp800_22_results if r["eligible"]]
    assert len(eligible) >= 10, [r["name"] for r in sp800_22_results if not r["eligible"]]
    assert all(0.0 <= r["p"] <= 1.0 for r in eligible)
    assert any(r["name"] == "Linear Complexity" for r in eligible)


@pytest.mark.slow
def test_sp800_22_harness_rejects_bad_data():
    """Negative control: a periodic sequence must fail somewhere."""
    bad = bytes([0b10101010]) * 125_000
    results = sp800_22.run_battery(sp800_22.bits_from_bytes(bad))
    assert any(r["eligible"] and not r["passed"] for r in results)
