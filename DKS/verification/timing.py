"""dudect-style timing probe for dks.py (Python, so noisy and only indicative).

Run from the DKS/ package directory:
    python -m verification.timing            # 60000 measurements per class
    python -m verification.timing 200000

Tests the explicit uniform-result decoy path (`decrypt_decoy()` / `open()`).
Note: pure Python cannot guarantee constant-time execution. Differences in
valid vs invalid timings can arise from interpreter overhead, branch/data
caching, or CPython bigint limb sizes inside `_select()`.
"""

from __future__ import annotations

import argparse
import math
import os
import random
import time

import dks

CROPS = [100, 99, 95, 90, 80]


def welch_t(a: list[int], b: list[int]) -> tuple[float, float]:
    na, nb = len(a), len(b)
    ma, mb = sum(a) / na, sum(b) / nb
    va = sum((x - ma) ** 2 for x in a) / (na - 1)
    vb = sum((x - mb) ** 2 for x in b) / (nb - 1)
    denom = math.sqrt(va / na + vb / nb)
    if denom == 0.0:
        return 0.0, ma - mb
    return (ma - mb) / denom, ma - mb


def percentile(values: list[int], pct: float) -> int:
    s = sorted(values)
    return s[min(len(s) - 1, int(len(s) * pct / 100))]


def measure(fn_a, fn_b, n: int, rng: random.Random) -> tuple[float, float]:
    """fn_a, fn_b are zero-argument callables. Returns (max |t|, mean difference in ns)."""
    ta: list[int] = []
    tb: list[int] = []
    order = [0] * n + [1] * n
    rng.shuffle(order)
    for _ in range(500):
        fn_a()
        fn_b()
    for cls in order:
        f = fn_b if cls else fn_a
        t0 = time.perf_counter_ns()
        f()
        dt = time.perf_counter_ns() - t0
        (tb if cls else ta).append(dt)
    best_t, best_diff = 0.0, 0.0
    combined = ta + tb
    for crop in CROPS:
        lim = percentile(combined, crop)
        a = [x for x in ta if x <= lim]
        b = [x for x in tb if x <= lim]
        if len(a) < 100 or len(b) < 100:
            continue
        t, diff = welch_t(a, b)
        if abs(t) > abs(best_t):
            best_t, best_diff = t, diff
    return best_t, best_diff


def main() -> int:
    parser = argparse.ArgumentParser(description="dudect-style timing probe for DKS v4.")
    parser.add_argument("n", nargs="?", type=int, default=60000, help="Measurements per class")
    args = parser.parse_args()
    if args.n < 200:
        parser.error("n must be >= 200")
    n = args.n
    rng = random.Random(int(os.environ.get("DKS_TIMING_SEED", "4242")))
    key = os.urandom(32)
    msg = os.urandom(1024)
    good = dks.encrypt(key, msg)
    bad_tag_last = bytearray(good)
    bad_tag_last[-1] ^= 1
    bad_tag_last_b = bytes(bad_tag_last)
    bad_tag_first = bytearray(good)
    bad_tag_first[-dks.TAG_LEN] ^= 1
    bad_tag_first_b = bytes(bad_tag_first)
    wrong_key = os.urandom(32)

    key_zero, key_ones = bytes(32), b"\xff" * 32
    blob_zero = dks.encrypt(key_zero, msg)
    blob_ones = dks.encrypt(key_ones, msg)
    pt_zero, pt_rand = bytes(1024), os.urandom(1024)
    b_pt_zero = dks.encrypt(key, pt_zero)
    b_pt_rand = dks.encrypt(key, pt_rand)

    tests = [
        ("valid vs tampered (decrypt_decoy)", "indicative (Python not CT)",
         lambda: dks.decrypt_decoy(key, good), lambda: dks.decrypt_decoy(key, bad_tag_last_b)),
        ("valid vs wrong key (decrypt_decoy)", "indicative (Python not CT)",
         lambda: dks.decrypt_decoy(key, good), lambda: dks.decrypt_decoy(wrong_key, good)),
        ("tag mismatch first vs last byte (decrypt_decoy)", "should show no leak",
         lambda: dks.decrypt_decoy(key, bad_tag_first_b), lambda: dks.decrypt_decoy(key, bad_tag_last_b)),
        ("tampered vs wrong key (decrypt_decoy)", "should show no leak",
         lambda: dks.decrypt_decoy(key, bad_tag_last_b), lambda: dks.decrypt_decoy(wrong_key, good)),
        ("all-zero vs all-ones key (decrypt_decoy)", "should show no leak",
         lambda: dks.decrypt_decoy(key_zero, blob_zero), lambda: dks.decrypt_decoy(key_ones, blob_ones)),
        ("all-zero vs random plaintext (decrypt_decoy)", "should show no leak",
         lambda: dks.decrypt_decoy(key, b_pt_zero), lambda: dks.decrypt_decoy(key, b_pt_rand)),
        ("all-zero vs all-ones key (encrypt)", "should show no leak",
         lambda: dks.encrypt(key_zero, msg), lambda: dks.encrypt(key_ones, msg)),
    ]
    print(f"{n} measurements per class, 1024-byte message\n")
    for name, expect, fa, fb in tests:
        t, diff = measure(fa, fb, n, rng)
        verdict = "no evidence" if abs(t) < 4.5 else ("LEAK (clear)" if abs(t) > 10 else "possible")
        print(f"{name:55s} t={t:8.1f}  mean diff={diff:9.0f} ns  {verdict:13s} [{expect}]")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
