"""Throughput and peak-memory comparison: DKS v4 vs AES-256-GCM vs ChaCha20-Poly1305."""

from __future__ import annotations

import os
import time
import tracemalloc

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

import dks

KEY = os.urandom(32)
SIZES = [1024, 64 * 1024, 1024 * 1024]

AES_CIPHER = AESGCM(KEY)
CHACHA_CIPHER = ChaCha20Poly1305(KEY)


def bench(fn, min_time: float = 0.5, warmup: int = 10) -> float:
    for _ in range(warmup):
        fn()
    n = 0
    start = time.perf_counter()
    while True:
        fn()
        n += 1
        elapsed = time.perf_counter() - start
        if elapsed >= min_time:
            break
    return n / elapsed


def peak_kb(fn) -> float:
    tracemalloc.start()
    fn()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return peak / 1024.0


if __name__ == "__main__":
    print(
        f"{'size':>9} {'enc MB/s':>10} {'dec MB/s':>10} {'open MB/s':>10} "
        f"{'ver MB/s':>10} {'AES MB/s':>10} {'ChaCha MB/s':>12} {'enc KiB':>9} {'open KiB':>9}"
    )
    for size in SIZES:
        data = os.urandom(size)
        blob = dks.encrypt(KEY, data)
        enc_rate = bench(lambda data=data: dks.encrypt(KEY, data), min_time=1.0)
        dec_rate = bench(lambda blob=blob: dks.decrypt(KEY, blob), min_time=1.0)
        open_rate = bench(lambda blob=blob: dks.open(KEY, blob), min_time=1.0)
        ver_rate = bench(lambda blob=blob: dks.verify(KEY, blob), min_time=1.0)
        aes_rate = bench(lambda data=data: AES_CIPHER.encrypt(os.urandom(12), data, None))
        chacha_rate = bench(lambda data=data: CHACHA_CIPHER.encrypt(os.urandom(12), data, None))
        mb = size / 1e6
        enc_mem = peak_kb(lambda data=data: dks.encrypt(KEY, data))
        open_mem = peak_kb(lambda blob=blob: dks.open(KEY, blob))
        print(
            f"{size:>9} {enc_rate * mb:>10.3f} {dec_rate * mb:>10.3f} {open_rate * mb:>10.3f} "
            f"{ver_rate * mb:>10.3f} {aes_rate * mb:>10.1f} {chacha_rate * mb:>12.1f} "
            f"{enc_mem:>9.1f} {open_mem:>9.1f}"
        )
