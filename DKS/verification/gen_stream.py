"""Write a binary stream for external statistical batteries (Dieharder, TestU01).

Run from the DKS/ package directory:
    python -m verification.gen_stream dks 1024 out.bin
    python -m verification.gen_stream urandom 1024 - | dieharder -g 200 -d 201

The DKS stream is the concatenation of 4 MiB key-state chains, each from a fresh key and salt
(derived from a fixed seed so the file is reproducible).
"""

from __future__ import annotations

import argparse
import os
import random
import sys

import dks

SEGMENT = 4 * 1024 * 1024


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate a reproducible stream for statistical batteries.")
    parser.add_argument("kind", choices=["dks", "urandom"], help="Stream source")
    parser.add_argument("mb", type=int, help="Stream size in MiB (>= 1)")
    parser.add_argument("out", help="Output file path, or '-' for stdout")
    args = parser.parse_args()
    if args.mb < 1:
        parser.error("mb must be >= 1")
    return args


def _write_stream(kind: str, total: int, stream) -> int:
    rng = random.Random(20261102)
    written = 0
    while written < total:
        n = min(SEGMENT, total - written)
        if kind == "dks":
            prk = dks._extract(rng.randbytes(32), rng.randbytes(32))
            chunk = dks._state_stream(prk, n)
        else:
            chunk = os.urandom(n)
        stream.write(chunk)
        written += n
    stream.flush()
    return written


def main() -> int:
    args = _parse_args()
    total = args.mb * 1024 * 1024
    try:
        if args.out == "-":
            _write_stream(args.kind, total, sys.stdout.buffer)
        else:
            with open(args.out, "wb") as f:
                written = _write_stream(args.kind, total, f)
            print(f"wrote {written} bytes to {args.out}")
    except BrokenPipeError:
        # Downstream consumer (e.g. dieharder reading from stdin) finished early.
        try:
            sys.stdout.flush()
        except BrokenPipeError:
            pass
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
