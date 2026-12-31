# Verification: results and how to reproduce them

Prior recorded results in `verification/results/` and `results/` were produced on **DKS v3** in a
Linux environment (2 cores, Python 3). They have **not** been re-run on v4 where `cryptography` or
optional Linux tools are absent.

**None of this makes DKS a standard or reviewed construction. Use it at your own risk.**

## Setup (run from inside `DKS/`)

```bash
pip install -e ".[dev]"
# Optional statistical dependencies:
pip install -e ".[stats]"
# Optional Linux tools (Dieharder / Atheris):
pip install atheris
sudo apt install dieharder
```

## Commands for DKS v4

| # | Check | Command (from `DKS/`) | Notes |
|---|---|---|---|
| 1 | Core unit, vector, and property tests | `python -m pytest -q` | Does not require `nistrng`/`numpy`/`scipy` (SP 800-22 lives in `test_sp800_22.py`) |
| 2 | Reference implementation self-test (RFC 8439, RFC 5869, v4 KAT/decoy) | `python -I verification/dks_ref_selftest.py` | Pure stdlib — runs without `cryptography` |
| 3 | Reference vs `dks.py` cross-check | `python -m verification.crosscheck 20000` | Verifies v4 ciphertext, AAD, `DKSAuthError`, `open()`, and decoy bytes |
| 4 | Differential fuzz of primitives | `python -m verification.fuzz_primitives 50000` | Compares pure-stdlib ChaCha20-Poly1305 & HKDF against `cryptography` |
| 5 | Coverage-guided fuzz of `dks.py` | `python -m verification.fuzz_atheris -max_total_time=300` | Tests `decrypt()`, `open()`, `decrypt_decoy()`, and `aad` |
| 6 | Timing probe (dudect-style, run alone) | `python -m verification.timing` | Probes `decrypt_decoy()` / `encrypt()`. Python is not constant-time |
| 7 | Chain vs plain HKDF cost | `python -m verification.chain_vs_hkdf` | Measures relative overhead of the length-indexed chain |
| 8 | Dieharder (256 MB streams) | `python -m verification.gen_stream dks 256 dks.bin && DH_TIMEOUT=600 bash verification/dieharder_run.sh dks.bin dh.log` | Test 200 (`rgb_bitdist`) now passes `-n "${DH_NTUPLE:-1}"` |
| 9 | SP 800-22 (30 × 2,000,000 bits) | `python sp800_22_run.py dks 30` and `python sp800_22_run.py urandom 30` | Set `DKS_SP800_22_REF` for the 5 external reference tests |

## Prior Recorded Results (DKS v3, checked into `verification/results/`)

| Check | Recorded v3 result |
|---|---|
| `pytest -q` | 617 passed |
| `dks_ref_selftest.py` | passed |
| `crosscheck 20000` | Wycheproof 316/316 & 83/83; valid 20000/20000; failure 20000/20000; `ALL MATCH` |
| `fuzz_primitives 50000` | 0 mismatches |
| `fuzz_atheris` (300 s) | 1,512,288 runs, no crash or property violation |
| `timing.py` (60,000/class) | 5/7 comparisons: no evidence of leak; valid vs tampered `t=-7.3` (`-137 ns`) and valid vs wrong key `t=-6.2` (`-160 ns`). **Note:** The previous explanation attributing this solely to the returned flag was inaccurate — `dks.decrypt()` in v3 returned only bytes, not the flag. In Python, small timing differences between valid and invalid paths can arise from interpreter overhead, branch prediction, data caching, or CPython big-integer limb sizing inside `_select()`. Python cannot guarantee constant-time execution. |
| `chain_vs_hkdf` | Chain is 17×–254× slower than plain HKDF |
| Dieharder (256 MB) | DKS: 52 PASSED, 1 WEAK (`marsaglia_tsang_gcd`), 1 FAILED (`rgb_minimum_distance`); `os.urandom`: 52 PASSED, 2 FAILED (same two). Test 200 failed to start in v3 because `-n <ntuple>` was omitted (fixed in `dieharder_run.sh`) |
| Dieharder `rgb_minimum_distance` (4 GB streamed) | FAILED on `os.urandom` too (indicates a test/build issue, not evidence about DKS) |
| SP 800-22 (30 × 2,000,000 bits) | DKS 2/39 below proportion threshold, `os.urandom` 4/39 below threshold; inconclusive |

## What these results do and do not show

- They verify conformance to the written spec, standard test vectors, and absence of crashes in tested inputs.
- They do **not** prove cryptographic security. Statistical tests cannot prove an encryption scheme secure.
- `dks_ref.py` was written within the same project from the same spec (not an independent team).
- `verification/DESIGN_ANALYSIS.md` is an unreviewed draft covering the v3 design (its structural observations about the length-indexed chain apply equally to v4).

## Still needed

Independent cryptographer review, a verified formal proof, official NIST STS with 1,000+ sequences,
TestU01 BigCrush, constant-time implementation/verification in a compiled language, and public cryptanalysis.
