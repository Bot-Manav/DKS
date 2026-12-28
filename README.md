# DKS — Dynamic Key-State Encryption (v3)

An experimental **research prototype** exploring a length-indexed HMAC key-state chain placed between HKDF-SHA256 and ChaCha20-Poly1305. **Not a standard, reviewed, or safe replacement for AES-GCM, ChaCha20-Poly1305, or HKDF.**

> **Warning — Read before use**
>
> - **Research prototype only.** It has **not** been reviewed by a cryptographer.
> - **Non-standard core mechanism.** The HMAC key-state chain is not part of any cryptographic standard, and no formal security proof exists for it.
> - **Do not use for real data.** Do not protect secrets, credentials, financial data, or personal information with this code. Use standard, audited libraries directly (e.g., `cryptography`'s AES-256-GCM or ChaCha20-Poly1305 with HKDF).
> - Provided under the [MIT License](LICENSE) **as is**, without warranty of any kind.

---

## Problem Statement

This project started from an experimental question: *what happens if a master key does not derive a message key directly, and instead drives a one-way state chain whose final state depends on the message length before feeding an AEAD cipher?*

Rather than claiming superiority over established primitives, this repository implements the construction cleanly, pairs it with standard building blocks (HKDF-SHA256, HMAC-SHA256, ChaCha20-Poly1305, PBKDF2-HMAC-SHA256), writes down an explicit specification ([DKS/SPEC.md](DKS/SPEC.md)) and compliance matrix ([DKS/REQUIREMENTS.md](DKS/REQUIREMENTS.md)), and tests honestly whether the chain provides any practical or provable benefit over plain HKDF.

---

## What It Really Does

DKS v3 is a Python library implementing authenticated encryption with an experimental length-indexed key schedule:

- **Per-message setup:** Generates a fresh 32-byte random `salt` and 12-byte random `nonce` via `os.urandom()`, forming a 45-byte header (`0x03 || salt || nonce`). Total blob overhead is **61 bytes** (45-byte header + 16-byte Poly1305 tag).
- **Non-standard HMAC key-state chain:**
  - `PRK = HMAC-SHA256(key=salt, data=K)` (HKDF-Extract, RFC 5869 §2.2)
  - `S_0 = HKDF-Expand(PRK, "DKS-v3 state", 32)` (RFC 5869 §2.3)
  - `S_{i+1} = HMAC-SHA256(S_i, "DKS-v3 ratchet" || uint64_be(i))` for `steps = ceil((len(plaintext) + 16) / 32)`
  - `MK = HKDF-Expand(S_steps, "DKS-v3 message key", 32)`
- **Standard AEAD:** Encrypts the plaintext with ChaCha20-Poly1305 (RFC 8439) using `MK`, `nonce`, and the 45-byte header as authenticated associated data (AAD).
- **Verification & decoy-return failure mode (non-standard):** `verify(key, blob)` returns `True` only if the blob is well-formed and the recomputed 128-bit tag matches via `hmac.compare_digest`. On failure (wrong key, wrong version, truncated, or tampered blob), `decrypt(key, blob)` does **not** raise an exception — it returns deterministic gibberish (`decoy`) of length `max(0, len(blob) - 61)` generated from a ChaCha20 keystream keyed by `HKDF-Expand(PRK, "DKS-v3 decoy", 32)` with a zero nonce and counter 0. See deviation D1 in [DKS/REQUIREMENTS.md](DKS/REQUIREMENTS.md).
- **Password key derivation:** `derive_master_key(password, kdf_salt, iterations=600_000)` derives a 256-bit key using PBKDF2-HMAC-SHA256. It enforces `PASSWORD_MIN_CHARS = 20`, `PBKDF_MIN_SALT_LEN = 16` bytes, and `PBKDF_MIN_ITERATIONS = 1000` (NIST SP 800-132 floor). The caller must store `kdf_salt` and `iterations` separately.
- **No GUI:** This is a Python library and verification harness; there is no web app or UI, so no UI screenshot is included.

**Honest finding on the key-state chain:** As documented in [DKS/verification/DESIGN_ANALYSIS.md](DKS/verification/DESIGN_ANALYSIS.md), the chain reads only `(K, salt, len(plaintext) + 16)` — it **never** reads message content. Unrolled, it is a length-indexed key schedule `MK = F(K, salt, steps)`. A plain `HKDF-Expand(PRK, label || uint64_be(steps))` takes the same inputs and is **17.0x to 254.0x faster** in the checked-in key-derivation benchmark ([DKS/verification/results/chain_vs_hkdf.txt](DKS/verification/results/chain_vs_hkdf.txt)). The security properties come from HMAC-SHA256, HKDF, and ChaCha20-Poly1305, not from the chain.

### Usage Example

```python
import os
import dks  # run from inside the DKS/ directory or after editable install

key = os.urandom(32)                       # 256-bit random master key
blob = dks.encrypt(key, b"hello")          # version || salt || nonce || ct || tag
assert dks.verify(key, blob)               # True only for right key and untampered blob
plaintext = dks.decrypt(key, blob)         # b'hello' (or decoy bytes on failure)

# Deriving a 256-bit key from a passphrase (caller must store salt and iterations)
kdf_salt = os.urandom(16)
pw_key = dks.derive_master_key("a passphrase of at least twenty chars", kdf_salt)
```

---

## Tech Stack

Verified from [DKS/pyproject.toml](DKS/pyproject.toml) and repository source files:

- **Language:** Python `>=3.10`
- **Runtime dependency:** `cryptography>=42` (ChaCha20-Poly1305, ChaCha20, HKDFExpand, PBKDF2HMAC, SHA-256)
- **Dev / test dependencies (optional):** `pytest>=8`, `hypothesis>=6`, `nistrng>=1.2`, `numpy`, `scipy`, `ruff`, `mypy`, `bandit`
- **Additional verification tools (used in prior Linux benchmark runs, not in `pyproject.toml`):** `atheris` (coverage-guided fuzzer), `dieharder` (statistical test suite), optional external GPL-3.0 `dj-on-github/sp800_22_tests` reference (not vendored; configured via `DKS_SP800_22_REF`)
- **Test vectors:** Wycheproof JSON test vectors vendored under `DKS/vectors/` under Apache-2.0 ([DKS/vectors/WYCHEPROOF_LICENSE](DKS/vectors/WYCHEPROOF_LICENSE)):
  - [DKS/vectors/chacha20_poly1305_test.json](DKS/vectors/chacha20_poly1305_test.json) (325 tests)
  - [DKS/vectors/hkdf_sha256_test.json](DKS/vectors/hkdf_sha256_test.json) (86 tests)
  - [DKS/vectors/hmac_sha256_test.json](DKS/vectors/hmac_sha256_test.json) (174 tests)

---

## Repository Structure

Note: The Python package and documentation live inside the nested `DKS/` subdirectory.

| Path | Purpose |
|---|---|
| [LICENSE](LICENSE) | MIT License (Copyright 2026 Dedakiya Manavkumar Divyeshbhai) |
| [DKS/dks.py](DKS/dks.py) | Core implementation: `encrypt`, `decrypt`, `verify`, `derive_master_key`, `hkdf` |
| [DKS/pyproject.toml](DKS/pyproject.toml) | Package metadata and dependency declarations (`dks` v0.3.0) |
| [DKS/pytest.ini](DKS/pytest.ini) | Pytest configuration (`-m "not slow"` default) |
| [DKS/SPEC.md](DKS/SPEC.md) | Exact construction, encodings, failure semantics, and security goals |
| [DKS/REQUIREMENTS.md](DKS/REQUIREMENTS.md) | Standards compliance matrix and documented deviations (D1–D5) |
| [DKS/VERIFICATION.md](DKS/VERIFICATION.md) | Verification commands and summary of prior Linux runs |
| [DKS/test_dks.py](DKS/test_dks.py) | Wycheproof, RFC requirements, KAT, failure-mode, avalanche, and SP 800-22 tests |
| [DKS/test_properties.py](DKS/test_properties.py) | Hypothesis property-based tests |
| [DKS/bench.py](DKS/bench.py) | Throughput benchmark vs AES-256-GCM and ChaCha20-Poly1305 |
| [DKS/sp800_22.py](DKS/sp800_22.py) | SP 800-22 harness (`nistrng`, corrected Linear Complexity, optional external ref) |
| [DKS/sp800_22_run.py](DKS/sp800_22_run.py) | Multi-sequence SP 800-22 runner against an `os.urandom` control |
| [DKS/results/](DKS/results/) | Checked-in 30-sequence SP 800-22 JSON outputs ([dks](DKS/results/sp800_22_dks.json), [urandom](DKS/results/sp800_22_urandom.json)) |
| [DKS/verification/](DKS/verification/) | Reference implementation ([dks_ref.py](DKS/verification/dks_ref.py)), fuzzers, timing probe, Dieharder script, and [DESIGN_ANALYSIS.md](DKS/verification/DESIGN_ANALYSIS.md) |
| [DKS/verification/results/](DKS/verification/results/) | Checked-in benchmark, crosscheck, fuzz, timing, and Dieharder log evidence |
| [DKS/vectors/](DKS/vectors/) | Vendored Wycheproof test vectors (Apache-2.0) |

---

## Setup & Commands

The package root is `DKS/`. Run commands from inside that directory:

```bash
cd DKS
pip install -e ".[dev]"

pytest -q                      # fast suite (excludes slow SP 800-22 marker)
pytest -q -m slow -s           # SP 800-22 checks (marked ~8 min in pytest.ini)
ruff check .
mypy --ignore-missing-imports dks.py sp800_22.py
bandit -q -r dks.py sp800_22.py
python bench.py
```

For full 15-test SP 800-22 coverage (5 tests rely on an external GPL-3.0 reference not vendored in this MIT repo), clone `dj-on-github/sp800_22_tests` and set the `DKS_SP800_22_REF` environment variable to its path before running `python sp800_22_run.py`.

### Verification Status in This Cleanup Environment

- **Tested in this cleanup environment (Windows, Python 3.15.2):** `python -m py_compile` passed on all **15 / 15** `.py` files across `DKS/`.
- **Not re-run in this cleanup environment:** `pytest`, `ruff`, `mypy`, `bandit`, `bench.py`, `sp800_22_run.py`, `atheris` fuzzing, `timing.py`, `crosscheck.py`, and `dieharder` were **not** re-executed here (optional dependencies/Linux tools not installed in this environment). Any numbers cited below come directly from the checked-in output files or the author's prior Linux run documented in [DKS/VERIFICATION.md](DKS/VERIFICATION.md).

---

## Checked-In Benchmark & Verification Evidence

The following artifacts are checked into the repository for reproducibility (prior Linux environment, 2 cores, Python 3, per [DKS/VERIFICATION.md](DKS/VERIFICATION.md)):

| Check | Evidence File | Recorded Result |
|---|---|---|
| Chain vs plain HKDF cost | [DKS/verification/results/chain_vs_hkdf.txt](DKS/verification/results/chain_vs_hkdf.txt) | Chain takes **96.5%–99.6%** of encrypt time; plain HKDF would be **17.0x** (1 KiB), **195.9x** (64 KiB), **254.0x** (1 MiB), **205.9x** (8 MiB) faster |
| Reference vs `dks.py` crosscheck | [DKS/verification/results/crosscheck_20000.txt](DKS/verification/results/crosscheck_20000.txt) | Wycheproof ChaCha20-Poly1305 **316/316**, HKDF-SHA256 **83/83**, valid **20,000/20,000**, failure (flag + decoy bytes) **20,000/20,000** — `ALL MATCH` (also see [before](DKS/verification/results/crosscheck_before_spec_fix.txt) and [after](DKS/verification/results/crosscheck_after_spec_fix.txt) spec fix) |
| Primitive differential fuzz | [DKS/verification/results/fuzz_primitives_50000.txt](DKS/verification/results/fuzz_primitives_50000.txt) | **50,000** iterations, **0** mismatches |
| Atheris coverage-guided fuzz | [DKS/verification/results/fuzz_atheris_300s.txt](DKS/verification/results/fuzz_atheris_300s.txt) | **1,512,288** runs in 301 s (`max_len` default 4096 bytes), no crash or property violation |
| Python dudect-style timing probe | [DKS/verification/results/timing.txt](DKS/verification/results/timing.txt) | 60,000 measurements/class (1024 B): 5 of 7 comparisons show no evidence of leak; valid vs tampered (`t=-7.3`, `-137 ns`) and valid vs wrong key (`t=-6.2`, `-160 ns`) differ as expected |
| Dieharder (256 MB DKS stream) | [DKS/verification/results/dieharder_dks.log](DKS/verification/results/dieharder_dks.log) | **52 PASSED**, **1 WEAK** (`marsaglia_tsang_gcd`), **1 FAILED** (`rgb_minimum_distance`) — **inconclusive** |
| Dieharder (256 MB `os.urandom` control) | [DKS/verification/results/dieharder_urandom.log](DKS/verification/results/dieharder_urandom.log) | **52 PASSED**, **0 WEAK**, **2 FAILED** (`marsaglia_tsang_gcd`, `rgb_minimum_distance`) — same tests failed on control |
| Dieharder `rgb_minimum_distance` (4 GB DKS) | [DKS/verification/results/dieharder_rgb_min_dist_dks_4GB.log](DKS/verification/results/dieharder_rgb_min_dist_dks_4GB.log) | **1 FAILED** (`rgb_minimum_distance`) |
| Dieharder `rgb_minimum_distance` (4 GB `os.urandom`) | [DKS/verification/results/dieharder_rgb_min_dist_urandom_4GB.log](DKS/verification/results/dieharder_rgb_min_dist_urandom_4GB.log) | **1 FAILED** (`rgb_minimum_distance`) — indicates a test/build issue, not evidence about DKS |
| SP 800-22 (30 × 2,000,000 bits, α=0.01) | [DKS/results/sp800_22_dks.json](DKS/results/sp800_22_dks.json), [DKS/results/sp800_22_urandom.json](DKS/results/sp800_22_urandom.json) | DKS: **2/39** entries below proportion threshold `0.9355` (`Linear Complexity` 28/30, `Random Excursion Variant state 14` 28/30); `os.urandom`: **4/39** entries at 28/30. All 39 uniformity checks passed. **Inconclusive** (not a clean pass) |

Additional results reported in [DKS/VERIFICATION.md](DKS/VERIFICATION.md) (no separate raw log committed, not re-run in this cleanup environment):
- `python3 -m pytest -q`: **617 passed**
- `python3 -I verification/dks_ref_selftest.py`: reported passing
- Stream generation logs are checked into [DKS/verification/results/gen_stream_dks.txt](DKS/verification/results/gen_stream_dks.txt) and [DKS/verification/results/gen_stream_urandom.txt](DKS/verification/results/gen_stream_urandom.txt).

Statistical randomness tests check generator output properties only — they **cannot** prove a cryptosystem is secure.

---

## Security Notes

- **Not a replacement for standard cryptography:** For any real application, use standard AEAD ciphers (AES-256-GCM or ChaCha20-Poly1305) with standard key derivation (HKDF / Argon2id or PBKDF2 with modern iteration counts) directly from vetted libraries.
- **Decoy return on failure (`decrypt()`):** Returning gibberish instead of raising an exception (deviation D1) can silently propagate corrupt data if callers forget to check `verify()`. Meanwhile, `verify()` explicitly exposes a validity oracle.
- **`PBKDF_MIN_ITERATIONS = 1000` floor:** `derive_master_key()` defaults to `600_000` iterations (PBKDF2-HMAC-SHA256) but only enforces a hard minimum of `1,000` (from NIST SP 800-132 §5.2). Callers passing low iteration counts drastically weaken brute-force resistance, and PBKDF2 adds work rather than entropy for weak passwords.
- **Python timing & big-int limitations:** `_select()` masks outputs using Python arbitrary-precision integers (with a leading `0x01` byte to mitigate limb-dropping for all-zero plaintexts), and `_open()` recomputes the decoy on every call and uses `hmac.compare_digest`. However, **Python cannot guarantee constant-time execution**, and valid vs invalid decrypts still show a measurable ~137–160 ns mean difference in [DKS/verification/results/timing.txt](DKS/verification/results/timing.txt).
- **Memory erasure:** `_wipe()` zeroes mutable `bytearray` state buffers, but Python immutable `bytes` objects cannot be reliably wiped from memory.
- **Environment variables:** No secrets or API keys are required. Only the optional `DKS_SP800_22_REF` path variable is read by the SP 800-22 comparison runner.

---

## Known Limitations

- **No formal proof or independent cryptanalysis:** Only an unreviewed reduction sketch exists in [DKS/verification/DESIGN_ANALYSIS.md](DKS/verification/DESIGN_ANALYSIS.md).
- **Chain overhead without proven benefit:** One HMAC-SHA256 call per 32 bytes makes pure-Python key derivation orders of magnitude slower than HKDF (17.0x–254.0x in the checked-in table) and linear in message length, with no size cap (potential DoS vector if exposed to untrusted message sizes).
- **No external AAD parameter:** `encrypt(key, plaintext)` does not accept caller-supplied associated data to bind ciphertexts to context (user ID, filename, record ID).
- **No streaming / chunking, length hiding, replay/reorder detection, or forward secrecy across messages:** Every message is processed in memory, length is `len(plaintext) + 61`, and each message restarts from `K`.
- **Key commitment not analyzed or tested:** ChaCha20-Poly1305 is not generally key-committing.
- **Limited verification:** `dks_ref.py` was written within the same project (not an independent team); Atheris ran for 301 s with default 4096-byte max input; SP 800-22 ran 30 sequences instead of the official NIST STS 1,000+ sequences; TestU01 BigCrush has not been run; FIPS 140-3 and CAVP validation do not apply to custom schemes.
- **Documentation note:** `DKS/pyproject.toml` references `readme = "README.md"` relative to `DKS/`, whereas the repository's `README.md` sits at the root directory.

---

## My Role & Team

Solo project authored by **Dedakiya Manavkumar Divyeshbhai** (all 5 commits in `git log`, including code, specification, tests, and checked-in verification artifacts).

- License: [MIT License](LICENSE) (Copyright (c) 2026 Dedakiya Manavkumar Divyeshbhai)
- Third-party test vectors: Wycheproof under Apache-2.0 ([DKS/vectors/WYCHEPROOF_LICENSE](DKS/vectors/WYCHEPROOF_LICENSE))
