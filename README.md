# DKS — Dynamic Key-State Encryption (v4)

An experimental **research prototype** exploring a length-indexed HMAC-SHA256 key-state chain placed between HKDF-SHA256 and ChaCha20-Poly1305. **Not a standard, reviewed, or safe replacement for AES-GCM, ChaCha20-Poly1305, or HKDF.**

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

## What Changed in v4 (Safe-by-Default Upgrade)

- **Wire format `0x04` (breaking change from `0x03`):**
  `blob = version(1) || salt(32) || nonce(12) || ciphertext || tag(16)` with domain-separated AEAD associated data `full_aad = header(45) || uint64_be(len(aad)) || aad`. Legacy `0x03` blobs are rejected.
- **Safe-by-default `decrypt()`:** Raises `DKSAuthError` on wrong key, wrong version, wrong `aad`, truncated, or tampered blobs. Uses `ChaCha20Poly1305.decrypt()` directly (single pass in native code).
- **Single-pass `open()` and explicit `decrypt_decoy()`:** `open()` returns `(plaintext_or_decoy, is_valid)` using a single ChaCha20 pass and direct RFC 8439 Poly1305 verification (no double encryption). `decrypt_decoy()` exposes the explicit Stage-5 decoy-return mode. `verify()` reuses `open()`.
- **Context-bound decoy derivation:** Decoy keys hash the domain label, AAD, and full blob with length prefixes so distinct malformed/truncated blobs or AAD contexts never share a keystream prefix (still deterministic for identical inputs).
- **Chunked `_select()` & DoS caps:** `_select()` processes 64 KiB chunks to bound memory instead of allocating a giant Python integer for the entire payload. `DEFAULT_MAX_BYTES = 64 MiB` caps payload and AAD lengths.
- **Strict input validation & hardened KDF:** Strict `bytes`/`bytearray` checks reject `int` (preventing `bytes(10**9)` accidents), `bool` is rejected for integer arguments, `_encrypt()` validates `salt` (32 B) and `nonce` (12 B), `PBKDF_MIN_ITERATIONS` is raised to `100_000` (default `600_000` per OWASP PBKDF2-HMAC-SHA256 guidance), and whitespace-only / single-repeated-character passwords are rejected.
- **Eliminated `_state_after()` churn:** Removes useless per-block `bytearray` allocations and zeroing loops (while honestly documenting that immutable Python `bytes` cannot be securely erased).

**Honest finding on the key-state chain:** As documented in [DKS/verification/DESIGN_ANALYSIS.md](DKS/verification/DESIGN_ANALYSIS.md), the chain reads only `(K, salt, len(plaintext) + 16)` — it **never** reads message content. In the checked-in v3 benchmark ([DKS/verification/results/chain_vs_hkdf.txt](DKS/verification/results/chain_vs_hkdf.txt)), plain HKDF-Expand is **17.0× to 254.0× faster**. The security comes from HMAC-SHA256, HKDF, and ChaCha20-Poly1305, not from the chain.

---

## Usage Example

```python
import os
import dks  # run from inside DKS/ or after editable install

key = os.urandom(32)                                      # 256-bit random master key
aad = b"record:42"                                        # optional associated data

blob = dks.encrypt(key, b"hello", aad=aad)                # 0x04 || salt || nonce || ct || tag
plaintext = dks.decrypt(key, blob, aad=aad)               # b"hello" — raises DKSAuthError on failure

# Uniform-result / explicit Stage-5 decoy mode:
data, ok = dks.open(key, blob, aad=aad)                   # (b"hello", True) or (decoy, False)
decoy = dks.decrypt_decoy(key, b"\x04" + b"\x00" * 70)    # deterministic context-bound gibberish
is_valid = dks.verify(key, blob, aad=aad)                 # True only if authentic

# Password-based key derivation (store kdf_salt and iterations alongside ciphertext)
kdf_salt = os.urandom(16)
pw_key = dks.derive_master_key("correct horse battery staple!", kdf_salt)
```

---

## Tech Stack & Packaging

Verified from [DKS/pyproject.toml](DKS/pyproject.toml):

- **Language:** Python `>=3.10` (CI matrix: 3.10–3.13)
- **Runtime dependency:** `cryptography>=42` (`py-modules = ["dks"]` only — optional test harnesses excluded from package installs)
- **Dev extra (`[dev]`):** `pytest>=8`, `hypothesis>=6`, `ruff`, `mypy`, `bandit`
- **Stats extra (`[stats]`):** `nistrng>=1.2`, `numpy`, `scipy`
- **Test vectors:** Wycheproof JSON vectors under `DKS/vectors/` (Apache-2.0, [WYCHEPROOF_LICENSE](DKS/vectors/WYCHEPROOF_LICENSE))

---

## Repository Structure

| Path | Purpose |
|---|---|
| [LICENSE](LICENSE) | MIT License |
| [SECURITY.md](SECURITY.md) | Security policy, scope disclaimer, and disclosure guidance |
| [.github/workflows/ci.yml](.github/workflows/ci.yml) | CI across Python 3.10–3.13 (core pytest, ruff, mypy, bandit, ref selftest, crosscheck, build) |
| [DKS/dks.py](DKS/dks.py) | Core v4 library: `encrypt`, `decrypt`, `open`, `decrypt_decoy`, `verify`, `derive_master_key`, `hkdf`, `DKSAuthError` |
| [DKS/pyproject.toml](DKS/pyproject.toml) | Package metadata, SPDX license, consolidated pytest/ruff/mypy configuration |
| [DKS/SPEC.md](DKS/SPEC.md) | Exact v4 specification, wire format, AAD framing, decoy binding, and limits |
| [DKS/REQUIREMENTS.md](DKS/REQUIREMENTS.md) | Standards compliance matrix and documented deviations (D1–D5) |
| [DKS/VERIFICATION.md](DKS/VERIFICATION.md) | Verification commands and historical v3 results |
| [DKS/test_dks.py](DKS/test_dks.py) | Core unit, Wycheproof, v4 KAT, AAD, DoS-cap, type-check, decoy-binding, and avalanche tests |
| [DKS/test_sp800_22.py](DKS/test_sp800_22.py) | Optional SP 800-22 tests (skipped automatically if `nistrng` is not installed) |
| [DKS/test_properties.py](DKS/test_properties.py) | Hypothesis property-based tests |
| [DKS/bench.py](DKS/bench.py) | Throughput and `tracemalloc` peak-memory benchmark |
| [DKS/sp800_22.py](DKS/sp800_22.py), [DKS/sp800_22_run.py](DKS/sp800_22_run.py) | Optional SP 800-22 statistical test harness and runner |
| [DKS/verification/](DKS/verification/) | Pure-stdlib v4 reference (`dks_ref.py`), crosscheck, fuzzers, timing probe, Dieharder script |
| [DKS/vectors/](DKS/vectors/) | Vendored Wycheproof vectors (Apache-2.0) |

---

## Setup & Commands

Run from inside `DKS/`:

```bash
pip install -e ".[dev]"

pytest -q                                  # core tests (no nistrng/numpy/scipy needed)
ruff check .
mypy dks.py
bandit -q -r dks.py
python -I verification/dks_ref_selftest.py # pure-stdlib RFC + v4 self-test
python -m verification.crosscheck 3000     # dks.py vs pure-stdlib dks_ref.py
python bench.py

# Optional statistical tests:
pip install -e ".[stats]"
pytest -q -m slow -s test_sp800_22.py
```

---

## Security & Known Limitations

- **Not audited / not for production:** Use standard AEAD ciphers directly from audited libraries for real data.
- **No formal security proof** for the HMAC state chain, and **no proven advantage** over plain HKDF-Expand.
- **Python runtime limits:** Pure Python cannot guarantee constant-time execution (`open()` / `decrypt_decoy()`) or secure zeroization of immutable `bytes`.
- **No length hiding, streaming/chunking, replay/reorder detection, key commitment, or forward secrecy across messages.**
- **Historical artifacts:** Checked-in logs under `DKS/verification/results/` and `DKS/results/` are from **DKS v3**; see [DKS/VERIFICATION.md](DKS/VERIFICATION.md) for details.

---

## Author & License

Solo project by **Dedakiya Manavkumar Divyeshbhai** — [MIT License](LICENSE). Third-party Wycheproof vectors under Apache-2.0.
