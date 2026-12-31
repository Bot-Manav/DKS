# DKS v4 — Requirements and compliance matrix

This file lists every requirement the implementation is checked against, where it comes from,
and whether it is met. Sources were read directly where marked **[fetched]**. Items marked
**[not fetched]** were not readable when this matrix was compiled and are not claimed as verified.

## 0. Sources

| Ref | Document | How obtained |
|---|---|---|
| S1 | RFC 8439, ChaCha20 and Poly1305 for IETF Protocols | [fetched] datatracker.ietf.org/doc/rfc8439 |
| S2 | RFC 5869, HKDF | [fetched] datatracker.ietf.org/doc/rfc5869 |
| S3 | RFC 9106, Argon2 (not used in v4; see D4) | [fetched] datatracker.ietf.org/doc/rfc9106 |
| S4 | NIST SP 800-132, Password-Based Key Derivation | [fetched] nvlpubs.nist.gov (legacy 800-132 PDF) |
| S5 | NIST SP 800-22 Rev 1a, Statistical Test Suite | [fetched] sections 1.1.5 and 2.x only. Section 4 (acceptance rules) was **not** readable |
| S6 | Wycheproof test vectors (C2SP), Apache-2.0 | [fetched] vendored into `vectors/` |
| S7 | nistrng 1.2.3 (Python SP 800-22 Rev 1a, BSD-3) | PyPI optional extra (`[stats]`). Used for 9 tests only |
| S7b | David Johnston's sp800_22_tests (GPL-3.0) | External oracle only (`DKS_SP800_22_REF`). **Not vendored** |
| S8 | NIST CAVP (ACVTS), FIPS 140-3, ISO/IEC 18033, ISO/IEC 19790 | [not fetched] |

## 1. Requirements and status

### 1.1 AEAD (RFC 8439 — S1)

| ID | Requirement | Source | Status | Evidence |
|---|---|---|---|---|
| A1 | Key is 256 bits (32 octets) | S1 §2.8, §2.8.2 | Met | `_check_key`; `test_key_must_be_exactly_32_bytes` |
| A2 | Nonce is 96 bits, unique per invocation with the same key | S1 §2.3, §2.8 | Met | Random 12-byte nonce per message under a per-message derived key |
| A3 | Nonce MUST NOT be repeated for the same key | S1 §2.3 | Met (probabilistic) | Random 96-bit nonce + random 256-bit salt |
| A4 | Tag is 128 bits, full, never truncated | S1 §2.8, §4 | Met | `test_tag_is_full_16_bytes_and_not_truncated` |
| A5 | Tag verified before any plaintext is accepted; message accepted only if tags match | S1 §2.8 | Met | `decrypt()` calls `ChaCha20Poly1305.decrypt()` directly and raises `DKSAuthError` on `InvalidTag`. `open()` / `decrypt_decoy()` verify the RFC 8439 Poly1305 tag via `hmac.compare_digest` over the received ciphertext and only return plaintext when valid |
| A6 | Constant-time tag comparison for online protocols | S1 §4 | Partial (library/runtime caveat) | `decrypt()` delegates tag verification to `cryptography`'s native AEAD. `open()` / `decrypt_decoy()` use `hmac.compare_digest`, though pure Python cannot guarantee end-to-end constant-time execution |
| A7 | AAD is authenticated | S1 §2.8 | Met | `full_aad = header || uint64_be(len(aad)) || aad`; `test_aad_binding_and_roundtrip`, `test_header_swap_rejected` |
| A8 | Known-answer correctness | S1 §2.8.2 + S6 | Met | `test_wycheproof_chacha20_poly1305`, `test_poly1305_helper_matches_aead`, `test_known_answer_ciphertext_and_aad`, and `verification/dks_ref_selftest.py` (RFC 8439 §2.8.2) |
| A9 | Poly1305 key must be unpredictable | S1 §4 | Met | Derived from the per-message key `MK` via RFC 8439 block counter 0 |

### 1.2 Key derivation (RFC 5869 — S2)

| ID | Requirement | Source | Status | Evidence |
|---|---|---|---|---|
| K1 | Use Extract, then Expand, not PRK directly | S2 §3.3 | Met | `_extract` then `_expand` for every derived key |
| K2 | Salt should be random, length HashLen (32 B) | S2 §3.1 | Met | `SALT_LEN = 32`, `os.urandom` |
| K3 | Salt is independent of IKM and authenticated | S2 §3.4 | Met | Generated locally, authenticated inside `full_aad` |
| K4 | Output length in `[0, 255 × HashLen]` | S2 §2.3 | Met | `hkdf()` validates type (rejects `bool`) and bounds; `test_hkdf_length_validation` |
| K5 | Expand output matches test vectors | S2 Appendix A + S6 | Met | `test_wycheproof_hkdf_sha256` |
| K6 | Passwords are not used as IKM directly | S2 §4 | Met | `encrypt` requires 32-byte `bytes`/`bytearray` key |
| K7 | Password keys use salted password KDF | S4 §5, S2 §4 | Met | `derive_master_key` uses PBKDF2-HMAC-SHA256 |

### 1.3 Password-based keys (NIST SP 800-132 — S4)

| ID | Requirement | Source | Status | Evidence |
|---|---|---|---|---|
| P1 | Random salt >= 128 bits | S4 §5.1 | Met | `PBKDF_MIN_SALT_LEN = 16`, enforced |
| P2 | Iteration count large as practical; minimum 1,000 | S4 §5.2 | Met (hardened) | `PBKDF_MIN_ITERATIONS = 100_000` (hardened floor above legacy 1,000); default `600_000` (see D3) |
| P3 | Derived key >= 112 bits | S4 §5 | Met | 256-bit output |
| P4 | Approved PRF | S4 §5.3 | Met | HMAC-SHA256 |
| P5 | Passwords not used directly as keys | S4 §5 | Met | `derive_master_key` only |
| P6 | Password length / triviality floor | S4 Appendix A.1 | Met | `PASSWORD_MIN_CHARS = 20`, rejects whitespace-only and single-repeated-character strings (still a floor, not an entropy proof) |

### 1.4 Randomness (NIST SP 800-22 Rev 1a — S5, S7)

| ID | Requirement | Source | Status | Evidence |
|---|---|---|---|---|
| R1 | Significance level α in [0.001, 0.01] | S5 §1.1.5 | Met | α = 0.01 |
| R2 | Per-test minimum sequence length | S5 §2 | Met | 1,000,000-bit sequence; `linear_complexity_test` guards `< 512` bits |
| R3 | All 15 tests run on the state stream | S5 §2 | Met (optional `[stats]`) | Isolated in `test_sp800_22.py` + `sp800_22.py` (9 nistrng tests, custom Linear Complexity, 5 optional external GPL-3.0 reference tests) |
| R4 | Proportion of passing sequences | S5 §4.2.1 (as recalled) | **Inconclusive** | Prior v3 30-sequence run (`results/sp800_22_dks.json`, `results/sp800_22_urandom.json`): DKS 2/39 below threshold, `os.urandom` 4/39 below threshold. Note: the state-chain algorithm is identical between v3 and v4 (only domain labels changed) |
| R5 | P-value uniformity | S5 §4.2.2 (as recalled) | **Met in prior v3 run** | P_T ≥ 0.0001 across all 39 entries |
| R6 | Suite validates a generator, not an algorithm | S5 §1 | Acknowledged | Statistical tests cannot prove security |

### 1.5 Validation programmes (not applicable to a custom scheme)

| ID | Requirement | Source | Status | Note |
|---|---|---|---|---|
| V1 | CAVP / ACVTS | S8 | Not applicable | Applies only to approved algorithms/modules |
| V2 | FIPS 140-3 | S8 | Not applicable | Custom construction cannot be FIPS validated |
| V3 | ISO/IEC 18033, 19790 | S8 | Not fetched | Not claimed |

## 2. Deviations from standard practice

| ID | Deviation | Why it was kept | Risk |
|---|---|---|---|
| D1 | Optional Stage-5 decoy return (`open()` / `decrypt_decoy()`) | Explicit opt-in API preserved from original idea | Returning gibberish can mask corruption if misused. **v4 mitigates this by making `decrypt()` raise `DKSAuthError` by default.** `open()` and `verify()` expose a validity flag/oracle |
| D2 | Length-indexed HMAC-SHA256 state chain | Main logic of original idea | No standard approves it; adds overhead with no proven advantage over plain HKDF-Expand |
| D3 | `PBKDF_DEFAULT_ITERATIONS = 600_000`, `PBKDF_MIN_ITERATIONS = 100_000` | Aligns default with OWASP PBKDF2-HMAC-SHA256 guidance and raises floor well above legacy 1,000 | Tune higher as hardware allows; low counts weaken brute-force resistance |
| D4 | Argon2id (RFC 9106) not used | SP 800-132 approves PBKDF2 | Argon2id is stronger against GPU/ASIC cracking |
| D5 | Master key must be 32 random bytes, not a password | RFC 8439 + RFC 5869 §4 | Callers must use `derive_master_key()` for passwords |

## 3. How to re-check

Run from inside `DKS/`:

```bash
pip install -e ".[dev]"
pytest -q                  # core suite (no nistrng/numpy/scipy required)
ruff check . && mypy dks.py && bandit -q -r dks.py
python -m verification.dks_ref_selftest
python -m verification.crosscheck 3000

# Optional SP 800-22 battery:
pip install -e ".[stats]"
pytest -q -m slow -s test_sp800_22.py
```
