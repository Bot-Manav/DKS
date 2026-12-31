# DKS v4 Specification

Status: research prototype. Not reviewed by a cryptographer. Do not use to protect real data.
Every standard requirement referenced here is listed with its source in [REQUIREMENTS.md](REQUIREMENTS.md).

## 1. Overview

A 256-bit master key `K` and a fresh random salt initialize a state. The state advances once per
32 bytes of message body length (the chain depends only on `K`, the salt, and the public body
length — it does **not** read message content). The state after the last step is expanded into a
one-time key for that message. ChaCha20-Poly1305 (RFC 8439) encrypts and authenticates the
message under that key, binding both the header and optional caller-supplied associated data (`aad`).

The standard components are HKDF-SHA256 (RFC 5869), HMAC-SHA256, ChaCha20-Poly1305 (RFC 8439),
and PBKDF2-HMAC-SHA256 (NIST SP 800-132). The length-indexed HMAC state chain and the optional
Stage-5 decoy-return mode have no standard behind them.

**Breaking change from v3 (`0x03`):** v4 bumps the wire version byte to `0x04`, frames caller
`aad` unambiguously into the AEAD associated data, binds decoy derivation to the full blob and
AAD digest, raises `DKSAuthError` by default in `decrypt()`, and raises `PBKDF_MIN_ITERATIONS`
to `100_000`. Legacy `0x03` blobs are not accepted by v4 (`decrypt()` raises `DKSAuthError`;
`verify()` returns `False`).

## 2. Parameters

| Name | Value | Source |
|---|---|---|
| Version byte | `0x04` | this document |
| Master key `K` | 32 bytes (256 bits) | RFC 8439 §2.8 |
| Salt | 32 bytes, random per message | RFC 5869 §3.1 (HashLen) |
| Nonce | 12 bytes, random per message | RFC 8439 §2.8 |
| AEAD tag | 16 bytes, full | RFC 8439 §2.8, §4 |
| Block length | 32 bytes | this document |
| Hash / MAC | SHA-256, HMAC-SHA256 | RFC 5869 §2 |
| `DEFAULT_MAX_BYTES` | 64 MiB (`67_108_864` bytes) | DoS cap (this document) |

## 3. Derivations

```
PRK       = HMAC-SHA256(key = salt, data = K)                    HKDF-Extract (RFC 5869 §2.2)
S_0       = HKDF-Expand(PRK, "DKS-v4 state", 32)                 RFC 5869 §2.3
S_{i+1}   = HMAC-SHA256(S_i, "DKS-v4 ratchet" || uint64_be(i))   i = 0, 1, ...
steps     = ceil(body_len / 32)
MK        = HKDF-Expand(S_steps, "DKS-v4 message key", 32)
decoy_ctx = SHA-256("DKS-v4 decoy" || uint64_be(len(aad)) || aad || uint64_be(len(blob)) || blob)
decoy_key = HKDF-Expand(PRK, "DKS-v4 decoy" || decoy_ctx, 32)
```

`body_len` is `len(plaintext) + 16`, the length of ciphertext plus tag. It is public.

## 4. Encryption

```
header   = 0x04 || salt || nonce                                  (45 bytes)
full_aad = header || uint64_be(len(aad)) || aad
ct_tag   = ChaCha20Poly1305.encrypt(key = MK, nonce = nonce, plaintext, aad = full_aad)
blob     = header || ct_tag
```

Blob length is `len(plaintext) + 61`: 45 header bytes and a 16-byte tag.

## 5. Decryption, `open()`, and Stage-5 Decoy Mode

Parsing. Let `blob` be the input. For parsing only (in `open()` / `decrypt_decoy()`), copy it and
pad the copy on the right with zero bytes to 45 bytes if shorter: `version = blob[0]`,
`salt = blob[1:33]`, `nonce = blob[33:45]`, `body = blob[45:]`.

A blob is **well formed** if `len(blob) >= 61` and `version == 0x04`.

### 5.1 Safe-by-default path: `decrypt(key, blob, *, aad=b"", max_bytes=DEFAULT_MAX_BYTES)`

1. Validate types (`bytes` or `bytearray`), key length (32 B), `max_bytes` (non-negative `int`, not `bool`), `len(aad) <= max_bytes`, and `len(blob) <= max_bytes + 61`.
2. If not well formed, raise `DKSAuthError("authentication failed")`.
3. Compute `PRK`, `MK`, and `full_aad = header || uint64_be(len(aad)) || aad`.
4. Call `ChaCha20Poly1305(MK).decrypt(nonce, body, full_aad)` (single pass in `cryptography`). On `InvalidTag`, raise `DKSAuthError("authentication failed")`.

### 5.2 Uniform-result / decoy path: `open()`, `decrypt_decoy()`, `verify()`

1. Apply the same strict type, key, `aad`, and `max_bytes` checks (invalid types or oversized inputs raise `TypeError` / `ValueError`).
2. Compute `PRK = HKDF-Extract(salt, K)` and `decoy_key` bound to `(blob, aad)` (Section 3).
3. Compute `G`: the first `max(0, len(blob) - 61)` bytes of ChaCha20 keystream (RFC 8439 §2.4) with key `decoy_key`, block counter 0, and a nonce of 12 zero bytes.
   - `G` is deterministic for a given `(K, blob, aad)`.
   - Because `decoy_ctx` hashes the full `aad` and `blob` with length prefixes, distinct malformed blobs, truncated blobs, wrong-version blobs, or mismatched AAD contexts produce independent decoy streams with no shared keystream prefix.
4. If not well formed, return `(G, False)`.
5. Otherwise derive `MK`, split `body` into `(ct, tag)`, compute the RFC 8439 §2.8 Poly1305 tag directly over `(full_aad, ct)` using the counter-0 one-time key (no re-encryption of plaintext), compare with `hmac.compare_digest`, decrypt `ct` with ChaCha20 counter 1, and select `(candidate, True)` or `(G, False)` using a chunked bitmask (`_SELECT_CHUNK = 65536` bytes).
6. `decrypt_decoy()` returns `open(...)[0]`. `verify()` returns `open(...)[1]`.

## 5a. Exact encodings and validation

- All label strings used as HMAC data or HKDF `info` are exact ASCII bytes with no terminator or separator before following fields.
- HKDF-Extract: `HMAC-SHA256(key = salt, data = IKM)`. HKDF-Expand requests 32 bytes, so it is the single block `T(1) = HMAC-SHA256(PRK, info || 0x01)`.
- Ratchet: `S_{i+1} = HMAC-SHA256(key = S_i, data = "DKS-v4 ratchet" || uint64_be(i))`, with `i` starting at 0.
- `steps = ceil(body_len / 32)` where `body_len = len(plaintext) + 16`. Since the tag counts, `steps >= 1` for every real message (0..16 B plaintext → 1 step, 17..48 B → 2 steps, etc.).
- `full_aad = header(45) || uint64_be(len(aad)) || aad`. The fixed header length plus explicit 8-byte big-endian length prefix prevents ambiguity between header and caller AAD.
- ChaCha20-Poly1305 follows RFC 8439 §2.8: Poly1305 one-time key is the first 32 bytes of ChaCha20 block counter 0; encryption starts at counter 1; MAC input is `full_aad || pad16(full_aad) || ct || pad16(ct) || le64(len(full_aad)) || le64(len(ct))`.
- Strict types: `key`, `plaintext`, `blob`, `aad`, `salt`, `nonce`, `kdf_salt`, and `hkdf()` byte arguments must be `bytes` or `bytearray` (rejects `int`, `str`, `None`, `memoryview`). Integer arguments (`iterations`, `length`, `max_bytes`) reject `bool`.
- `_encrypt()` validates `salt` (32 bytes) and `nonce` (12 bytes).

## 6. Password keys

```
K = PBKDF2-HMAC-SHA256(password, kdf_salt, iterations, 32 bytes)
```

Requirements (SP 800-132 §5, §5.1, §5.2; Appendix A.1; OWASP PBKDF2-HMAC-SHA256):
- `password`: `str`, at least 20 characters, not whitespace-only, at least 2 distinct characters.
- `kdf_salt`: `bytes` or `bytearray`, at least 16 bytes random.
- `iterations`: `int` (not `bool`), at least `100_000` (default `600_000`).
- Caller stores `kdf_salt` and `iterations` alongside the ciphertext; they are not embedded in the blob.

## 7. Security goals (argued, not proven)

- **G1. Confidentiality (IND-CPA).** Assuming HMAC/HKDF act as PRFs (including dual-PRF Extract) and ChaCha20-Poly1305 is IND-CPA, `MK` is pseudorandom and encryption is IND-CPA.
- **G2. Integrity (INT-CTXT).** Any modification to version, salt, nonce, ciphertext, tag, or `aad` invalidates the Poly1305 tag.
- **G3. Key dependence.** Without `K`, neither `S_i` nor `MK` nor `decoy_key` can be computed.
- **G4. Backward secrecy within a message.** Given `S_i`, earlier states `S_j` (`j < i`) cannot be recovered without inverting HMAC. Not directly tested.

**Not claimed:** forward secrecy across messages, constant-time execution in Python, secure memory zeroization of immutable Python `bytes`, length hiding, key commitment, replay/reorder detection, or post-quantum security proofs.

## 8. What the chain adds

The chain costs one HMAC-SHA256 per 32 bytes and adds a non-standard component. Compared with
deriving `MK = HKDF-Expand(PRK, label || uint64_be(steps))` directly, the chain has not been
shown to add any security property. It is retained strictly as the original experimental idea.

## 9. Known limits

- Pure Python cannot guarantee constant-time execution or securely erase immutable `bytes` objects.
- Key derivation cost is linear in message length (bounded by `max_bytes`, default 64 MiB).
- SP 800-22 runs cover the state stream only (30 sequences) and are statistically inconclusive.
- Honey Encryption is out of scope; its plausible-plaintext goal differs from Stage-5 gibberish.
