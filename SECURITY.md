# Security Policy

## Research Prototype Warning

**DKS is an experimental research prototype, not production cryptography.**

- It has **not** been audited or formally reviewed by a cryptographer.
- The length-indexed HMAC-SHA256 state chain is non-standard and has not been shown to add security over plain HKDF-Expand.
- **Do not use DKS to protect real secrets, credentials, financial data, or personal information.** Use audited standard libraries directly (e.g., `cryptography`'s `AESGCM` or `ChaCha20Poly1305` with HKDF and Argon2id / PBKDF2).

## Reporting a Vulnerability or Cryptographic Issue

If you find an implementation bug, specification ambiguity, or cryptographic weakness in DKS:

1. Please avoid disclosing exploit details for active forks or downstream users before triage.
2. Open a private GitHub Security Advisory on `https://github.com/Bot-Manav/DKS/security/advisories/new` (preferred), or open a non-sensitive issue describing the area of concern.
3. Include the DKS version/commit, Python version, minimal reproduction steps, and expected vs actual behavior.

## Supported Versions

Only the latest commit on `main` (currently DKS v4 / wire version `0x04`) receives fixes. Legacy v3 (`0x03`) blobs are intentionally rejected by v4.

## Known Non-Goals / Out of Scope

- Constant-time execution guarantees in pure Python
- Secure memory zeroization of immutable Python `bytes`
- Length hiding, replay/reorder detection, key commitment, or forward secrecy across messages
- Formal proof of security for the experimental HMAC state chain
