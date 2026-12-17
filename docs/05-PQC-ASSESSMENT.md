# 05 — Post-Quantum Cryptography Assessment

## 5.1 Summary

Post-quantum signature migration is **not required** for current CRA products: CRA does not mandate post-quantum algorithms, and NIST standards (FIPS 203/204/205, August 2024) are available but not mandated for commercial products. Crypto agility and an accurate cryptographic inventory are required in practice, particularly for customers subject to EU Quantum Act procurement or NIS2 requirements.

cra-kit uses Ed25519 for signatures and SHA-256/SHA-512 for integrity hashing, and provides optional **ML-DSA-65 dual signatures** (FIPS 204, stateless) plus optional **HSS/LMS** (RFC 8554) and **XMSS** (RFC 8391) stateful hash-based signatures in DSSE envelopes. Ed25519 is Shor-vulnerable; ML-DSA-65, HSS/LMS and XMSS are post-quantum. Hashes are not replaced by post-quantum algorithms.

## 5.2 What post-quantum cryptography affects

- Broken by Shor's algorithm: RSA, DSA, ECDSA/ECDH, Ed25519/X25519.
- Weakened by Grover's algorithm: AES-128, SHA-256 preimage security (reduced theoretical margin). Mitigation for new systems: AES-256, SHA-384/SHA-512.
- Integrity hashes (SHA-256/SHA-512) do not require post-quantum replacement.

The only quantum-vulnerable primitive in cra-kit is Ed25519 used for signatures.

## 5.3 Standards and regulatory landscape

| Source | Requirement | Relevance |
|---|---|---|
| NIST FIPS 203/204/205 | ML-KEM, ML-DSA, SLH-DSA finalized and available | ML-DSA-65 is implemented as an optional stateless second signature |
| NSA CNSA 2.0 | ML-KEM-1024, ML-DSA-87, LMS/XMSS for National Security Systems; new NSS acquisitions from 2027 | NSS-only; parameter and key-management requirements are strict, so ML-DSA-87 is not a default. HSS/LMS and XMSS are available as opt-in firmware-signing options |
| NIST SP 800-208 | Stateful hash-based signature schemes (LMS/HSS and XMSS); state management is mandatory | HSS/LMS and XMSS support is opt-in, with locked state files and atomic persistence |
| NIST IR 8547 / OMB M-26-15 | High-value federal systems: PQC key establishment by 2030, signatures by 2031; timeline may tighten | Track; optional dual/stateful signatures are available for transition planning |
| EU CRA | No post-quantum algorithm mandate; requires SBOM, vulnerability handling, secure updates | Met today with Ed25519 and SHA-256/512 |
| EU Quantum Act proposal COM(2026) 965 Art. 21 and EU PQC roadmap | NIS2 public administrations procure PQC-capable, crypto-agile products; high-risk migration by 2030, medium by 2035; CBOM as evidence | Crypto agility, dual/stateful signatures and CBOM inventory are available |
| CycloneDX 1.7 / ECMA-424 | Adds `cryptoProperties.nistQuantumSecurityLevel` and composite signatures | CBOM output carries quantum levels |

## 5.4 Current implementation

- **Ed25519** (RFC 8032) via vendored Monocypher; detached signatures and DSSE envelopes.
- **ML-DSA-65** (FIPS 204) via vendored PQClean clean sources: public key 1952 bytes, secret key 4032 bytes, signature 3309 bytes; signing is hedged (fresh randomness per signature).
- **HSS/LMS** (RFC 8554) via vendored Cisco hash-sigs: HSS levels=2, `LMS_SHA256_M32_H5` at both levels, `LMOTS_SHA256_N32_W8`; public key 60 bytes, signature 2644 bytes, private state blob 536 bytes, capacity 1024 signatures.
- **XMSS** (RFC 8391) via the vendored XMSS reference implementation: `XMSS-SHA2_10_256` (OID `0x00000001`); public key 68 bytes, private key 136 bytes, signature 2500 bytes, 1023 usable signatures (the final tree index is reserved as an exhausted marker).
- **DSSE signatures** carry an `alg` field (`ed25519`, `ml-dsa-65`, `hss-lms` or `xmss`) and the key identifier. Verification accepts `--pub` (Ed25519 key or keyring), `--pq-pub`, `--lms-pub` and `--xmss-pub`; unknown algorithms and wrong lengths fail closed.
- **Signing**: `keygen --pq-out pq.pem --pq-pub pqpub.pem` generates ML-DSA-65 keys; `--lms-out/--lms-pub` and `--xmss-out/--xmss-pub` generate stateful key pairs. `sbom` and `sign` accept `--pq-key`, `--lms-key` and `--xmss-key` alongside `--key`. Verify with `--min-signatures N` and the corresponding public keys (for example `--pub key.pub --pq-pub pqpub.pem --lms-pub lms.pub.pem --xmss-pub xmss.pub.pem --min-signatures 4`). Policy files can require specific algorithms with `required_algorithms = ["ed25519", "ml-dsa-65", ...]`; a missing required algorithm fails `check` with exit 2 under `CRA-POLICY`.
- **Stateful key handling**: HSS/LMS and XMSS signing takes an exclusive advisory lock on `<keyfile>.lock`, advances the index, and atomically rewrites the private key (temporary file, `0600`, fsync, rename, directory fsync) before writing output. Exhausted keys fail closed. Stateful keys must not be cloned or restored from stale backups.
- **Key protection**: `--passphrase-file` encrypts Ed25519, ML-DSA-65, HSS/LMS and XMSS private keys with Argon2id (16 MiB, 3 passes) and XChaCha20-Poly1305. Any key or stateful-key path can be a `pkcs11:LABEL` token object (PIN-protected PKCS#11 `CKO_DATA`); for HSS/LMS and XMSS tokens, the token stores the state blob while signing runs in-process and updates the stored state fail-closed under an advisory lock. Ed25519 and ML-DSA-65 keys can be generated and used as non-extractable `pkcs11key:LABEL` token key objects (token-side `CKM_EDDSA` and PKCS#11 3.2 `CKM_ML_DSA` signing; ML-DSA-65 needs a provider that implements `CKM_ML_DSA_KEY_PAIR_GEN`/`CKM_ML_DSA`). Token-side HSS/LMS and XMSS signing (`CKM_HSS`, `CKM_XMSS`) is not implemented: no provider was available to test it, and an incorrect token state implementation would risk one-time signature reuse. External HSM Ed25519 signing is also supported through `dsse pae` (export DSSE PAE) and `dsse attach` (attach an externally produced signature, optionally validated against `--pub`).
- **Hashes**: SHA-256 and SHA-512 (FIPS 180-4, in-tree, known-answer tested).
- **Randomness**: `/dev/urandom`.
- **CBOM**: classifies Ed25519, X25519, RSA, ECDSA and DSA as `quantumLevel: 0` (Shor-vulnerable), AES-128 and SHA-256 as Grover-weakened, AES-256/SHA-384/SHA-512 as classical-ok, and ML-KEM/ML-DSA/SLH-DSA as post-quantum.
- **Self-inventory**: release artifacts include per-architecture `cbom.self-*.json` and `sbom.self-*.cdx.json` / `.spdx.json`.
- **Known-answer tests**: `tests/test_mldsa.c` verifies a static ML-DSA-65 vector generated with an independent implementation (Python `cryptography`, OpenSSL); `tests/test_stateful.c` includes LMS and fixed-seed XMSS known-answer vectors plus tamper, state-progression and exhaustion checks.

## 5.5 Remaining post-quantum work

- ML-DSA-87 is intentionally not used as a default; its 4627-byte signature is unsuitable for constrained targets.
- Token-side ML-DSA/HSS-LMS/XMSS signing mechanisms where a PKCS#11 provider supports them (token-side Ed25519 signing and token-backed storage/state for all key types are implemented; external token-side Ed25519 signing is also supported via the `dsse` workflow).
- Online signature-transparency or remote revocation distribution is out of scope for the offline tool; revocation lists are local trust-directory inputs.

## 5.6 Statement for the Technical File

> cra-kit signs artifacts with Ed25519 and supports optional ML-DSA-65 (FIPS 204) and optional stateful HSS/LMS (RFC 8554) and XMSS (RFC 8391) signatures in DSSE envelopes; SHA-256/SHA-512 are used for integrity hashing. Ed25519 is quantum-vulnerable (Shor's algorithm) and is classified as quantum security level 0 in the CBOM; ML-DSA-65, HSS/LMS and XMSS are classified as post-quantum. Verification can require multiple signatures with `--min-signatures` and the corresponding public keys. No post-quantum migration is required for current CRA obligations; customers with support periods beyond 2031 or post-quantum procurement requirements can enable ML-DSA-65 dual signatures or stateful hash-based firmware signing.
