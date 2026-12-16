# 05 — Post-Quantum Cryptography Assessment

## 5.1 Summary

Post-quantum signature migration is **not required** for current CRA products: CRA does not mandate post-quantum algorithms, and NIST standards (FIPS 203/204/205, August 2024) are available but not mandated for commercial products. Crypto agility and an accurate cryptographic inventory are required in practice, particularly for customers subject to EU Quantum Act procurement or NIS2 requirements.

cra-kit uses Ed25519 for signatures and SHA-256/SHA-512 for integrity hashing, and provides optional **ML-DSA-65 dual signatures** (FIPS 204) inside DSSE envelopes. Ed25519 is Shor-vulnerable; ML-DSA-65 is post-quantum. Hashes are not replaced by post-quantum algorithms.

## 5.2 What post-quantum cryptography affects

- Broken by Shor's algorithm: RSA, DSA, ECDSA/ECDH, Ed25519/X25519.
- Weakened by Grover's algorithm: AES-128, SHA-256 preimage security (reduced theoretical margin). Mitigation for new systems: AES-256, SHA-384/SHA-512.
- Integrity hashes (SHA-256/SHA-512) do not require post-quantum replacement.

The only quantum-vulnerable primitive in cra-kit is Ed25519 used for signatures.

## 5.3 Standards and regulatory landscape

| Source | Requirement | Relevance |
|---|---|---|
| NIST FIPS 203/204/205 | ML-KEM, ML-DSA, SLH-DSA finalized and available | ML-DSA-65 is implemented as an optional second signature |
| NSA CNSA 2.0 | ML-KEM-1024, ML-DSA-87, LMS/XMSS for National Security Systems; new NSS acquisitions from 2027 | NSS-only; parameters are large (ML-DSA-87 signature is 4627 bytes) and not appropriate as a default |
| NIST IR 8547 / OMB M-26-15 | High-value federal systems: PQC key establishment by 2030, signatures by 2031; timeline may tighten | Track; optional dual signatures are available for transition planning |
| EU CRA | No post-quantum algorithm mandate; requires SBOM, vulnerability handling, secure updates | Met today with Ed25519 and SHA-256/512 |
| EU Quantum Act proposal COM(2026) 965 Art. 21 and EU PQC roadmap | NIS2 public administrations procure PQC-capable, crypto-agile products; high-risk migration by 2030, medium by 2035; CBOM as evidence | Crypto agility, dual signatures and CBOM inventory are available |
| CycloneDX 1.7 / ECMA-424 | Adds `cryptoProperties.nistQuantumSecurityLevel` and composite signatures | CBOM output carries quantum levels |

## 5.4 Current implementation

- **Ed25519** (RFC 8032) via vendored Monocypher; detached signatures and DSSE envelopes.
- **ML-DSA-65** (FIPS 204) via vendored PQClean clean sources: public key 1952 bytes, secret key 4032 bytes, signature 3309 bytes; signing is hedged (fresh randomness per signature).
- **DSSE signatures** carry an `alg` field (`ed25519` or `ml-dsa-65`) and the key identifier. Verification accepts `--pub` (Ed25519 key or keyring) and `--pq-pub` (ML-DSA-65 public key).
- **Dual signing**: `keygen --pq-out pq.pem --pq-pub pqpub.pem` generates the ML-DSA-65 key pair; `sbom --key key.pem --pq-key pq.pem` and `sign FILE --key key.pem --pq-key pq.pem` add both signatures. Verify dual signatures with `--pub key.pub --pq-pub pqpub.pem --min-signatures 2`.
- **Key protection**: `--passphrase-file` encrypts Ed25519 and ML-DSA-65 private keys with Argon2id (16 MiB, 3 passes) and XChaCha20-Poly1305.
- **Hashes**: SHA-256 and SHA-512 (FIPS 180-4, in-tree, known-answer tested).
- **Randomness**: `/dev/urandom`.
- **CBOM**: classifies Ed25519, X25519, RSA, ECDSA and DSA as `quantumLevel: 0` (Shor-vulnerable), AES-128 and SHA-256 as Grover-weakened, AES-256/SHA-384/SHA-512 as classical-ok, and ML-KEM/ML-DSA/SLH-DSA as post-quantum.
- **Self-inventory**: release artifacts include per-architecture `cbom.self-*.json` and `sbom.self-*.cdx.json` / `.spdx.json`.
- **Known-answer test**: `tests/test_mldsa.c` verifies a static ML-DSA-65 vector generated with an independent implementation (Python `cryptography`, OpenSSL), plus tamper and roundtrip checks.

## 5.5 Remaining post-quantum work

- LMS/XMSS option for firmware signing (hash-based, stateful; state-management warnings per SP 800-208).
- Policy defaults that require both signatures for specific product classes (today enforced per invocation with `--min-signatures 2`).
- ML-DSA-87 is intentionally not used as a default; its 4627-byte signature is unsuitable for constrained targets.

## 5.6 Statement for the Technical File

> cra-kit signs artifacts with Ed25519 and supports optional ML-DSA-65 (FIPS 204) dual signatures in DSSE envelopes; SHA-256/SHA-512 are used for integrity hashing. Ed25519 is quantum-vulnerable (Shor's algorithm) and is classified as quantum security level 0 in the CBOM; ML-DSA-65 is classified as post-quantum. Verification can require both signatures with `--min-signatures 2` and the corresponding Ed25519 and ML-DSA-65 public keys. No post-quantum migration is required for current CRA obligations; customers with support periods beyond 2031 or post-quantum procurement requirements can enable ML-DSA-65 dual signatures.
