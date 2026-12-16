# 05 — Post-Quantum Cryptography Assessment

## 5.1 Summary

Post-quantum signature migration is **not required** for current CRA products: CRA does not mandate post-quantum algorithms, and NIST standards (FIPS 203/204/205, August 2024) are available but not mandated for commercial products. Crypto agility and an accurate cryptographic inventory are required in practice, particularly for customers subject to EU Quantum Act procurement or NIS2 requirements.

cra-kit uses Ed25519 for signatures and SHA-256/SHA-512 for integrity hashing. Ed25519 is Shor-vulnerable; hashes are not replaced by post-quantum algorithms. Ed25519 is flagged as quantum-vulnerable in CBOM output.

## 5.2 What post-quantum cryptography affects

- Broken by Shor's algorithm: RSA, DSA, ECDSA/ECDH, Ed25519/X25519.
- Weakened by Grover's algorithm: AES-128, SHA-256 preimage security (reduced theoretical margin). Mitigation for new systems: AES-256, SHA-384/SHA-512.
- Integrity hashes (SHA-256/SHA-512) do not require post-quantum replacement.

The only quantum-vulnerable primitive in cra-kit is Ed25519 used for signatures.

## 5.3 Standards and regulatory landscape

| Source | Requirement | Relevance |
|---|---|---|
| NIST FIPS 203/204/205 | ML-KEM, ML-DSA, SLH-DSA finalized and available | Library choice for future dual signatures; not a mandate |
| NSA CNSA 2.0 | ML-KEM-1024, ML-DSA-87, LMS/XMSS for National Security Systems; new NSS acquisitions from 2027 | NSS-only; parameters are large (ML-DSA-87 signature is 4627 bytes) and not appropriate as a default |
| NIST IR 8547 / OMB M-26-15 | High-value federal systems: PQC key establishment by 2030, signatures by 2031; timeline may tighten | Track; no action required for commercial CRA products |
| EU CRA | No post-quantum algorithm mandate; requires SBOM, vulnerability handling, secure updates | Met today with Ed25519 and SHA-256/512 |
| EU Quantum Act proposal COM(2026) 965 Art. 21 and EU PQC roadmap | NIS2 public administrations procure PQC-capable, crypto-agile products; high-risk migration by 2030, medium by 2035; CBOM as evidence | Crypto agility and CBOM inventory are the practical requirements |
| CycloneDX 1.7 / ECMA-424 | Adds `cryptoProperties.nistQuantumSecurityLevel` and composite signatures | CBOM output carries quantum levels |

## 5.4 Current implementation

- Signatures: Ed25519 (RFC 8032) via vendored Monocypher; detached signatures and DSSE envelopes.
- Hashes: SHA-256 and SHA-512 (FIPS 180-4, in-tree, known-answer tested).
- Randomness: `/dev/urandom`.
- CBOM: classifies Ed25519, X25519, RSA, ECDSA and DSA as `quantumLevel: 0` (Shor-vulnerable), AES-128 and SHA-256 as Grover-weakened, AES-256/SHA-384/SHA-512 as classical-ok, and ML-KEM/ML-DSA/SLH-DSA as post-quantum.
- Self-inventory: release artifacts include a per-architecture `cbom.self-*.json` and `sbom.self-*.cdx.json`.
- DSSE envelopes carry a `signatures` array, so a second signature can be added without changing the envelope format.

## 5.5 Planned post-quantum work

- Optional dual signatures: Ed25519 + ML-DSA-65 (`ML-DSA-65` offers a balanced signature size/security trade-off; ML-DSA-87 is not used as default).
- LMS/XMSS option for firmware signing (hash-based, stateful; state-management warnings per SP 800-208).
- Algorithm identifiers in signing and verification paths are kept explicit; no algorithm selection is inferred from signature length.

## 5.6 Statement for the Technical File

> cra-kit signs artifacts with Ed25519 and uses SHA-256/SHA-512 for integrity hashing. Ed25519 is quantum-vulnerable (Shor's algorithm); it is classified as quantum security level 0 in the CBOM, and the CBOM reports quantum security levels for all detected cryptographic primitives. The DSSE signature envelope supports multiple signatures to allow a post-quantum algorithm such as ML-DSA-65 to be added alongside Ed25519. No post-quantum migration is required for current CRA obligations; customers with support periods beyond 2031 or post-quantum procurement requirements should plan for dual signatures.
