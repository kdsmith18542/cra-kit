# 05 — PQC Assessment: Does cra-kit Need PQC Now?

**Verdict: NO immediate PQC migration required for v1.0 signatures, BUT crypto-agility + CBOM are mandatory now. Dual-signature (Ed25519 + ML-DSA) should ship as opt-in in v1.1.**

## 5.1 What PQC breaks (and what it doesn't)

- Shor breaks: RSA, ECDSA/ECDH, Ed25519/X25519, DSA. **Yes — Ed25519 is quantum-vulnerable despite being "modern".** CBOM scanners correctly flag `Ed25519/X25519 → migrate: ML-DSA / ML-KEM`.
- Grover weakens: AES-128, SHA-256 (effective 128→64 bits for preimage in theory). Mitigation: AES-256, SHA-384/512. No break.
- Hashes for integrity (SHA-256/512) do NOT need PQC replacement.

So `cra-kit` uses quantum-vulnerable crypto in exactly one place: **SBOM/provenance signatures (Ed25519)**. Hashing, VEX, and SBOM content are unaffected.

## 5.2 What the law/standards require in Dec 2026

| Source | Requirement for general CRA products | Applies to cra-kit v1.0? |
|---|---|---|
| NIST FIPS 203/204/205 (Aug 2024) | ML-KEM, ML-DSA, SLH-DSA finalized. Production-ready. | Use as libraries, not mandate. |
| NSA CNSA 2.0 | ML-KEM-1024 + ML-DSA-87 + LMS/XMSS for *National Security Systems*. New NSS acquisitions Jan 2027, full by 2030-33. | **No** — binds NSS + suppliers only. Do NOT hardcode CNSA-2.0-only params (ML-DSA-87 is 4627B sig — too big for MCU SBOM sidecars). |
| NIST IR 8547 / OMB M-26-15 (June 2026) + Dec 3 2026 note | High-value federal: PQC for key establishment by 2030, signatures by 2031. More aggressive timeline coming, not yet published. | Track, don't implement mandate yet. |
| EU CRA | No PQC algorithm mandate. Requires SBOM, vulnerability handling, secure updates, crypto hashes. | Must meet via Ed25519+SHA-384/512 today. |
| EU Quantum Act proposal COM(2026)965 Art.21 + EU PQC roadmap | NIS2 public admins must buy only PQC-capable + crypto-agile products (6mo after entry into force). National plans end 2026, high-risk migrated end 2030, medium end 2035. CBOM as evidence. | **Yes — agility + CBOM is the requirement.** Customer will ask: "Does your product support PQC / can you inventory crypto?" `cra-kit cbom` answers it. |
| CycloneDX 1.7 / ECMA-424 | Adds `cryptoProperties.nistQuantumSecurityLevel`, composite sigs. CISA to publish CBOM minimum elements by Mar 2027 (EO 14412). | Emit CBOM now; validate against 1.6 today, 1.7-ready. |

Bottom line: **No authority requires ML-DSA signatures on SBOMs in 2026-2027 for commercial CRA products.** Replacing Ed25519 now would hurt adoption (tooling, size, verification support) with no compliance benefit.

## 5.3 Secure-by-design decision for cra-kit

**v1.0 (ship):**
- Sign: Ed25519 (RFC 8032) detached + DSSE enveloped. Hash: SHA-256 + SHA-512. KDF/random: `getrandom`. TLS (only for `refresh`): TLS 1.3.
- CBOM: flag Ed25519/X25519/RSA/ECDSA as `quantumLevel: 0 (Shor-vulnerable)`, AES-128 as `Grover-weakened`, AES-256/SHA-384/512 as `OK`. This is honest and future-proof — avoids "Ed25519 trap".
- Crypto inventory of *itself*: publish `cbom.self.json` (what crypto the tool uses) + `sbom.self.json`.
- Agility: `crypto.c` provider interface: `sign(alg_id, ...)` where `alg_id ∈ {ed25519, mldsa-65, mldsa-87, slh-dsa-128f}`. Verify supports all, sign defaults to `ed25519`. Never hardcode `if (sig_len==64)`.

**v1.1 (opt-in):**
- Dual-sign: `Ed25519 + ML-DSA-65` in DSSE `signatures[]` (composite, per CycloneDX Tool Center pattern). ML-DSA-65 = balanced size/security (vs 87 = CNSA-5, huge). Verify both, require at least Ed25519.
- LMS/XMSS option for firmware signing use-case (hash-based, stateful — document state-management warning per SP 800-208).
- Hybrid TLS for `refresh`: `X25519+ML-KEM-768` when OpenSSL 3.5+ available.

**Explicit non-goals:**
- No QKD, no custom PQC, no hybrid KEM in SBOM signatures themselves (signatures ≠ key exchange).
- No dropping Ed25519 in v1.0 — would break `cosign`, `cyclonedx validate`, auditor interop.

## 5.4 Verification checklist (internal, reproducible)

- [ ] `cbom.json` marks tool's own Ed25519 as `quantumLevel:0` with `migrate: ML-DSA`.
- [ ] `verify` rejects alg-substitution (Ed25519 sig presented as ML-DSA).
- [ ] Tamper vectors: bit-flip, key-swap, JCS whitespace — all fail.
- [ ] `check --strict` warns if support-period extends beyond 2031 without PQC migration plan note in docs.
- [ ] No hardcoded key sizes; `crypto agility test`: add dummy `alg_id=0xFFFF` → clean `unsupported`, not crash.

## 5.5 Recommendation statement (for README / Technical File)

> `cra-kit v1.0 uses Ed25519 + SHA-384/512, which remains NIST-approved and CRA-sufficient in 2026-2027. Ed25519 is Shor-vulnerable; therefore the tool is crypto-agile, inventories all crypto in CBOM with quantum levels, and offers dual ML-DSA-65 signatures from v1.1. No PQC migration is required to deploy v1.0, but customers with support periods beyond 2031 or NIS2-Quantum procurement should enable dual signatures. This aligns with NIST IR 8547, CNSA 2.0 (NSS-only), and EU Quantum Act Art.21 agility requirements.
