# 04 — Security Specification

## 4.1 Security goals

1. The tool must not become an attack path into the firmware supply chain.
2. Generated SBOM, VEX and signature evidence must be tamper-evident and verifiable offline.
3. Missing evidence produces an explicit `skip` or `fail`; never a silent pass.
4. Least privilege: no network access, no execution of untrusted content, reproducible builds.

## 4.2 Threat model (STRIDE)

| Threat | Example | Control |
|---|---|---|
| Spoofing (artifact) | Attacker substitutes `firmware.map` or binary | `check --binary` binds the SBOM root SHA-256/512 to the binary; stale SBOM rejected |
| Tampering (evidence in transit) | SBOM modified after release | Ed25519 detached signatures and DSSE envelopes (Ed25519 and/or ML-DSA-65 per signature); `verify` and `check` reject any modification; threshold policies via `--min-signatures` |
| Repudiation | Maintainer denies triage decision | Append-only `.crakit/vex.jsonl` entries with CVE, verdict, justification, component, date |
| Information disclosure | SBOM reveals vulnerabilities | No publication by default; SBOMs are shared only with customers or authorities |
| Denial of service (parser) | Malformed or oversized map/log/JSON | Streaming parsers, 64–256 MB input caps, component/node/depth limits, fuzz testing |
| Elevation of privilege (tool) | Crafted input causes memory corruption | No `exec`, bounded buffers, ASan/UBSan and libFuzzer in CI |
| Supply chain (tool itself) | Compromised dependency | Zero runtime dependencies; vendored Monocypher 4.0.2 and PQClean ML-DSA-65 (CC0) pinned; schema validation, reproducibility check, self-SBOM and build provenance on release |
| Key compromise | Signing key disclosed | Key file permissions `0600`; optional passphrase encryption (Argon2id + XChaCha20-Poly1305); keyring revocation via `revoked.txt` or DSSE-signed `revoked.json.dsse.json`; warning to use HSM/KMS in production |

## 4.3 Secure coding rules (C11)

- Compiler flags: `-Wall -Wextra -Werror`, `-D_FORTIFY_SOURCE=2`, `-fstack-protector-strong`, `-fPIE`; linker: `-Wl,-z,relro,-z,now,-z,noexecstack -pie`.
- No `system()`, `popen()`, `gets()`, unbounded `strcpy`/`sprintf`; `snprintf` with explicit sizes.
- Parsers enforce size caps and fixed limits; recursive JSON parsing is depth-limited.
- ELF and map inputs are read without executing or mapping executable memory.
- Private keys are written with mode `0600`; key material buffers are wiped before release.
- Signature verification uses strict checks: canonical encodings, `S < L`, constant-time comparison; ML-DSA-65 is verified by vendored PQClean (no in-tree post-quantum arithmetic).
- Fuzz targets: linker map parser, vulnerability matcher and signature/DSSE parser, each run for 60 seconds per CI run on a seed corpus (300 seconds nightly).

## 4.4 Key management

- `keygen` reads random bytes from `/dev/urandom`, derives an Ed25519 key pair (and optional ML-DSA-65 key pair with `--pq-out/--pq-pub`), and writes private keys (`0600`) and public keys (`0644`).
- Key identifier: `keyid = SHA-256(public key)[0:8]`, 16 hex characters.
- Private key encryption: `keygen --passphrase-file FILE` encrypts Ed25519 and ML-DSA-65 private keys with Argon2id (16 MiB, 3 passes) and XChaCha20-Poly1305. Loading reads the passphrase from `CRA_KIT_PASSPHRASE_FILE` or `CRA_KIT_PASSPHRASE`; missing or wrong passphrases fail closed.
- Rotation: pass a directory of PEM public keys to `verify --pub` or `check --pub`; every PEM key is tried and the matching keyid is reported. ML-DSA-65 public keys are supplied with `--pq-pub`.
- Revocation: a keyring directory may contain legacy `revoked.txt`, or a DSSE-signed `revoked.json.dsse.json` verified with `revocation.pub.pem` (fail-closed if invalid). A signature that verifies only under a revoked key fails with exit code `4`.
- Threshold: `--min-signatures N` requires N distinct valid non-revoked signatures in a DSSE envelope (e.g. `--min-signatures 2` with Ed25519 and ML-DSA-65 public keys for dual verification).
- Private keys are unencrypted unless `--passphrase-file` is used; production deployments should use an HSM/KMS or encrypted storage.

## 4.5 Operational security

- Offline by default: no network calls in any command.
- Evidence files contain no absolute source paths, only base names and hashes.
- Release artifacts are built in CI from tagged commits: stripped static binaries, schema-validated CycloneDX/SPDX output, build provenance attestations; CI verifies reproducible builds.

## 4.6 Assurance

- Cryptography is delegated to vendored Monocypher for Ed25519/AEAD/Argon2 and vendored PQClean for ML-DSA-65; SHA-256/512 are implemented in-tree and covered by known-answer vectors.
- Test coverage includes RFC 8032 vectors, an ML-DSA-65 known-answer vector generated with an independent implementation, tamper vectors, OpenSSL interoperability, encrypted keys, threshold and revocation policies, exit-code behavior and deterministic output.
- ASan/UBSan runs the full test suite; CodeQL runs on pushes and pull requests; release builds are static, stripped and smoke-tested per architecture.
- See `docs/08-ASSURANCE.md` for details. CRA mapping is in `docs/07-COMPLIANCE-MATRIX.md`.
