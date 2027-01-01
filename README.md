# cra-kit — CRA sidecar for C firmware

[![CI](https://github.com/kdsmith18542/cra-kit/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/kdsmith18542/cra-kit/actions/workflows/ci.yml)
[![CodeQL](https://github.com/kdsmith18542/cra-kit/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/kdsmith18542/cra-kit/actions/workflows/codeql.yml)
[![License](https://img.shields.io/github/license/kdsmith18542/cra-kit)](LICENSE)

Single-binary, offline-first compliance tool for teams shipping C firmware on MCU, Linux and RISC-V.

```
firmware.elf + firmware.map + compile_commands.json + build.log
  -> sbom.cdx.json / sbom.spdx.json + vex.json + cbom.json + signatures
```

## Features

- **Build-truth SBOM**: GNU ld/LLD, dedicated ARM armlink/Keil and IAR ILINK linker-map parsers; `compile_commands.json` and build-log ingest; ELF32/ELF64 little- and big-endian Build-ID plus `DT_NEEDED`, `RUNPATH`/`RPATH` and `.comment` producer metadata; optional `--elf-deps` DT_NEEDED components and dependency edges; link-trace pruning; deterministic CycloneDX 1.6 and SPDX 2.3 JSON; SHA-256/512 hashes; purl only for known vendored or package-owned identities, `NOASSERTION` otherwise.
- **Package ownership enrichment**: dpkg/apk sysroot databases (`--pkg-db`), rpm manifests (`--rpm-manifest`) and Yocto SPDX 2.2/2.3 JSON (`--yocto-spdx`) add package version, purl, supplier and license to matched components.
- **Signing and verification**: Ed25519 through vendored Monocypher (BSD-2-Clause / CC0-1.0), optional ML-DSA-65 through vendored PQClean (FIPS 204, CC0), and optional stateful hash-based HSS/LMS (vendored Cisco hash-sigs, BSD-3-Clause) and XMSS (vendored reference implementation, CC0, XMSS-SHA2_10_256); PKCS#8/SPKI and CRA-KIT PEM keys; encrypted private keys (Argon2id + XChaCha20-Poly1305); detached `.sig` and multi-signature DSSE envelopes with per-signature algorithm (`ed25519`, `ml-dsa-65`, `hss-lms`, `xmss`); threshold policies (`--min-signatures`); keyring directories with `revoked.txt` or a DSSE-signed revocation list; OpenSSL-interoperable for Ed25519.
- **PKCS#11-backed key storage and token signing**: any key path may be `pkcs11:LABEL`; private/public keys and stateful HSS/LMS/XMSS state blobs are stored as private token objects (`CKO_DATA`) via a runtime-loaded PKCS#11 module (`CRA_KIT_PKCS11_MODULE`, `CRA_KIT_PKCS11_TOKEN`, `CRA_KIT_PKCS11_PIN`/`_PIN_FILE`), keeping key material off disk. Ed25519 and ML-DSA-65 keys may instead be generated and used as non-extractable token key objects (`pkcs11key:LABEL`; `CKM_EC_EDWARDS_KEY_PAIR_GEN` / `CKM_EDDSA`, or PKCS#11 3.2 `CKM_ML_DSA_KEY_PAIR_GEN` / `CKM_ML_DSA` on providers that implement them), so the private key never enters process memory.
- **External HSM signing workflow**: `dsse pae` exports the DSSE pre-authentication encoding for a file and `dsse attach` assembles an envelope from an externally produced Ed25519 signature (optionally validating keyid and signature against `--pub`) for HSM tools that are driven outside cra-kit.
- **CI gate (`check`)**: SBOM structure, binary hash binding, staleness, signature, VEX triage (CycloneDX VEX, OpenVEX, JSONL store), CISA KEV snapshot age/content, OSV-style package/ecosystem/version vulnerability matching (`--vuln`, with withdrawn-record skipping, severity reporting and percent-decoded purls), KEV resolution through OSV records when both are supplied, optional policy rules (`.crakit/policy.toml`: required evidence, signature thresholds, required signature algorithms, license allow/deny lists, KEV age limit), optional SARIF 2.1.0 output (`--sarif`). Missing evidence is reported as `skip`/`fail`, never as clean.
- **VEX**: append-only triage store (`.crakit/vex.jsonl`) and CycloneDX VEX export.
- **Offline snapshot helper**: optional stdlib-only `scripts/refresh_snapshots.py` builds deterministic `.crakit/vuln.json` / `.crakit/kev.json` snapshots (OSV API queries for SBOM purls, local OSV/KEV JSON merge, CISA KEV feed); the `cra-kit` binary itself makes no network requests.
- **CBOM**: crypto token scan with quantum security levels.
- **Technical File templates**: product description, STRIDE risk-assessment prompts, support-period statement, RFC 9116 `security.txt`, update procedure, PQC statement.
- **SBOM diff**: added / removed / changed components between two CycloneDX SBOMs, comparing SHA-256, SHA-512, purl and license fields.
- **Zero hard runtime dependencies** (PKCS#11 support is optional and loads the provider with `dlopen` only when a `pkcs11:` path is used); stripped static builds for x86_64-linux-musl, aarch64-linux-gnu and riscv64-linux-gnu, schema-validated CycloneDX/SPDX output, reproducible builds, provenance attestations, libFuzzer targets with nightly/weekly schedules and OSS-Fuzz project files, a 50kLOC performance benchmark, man page, shell completions and TGZ/DEB packaging.

## Quick start

```sh
cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build
./build/cra-kit --help
./build/cra-kit keygen --out key.pem --pub pub.pem
./build/cra-kit init
./build/cra-kit sbom --map build/firmware.map --ccdb build/compile_commands.json \
  --binary build/firmware.elf --key key.pem --cdx sbom.cdx.json --spdx sbom.spdx.json
./build/cra-kit verify sbom.cdx.json --pub pub.pem
./build/cra-kit vex add --cve CVE-2026-1234 --verdict not_affected \
  --justification "code not in linked image" --component mavlink
./build/cra-kit vex export --out vex.json
./build/cra-kit cbom --project-root . --out cbom.json
./build/cra-kit docs
./build/cra-kit check --sbom sbom.cdx.json --binary build/firmware.elf \
  --signature sbom.cdx.json.sig --pub pub.pem --vuln osv.json --strict
./build/cra-kit diff a.cdx.json b.cdx.json --fail-on-findings
# Optional snapshot refresh helper (separate from the offline binary):
python3 scripts/refresh_snapshots.py --sbom sbom.cdx.json --fetch-kev \
  --osv-out .crakit/vuln.json --kev-out .crakit/kev.json
```

## Install

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
cmake --install build --prefix /usr/local
```

The install step places the `cra-kit` binary, the `cra-kit(1)` man page
(`docs/cra-kit.1`), bash/zsh completions (`packaging/`) and the optional
snapshot helper (`scripts/refresh_snapshots.py`) under the chosen prefix.
Running `cpack` in the build directory produces TGZ/DEB packages.
See `CHANGELOG.md` for release history.

## Docs

- `CHANGELOG.md` — release history
- `docs/cra-kit.1` — man page (also installed by `cmake --install`)
- `docs/01-PRD.md` — product requirements
- `docs/02-ARCHITECTURE.md` — architecture and data flow
- `docs/03-FUNCTIONAL-SPEC.md` — CLI contract
- `docs/04-SECURITY-SPEC.md` — threat model and controls
- `docs/05-PQC-ASSESSMENT.md` — post-quantum posture and crypto agility
- `docs/06-PLAN.md` — roadmap and quality gates
- `docs/07-COMPLIANCE-MATRIX.md` — CRA mapping
- `docs/08-ASSURANCE.md` — cryptography and assurance notes

## License

Apache-2.0 — see `LICENSE`.

Bundled third-party code: Monocypher 4.0.2 (`vendor/monocypher/`), dual-licensed BSD-2-Clause OR CC0-1.0; see `vendor/monocypher/LICENSE.md`. PQClean ML-DSA-65 clean sources (`vendor/pqclean/`), CC0 / public domain; see `vendor/pqclean/ml-dsa-65/LICENSE`. Cisco hash-sigs (`vendor/hash-sigs/`), BSD-3-Clause; see `vendor/hash-sigs/license.txt`. XMSS reference implementation (`vendor/xmss/`), CC0 1.0; see `vendor/xmss/LICENSE`.
