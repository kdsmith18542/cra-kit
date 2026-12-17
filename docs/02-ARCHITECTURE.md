# 02 — Architecture

## 2.1 System context

```
[ C sources + build system ] -> [ compiler / linker ] -> firmware.elf + firmware.map + build.log
                                                      |
                                                      v
                                        [ cra-kit (offline CLI) ]
                                                      |
              +-----------------+---------------------+------------------+
              v                 v                     v                  v
      sbom.cdx.json      sbom.spdx.json          vex.json / cbom.json   .sig / .dsse.json
              |
              v
   [ CI gate / customer / authority verify ]
```

No daemon, no network. Language: C11. Single executable.

## 2.2 Modules

| Module | Responsibility | Files |
|---|---|---|
| CLI | argument parsing and dispatch: `init`, `keygen`, `sbom`, `sign`, `verify`, `vex`, `check`, `cbom`, `docs`, `diff`, `dsse` | `main.c`, `cmd_*.c` |
| Ingest | `compile_commands.json` parsing with link-trace pruning; build-log link tokens | `ingest_cc.c`, `ingest.h` |
| Map parsers | GNU ld/LLD, ARM armlink/Keil and IAR ILINK map parsing (bounded, streaming); generic object/archive token scan fallback | `map_gnu.c`, `map_lld.c`, `map_arm.c`, `map_iar.c`, `map_other.c`, `parsers.h` |
| ELF reader | ELF32/ELF64 little- and big-endian Build-ID, `DT_NEEDED`, `RUNPATH`/`RPATH` and `.comment` producer extraction; no exec, read-only | `elfread.c` |
| Graph | component dedup, deterministic ordering, archive-member and object hashing, vendored and package-owned identity purls | `graph.c`, `graph.h` |
| Package ownership | dpkg/apk sysroot databases, rpm manifests and Yocto SPDX 2.2/2.3 JSON import with deterministic path/source matching | `pkgown.c`, `pkgown.h` |
| Hash | SHA-256 and SHA-512 (FIPS 180-4) | `crypto.c`, `crypto.h` |
| Keys / signatures | Ed25519 wrapper over vendored Monocypher; in-process PKCS#11 key/state storage provider loaded with `dlopen` (`pkcs11:LABEL` paths); external-signature DSSE assembly (`dsse pae`/`attach`) for HSM/PKCS#11 workflows (`cmd_dsse.c`); ML-DSA-65 wrapper over vendored PQClean (FIPS 204); HSS/LMS and XMSS wrappers over vendored hash-sigs and XMSS reference code; PKCS#8/SPKI and CRA-KIT PEM keys; encrypted private keys (Argon2id + XChaCha20-Poly1305); stateful key locking and atomic state persistence; base64; detached and multi-signature DSSE envelopes with `alg` and threshold counting; keyring, legacy and DSSE-signed revocation lists | `ed25519.c`, `mldsa.c`, `stateful.c`, `keys.c`, `vendor/pqclean/`, `vendor/hash-sigs/`, `vendor/xmss/` |
| Vulnerability data | OSV-style JSON parser and version-range matcher (withdrawn handling, severity, percent-decoded purls); CISA KEV and VEX evaluation | `vuln.c`, `cmd_check.c` |
| Policy | strict TOML-subset `.crakit/policy.toml` loader and CI policy evaluation (evidence, thresholds, required algorithms, licenses, KEV age) | `policy.c`, `policy.h` |
| CBOM | crypto API token scan with quantum-security levels | `cmd_cbom.c` |
| Docs | Technical File and policy templates | `cmd_docs.c` |
| Diff | compares component lists of two CycloneDX SBOMs across hashes, purl and license | `cmd_diff.c` |
| Vendor | Monocypher 4.0.2 (Ed25519, AEAD, Argon2; BSD-2-Clause OR CC0-1.0), PQClean ML-DSA-65 clean (FIPS 204; CC0/public domain), Cisco hash-sigs (HSS/LMS; BSD-3-Clause), XMSS reference implementation (CC0), p11-kit PKCS#11 header definitions (permissive notice) | `vendor/monocypher/`, `vendor/pqclean/`, `vendor/hash-sigs/`, `vendor/xmss/`, `vendor/pkcs11/` |

## 2.3 SBOM data flow

1. Load `compile_commands.json`: translation units, source paths, object hints.
2. Parse `build.log`: linked objects and archives.
3. Parse the linker map: archive members and objects kept by the linker.
4. Read the ELF binary: Build-ID, `DT_NEEDED`, `RUNPATH`/`RPATH`, `.comment`; compute SHA-256 and SHA-512 of the artifact.
5. Load optional ownership inputs (dpkg/apk sysroot, rpm manifest, Yocto SPDX JSON) and match them to components by path/source.
6. Build the component graph: deduplicate, hash locatable component bytes, assign purl when a vendored identity (name + version) or package ownership record matches; otherwise `NOASSERTION`.
7. Emit deterministic CycloneDX 1.6 JSON and optionally SPDX 2.3 JSON.
8. Optionally add `DT_NEEDED` shared-object components and root dependency edges with `--elf-deps`.
9. Optionally sign the outputs: detached Ed25519 signature (when an Ed25519 key is given) and multi-algorithm DSSE envelope.

## 2.4 Interfaces

- Exit codes: `0` pass, `2` policy failure / invalid evidence, `3` usage error, `4` signature verification failure.
- PKCS#11 provider: key paths of the form `pkcs11:LABEL` are read/written as `CKO_DATA` token objects (`CKA_PRIVATE=true`, `CKA_TOKEN=true`) in the module named by `CRA_KIT_PKCS11_MODULE`; `CRA_KIT_PKCS11_TOKEN` selects a token by label and `CRA_KIT_PKCS11_PIN`/`CRA_KIT_PKCS11_PIN_FILE` supplies the user PIN. The module is loaded at runtime with `dlopen` (no build-time PKCS#11 dependency); private key/state material is loaded into process memory for in-process signing, and stateful state replacement destroys the old object then creates the new one under an advisory lock (fail-closed). Ed25519 paths of the form `pkcs11key:LABEL` are token-resident key objects generated with `CKM_EC_EDWARDS_KEY_PAIR_GEN` (private key non-extractable, `CKA_SIGN=true`) and signed with `CKM_EDDSA`, so private key bytes never leave the token; ML-DSA-65 paths of the same form use the PKCS#11 3.2 mechanisms `CKM_ML_DSA_KEY_PAIR_GEN` (`CKP_ML_DSA_65`) and `CKM_ML_DSA`, and each token signature is verified against the token public key before use; public keys can be exported to files, `pkcs11:` data objects, or read directly from the token via `--pub pkcs11key:LABEL`.
- Snapshot helper: `scripts/refresh_snapshots.py` (Python stdlib only, separate from the binary) queries OSV for SBOM purls, merges local OSV JSON, normalizes CISA KEV feeds and writes `.crakit/vuln.json` / `.crakit/kev.json` atomically; the `cra-kit` binary itself never accesses the network.
- Outputs: CycloneDX 1.6 JSON; SPDX 2.3 JSON; CycloneDX VEX 1.6 JSON; CBOM JSON; SARIF 2.1.0 for `check`.
- DSSE: `payloadType` is `application/vnd.cyclonedx+json`, `application/spdx+json` or `application/octet-stream`; PAE format `DSSEv1`; the `signatures` array holds one or more signatures, each with `keyid`, `alg` (`ed25519`, `ml-dsa-65`, `hss-lms` or `xmss`) and `sig`. Verification counts distinct signing keys with a valid non-revoked signature and honours `--min-signatures`.
- Determinism: no timestamps except the SPDX `creationInfo.created` date, which honours `SOURCE_DATE_EPOCH`; components sorted; identical inputs yield identical bytes. ELF `DT_NEEDED` components use deterministic `urn:cra-kit:elf-needed:` bom-refs and sorted sonames. ML-DSA-65 uses hedged signing, and HSS/LMS and XMSS signatures advance stateful private keys; DSSE envelopes containing those algorithms are not byte-identical across runs.

## 2.5 Build and distribution

- Hardening flags: `-Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE`, `-Wl,-z,relro,-z,now,-z,noexecstack -pie`.
- Reproducibility: `SOURCE_DATE_EPOCH`; sorted inputs; deterministic output.
- Targets: stripped (`-s`) static builds for `x86_64-linux-musl`, `aarch64-linux-gnu`, `riscv64-linux-gnu`. Cross builds are smoke-tested with `qemu-user` in CI.
- Release artifacts: binary, self-SBOM (CycloneDX + SPDX) and self-CBOM per target, schema-validated, plus build provenance attestation.
- Reproducibility: CI performs two clean builds and compares binary hashes and generated SBOM/SPDX bytes.

## 2.6 Resource limits

- Map and ELF inputs: 256 MB cap (8 KiB line cap for armlink/IAR); build log, SBOM and OSV inputs: 64 MB cap; ownership inputs: 64 MiB per file, 8192-byte lines, 32768 ownership entries; policy files: 64 KiB; snapshot helper requests/responses and inputs: 64 MiB caps.
- Component limits: up to 4096 map components, 8192 components in `check`, 2048 diff components, 4096 VEX pairs and 4096 OSV records; exceeding a table limit fails closed.
- JSON: one strict parser (`src/json.c`) for every JSON input, with nesting depth 100, a per-document node cap (4M nodes; 4096 per `vex.jsonl` line) and at most 256 DSSE signatures.
- JSON parsing: bounded node pool and recursion depth in the vulnerability parser; bounded scanners in SBOM/diff/ownership/policy parsing; streaming JSON writer for SBOM generation.
