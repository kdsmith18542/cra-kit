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
| CLI | argument parsing and dispatch: `init`, `keygen`, `sbom`, `sign`, `verify`, `vex`, `check`, `cbom`, `docs`, `diff` | `main.c`, `cmd_*.c` |
| Ingest | `compile_commands.json` parsing with link-trace pruning; build-log link tokens | `ingest_cc.c`, `ingest.h` |
| Map parsers | GNU ld and LLD map parsing (bounded, streaming); generic object/archive token scan for ARM armlink (Keil), IAR and similar maps | `map_gnu.c`, `map_lld.c`, `map_other.c`, `parsers.h` |
| ELF reader | ELF32/ELF64 header and `PT_NOTE`/`NT_GNU_BUILD_ID` extraction, little- and big-endian; no exec, read-only | `elfread.c` |
| Graph | component dedup, deterministic ordering, archive-member and object hashing, vendored identity purls | `graph.c`, `graph.h` |
| Hash | SHA-256 and SHA-512 (FIPS 180-4) | `crypto.c`, `crypto.h` |
| Keys / signatures | Ed25519 wrapper over vendored Monocypher; ML-DSA-65 wrapper over vendored PQClean (FIPS 204); PKCS#8/SPKI and CRA-KIT PEM keys; encrypted private keys (Argon2id + XChaCha20-Poly1305); base64; detached and multi-signature DSSE envelopes with `alg` and threshold counting; keyring, legacy and DSSE-signed revocation lists | `ed25519.c`, `mldsa.c`, `keys.c`, `vendor/pqclean/` |
| Vulnerability data | OSV-style JSON parser and version-range matcher; CISA KEV and VEX evaluation | `vuln.c`, `cmd_check.c` |
| CBOM | crypto API token scan with quantum-security levels | `cmd_cbom.c` |
| Docs | Technical File and policy templates | `cmd_docs.c` |
| Diff | compares component lists of two CycloneDX SBOMs | `cmd_diff.c` |
| Vendor | Monocypher 4.0.2 (Ed25519, AEAD, Argon2; BSD-2-Clause OR CC0-1.0), PQClean ML-DSA-65 clean (FIPS 204; CC0/public domain) | `vendor/monocypher/`, `vendor/pqclean/` |

## 2.3 SBOM data flow

1. Load `compile_commands.json`: translation units, source paths, object hints.
2. Parse `build.log`: linked objects and archives.
3. Parse the linker map: archive members and objects kept by the linker.
4. Read the ELF binary: Build-ID; compute SHA-256 and SHA-512 of the artifact.
5. Build the component graph: deduplicate, hash locatable component bytes, assign purl only when vendored identity (name + version) is explicit; otherwise `NOASSERTION`.
6. Emit deterministic CycloneDX 1.6 JSON and optionally SPDX 2.3 JSON.
7. Optionally sign the CycloneDX output: detached hex signature and DSSE envelope.

## 2.4 Interfaces

- Exit codes: `0` pass, `2` policy failure / invalid evidence, `3` usage error, `4` signature verification failure.
- Outputs: CycloneDX 1.6 JSON; SPDX 2.3 JSON; CycloneDX VEX 1.6 JSON; CBOM JSON; SARIF 2.1.0 for `check`.
- DSSE: `payloadType` is `application/vnd.cyclonedx+json`, `application/spdx+json` or `application/octet-stream`; PAE format `DSSEv1`; the `signatures` array holds one or more signatures, each with `keyid`, `alg` (`ed25519` or `ml-dsa-65`) and `sig`. Verification counts distinct valid non-revoked signatures and honours `--min-signatures`.
- Determinism: no timestamps except the SPDX `creationInfo.created` date, which honours `SOURCE_DATE_EPOCH`; components sorted; identical inputs yield identical bytes.

## 2.5 Build and distribution

- Hardening flags: `-Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE`, `-Wl,-z,relro,-z,now,-z,noexecstack -pie`.
- Reproducibility: `SOURCE_DATE_EPOCH`; sorted inputs; deterministic output.
- Targets: stripped (`-s`) static builds for `x86_64-linux-musl`, `aarch64-linux-gnu`, `riscv64-linux-gnu`. Cross builds are smoke-tested with `qemu-user` in CI.
- Release artifacts: binary, self-SBOM (CycloneDX + SPDX) and self-CBOM per target, schema-validated, plus build provenance attestation.
- Reproducibility: CI performs two clean builds and compares binary hashes and generated SBOM/SPDX bytes.

## 2.6 Resource limits

- Map and ELF inputs: 256 MB cap; build log and SBOM inputs: 64 MB cap; OSV file: 64 MB cap.
- Component limits: up to 4096 map components, 2048 diff components, 4096 VEX pairs.
- JSON parsing: bounded node pool and recursion depth in the vulnerability parser; streaming JSON writer for SBOM generation.
