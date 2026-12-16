# 02 — Architecture

## 2.1 System context
```
[ C source + CMake/Make ] --> [ compiler (gcc/clang) ] --> [ firmware.elf + .map + build.log ]
                                   |
                                   v
                          [ cra-kit (offline) ] --> sbom.cdx.json + vex.json + cbom.json + sigs
                                   |
                                   v
                          [ CI gate / authority verify / customer ]
```

No daemon, no network. Library + CLI in one repo. Language: C11.

## 2.2 Logical components

| Crate/Module | Responsibility | Key files |
|---|---|---|
| `ingest` | Parse `compile_commands.json`, depfiles (`.d`), `build.log` link lines, `ar` lines | `ingest_cc.c`, `ingest_log.c` |
| `mapparse` | GNU ld + lld map parsers → archive member → object → symbol | `map_gnu.c`, `map_lld.c` |
| `elfread` | ELF: DT_NEEDED, RUNPATH, Build-ID, compiler comment, `.comment`, debug `DW_AT_producer` | `elf.c` (libelf, no exec) |
| `normalize` | Merge to component graph, dedup, hash (SHA-256/512), purl generation | `graph.c` |
| `vuln` | Offline match against bundled OSV/KEV snapshot; output `vex` skeleton | `match.c` |
| `crypto` | Hash, sign, verify; crypto-agile provider interface | `crypto.c`, `crypto_ed25519.c`, `crypto_mldsa.c` (v1.1) |
| `cbom` | Scan source for crypto use (OpenSSL/mbedTLS API names) → CycloneDX `cryptoProperties` + `nistQuantumSecurityLevel` | `cbom.c` |
| `policy` | Optional libtcc rule engine: `allow_if()` in C, sandboxed | `policy_tcc.c` (sandboxed fork+seccomp) |
| `docs` | Templates for Technical File, disclosure policy | `templates/` |
| `cli` | `init/sbom/vex/check/verify/docs/diff` | `main.c` |

## 2.3 Data flow (sbom)
1. Load `compile_commands.json` → TU → flags, `-D`, `-I`, `-march/-mabi`.
2. Load depfiles → header set per TU.
3. Parse link line from `build.log -v` → objects + `-l` + `.a` order.
4. Parse `.map` → which `.o` from which `.a` actually kept (GC-sections aware).
5. Read ELF → confirm linked set + Build-ID + interpreter.
6. Build graph → assign supplier (Debian `dpkg -S` if available, else `unknown` + NOASSERTION, never fake).
7. Emit CycloneDX 1.6 JSON with CISA-2026 fields + externalRefs + hashes.

## 2.4 Interfaces
- CLI exit codes: 0 pass, 2 policy fail, 3 usage error, 4 verify fail.
- JSON schemas pinned: CycloneDX 1.6 schema + VEX 1.0. All outputs `canonical JSON (JCS)` before signing.
- DSSE envelope: `payloadType: application/vnd.cyclonedx+json`, dual sigs array (v1.1).

## 2.5 Build & distribution
- Primary: `zig cc` or `musl-gcc -static`, `-O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong -Wl,-z,RelRO,-z,Now`.
- Reproducible: `SOURCE_DATE_EPOCH`, sorted inputs, no timestamps in output except `metadata.timestamp` (explicit).
- Targets: `x86_64-linux-musl`, `aarch64-linux-musl`, `riscv64-linux-musl`. No `glibc` dependency.
- Self-SBOM: every release ships its own `sbom.cdx.json` + provenance (SLSA v1).

## 2.6 Performance budgets
- <60s / 50kLOC, <50 MB RSS, no heap exec (`W^X`), streaming JSON writer, mmap ELF read-only.
