# Development

This guide covers building, testing, fuzzing and releasing cra-kit from the
repository. For the CLI contract see `docs/03-FUNCTIONAL-SPEC.md`, and for the
assurance claims and their limits see `docs/08-ASSURANCE.md`.

## Layout

| Path | Contents |
| --- | --- |
| `src/` | C11 implementation and CLI commands |
| `vendor/` | pinned Monocypher, PQClean ML-DSA-65, hash-sigs (HSS/LMS) and XMSS sources |
| `tests/` | C unit tests, Python integration tests (`test_m2.py`–`test_m23.py`), fixtures, seed corpora and the libFuzzer targets |
| `oss-fuzz/` | OSS-Fuzz project files and `build.sh` for the three fuzz targets |
| `docs/` | product, architecture, functional, security, PQC, plan, compliance, assurance and man-page sources |
| `packaging/` | shell completions and `self-sbom.sh` |
| `scripts/` | standalone stdlib-only `refresh_snapshots.py` helper (not part of the offline binary) |
| `.github/workflows/` | CI, CodeQL, fuzzing and release workflows |
| `CMakeLists.txt`, `Makefile` | build, test, install and CPack definitions; `project()` sets the version |
| `requirements-ci.txt` | pinned Python packages for CycloneDX/SPDX format validation |

## Building and testing

Requirements: CMake ≥ 3.16, a C11 compiler, Python 3 for the integration and
format-validation tests, and optionally SoftHSM2 (`softhsm2-util` plus
`libsofthsm2.so`) for the PKCS#11 integration tests. The C tests build with
`-Wall -Wextra -Werror`; the build does not use the network.

```sh
# Makefile shortcuts: build, test (build + ctest), clean
make build
make test
make clean

# Equivalent direct CMake flow
cmake -S . -B build -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure
```

`ctest` runs the `help`/`version` smoke tests, the C unit tests (`test_graph`,
`test_ed25519`, `test_mldsa`, `test_stateful`, and `test_p11_pqc` against the
in-memory mock PKCS#11 module built as `libmock_p11.so`) and, when CMake finds
Python 3, the SBOM fixture checks, `test_m2.py`–`test_m23.py` and
`bench_perf.py`.

### PKCS#11 / SoftHSM2 tests

`test_m21.py` needs `softhsm2-util` and the SoftHSM2 PKCS#11 module. On
Ubuntu/Debian:

```sh
sudo apt-get install -y --no-install-recommends softhsm2
CRA_KIT_REQUIRE_PKCS11_TEST=1 ctest --test-dir build --output-on-failure
```

Without `CRA_KIT_REQUIRE_PKCS11_TEST=1`, `test_m21.py` prints a skip and exits
successfully when SoftHSM2 is unavailable. With it set, missing SoftHSM2 is an
error, so CI cannot silently skip the token tests. `CRA_KIT_SOFTHSM2_UTIL` and
`CRA_KIT_PKCS11_TEST_MODULE` override the util and module paths. SoftHSM2 does
not implement the PQC token mechanisms; PQC token plumbing is covered by the
mock-module test and SoftHSM2 covers Ed25519 plus fail-closed PQC behaviour.

### Format validation

`tests/validate_formats.py` validates CycloneDX 1.6 and SPDX 2.3 output using
the pins in `requirements-ci.txt`. CI does this in a throwaway virtualenv (the
pins were validated with Python 3.12):

```sh
python3 -m venv /tmp/cra-kit-validate-venv
/tmp/cra-kit-validate-venv/bin/pip install -r requirements-ci.txt
mkdir -p /tmp/cra-kit-formats
SOURCE_DATE_EPOCH=1797000000 ./build/cra-kit sbom \
  --map tests/data/map_arm_gcc.map \
  --binary ./build/cra-kit \
  --cdx /tmp/cra-kit-formats/sample.cdx.json \
  --spdx /tmp/cra-kit-formats/sample.spdx.json
/tmp/cra-kit-validate-venv/bin/python tests/validate_formats.py \
  --cdx /tmp/cra-kit-formats/sample.cdx.json \
  --spdx /tmp/cra-kit-formats/sample.spdx.json
```

### Coverage

```sh
cmake -S . -B build-coverage \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DCRA_KIT_ENABLE_COVERAGE=ON
cmake --build build-coverage -j
CRA_KIT_REQUIRE_PKCS11_TEST=1 ctest --test-dir build-coverage --output-on-failure
gcovr -r . --xml coverage.xml --fail-under-line 50
```

CI runs this configuration on Ubuntu with `gcovr` and enforces a 50% line
coverage floor (the assurance notes record about 84.5% at the time of writing).

### Reproducibility

A fixed `SOURCE_DATE_EPOCH=1797000000` is used for reproducible builds and
SBOM/SPDX output. CI configures and builds two clean trees, compares the
`cra-kit` binaries byte-for-byte, then generates SBOMs with each binary and
compares both CycloneDX and SPDX JSON files. Re-run the same flow by hand with
two separate build directories; `packaging/self-sbom.sh` builds a self-SBOM and
self-CBOM without network access.

### Sanitizers

The fuzz workflows compile the fuzz targets with
`-fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all`. The `ci.yml`
`sanitizers` job also builds the project with ASan/UBSan and runs CTest under
it. The same run can be reproduced locally:

```sh
cmake -S . -B build-asan \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
cmake --build build-asan -j
LSAN_OPTIONS=suppressions="$PWD/tests/lsan_pkcs11.supp" \
  CRA_KIT_REQUIRE_PKCS11_TEST=1 \
  ctest --test-dir build-asan --output-on-failure
```

`tests/lsan_pkcs11.supp` suppresses only LeakSanitizer reports whose allocation
stack includes `libcrypto` from the dlopen'd SoftHSM2 provider; cra-kit
allocations remain checked.

## Continuous integration

All workflows pin each GitHub Action to a full commit SHA with its version in a
comment. `.github/dependabot.yml` groups weekly GitHub Actions updates into one
PR and updates the SHA and comment together. Existing workflow triggers and jobs
are otherwise unchanged.

| Workflow | Triggers | What it does |
| --- | --- | --- |
| `ci.yml` | `push`, `pull_request` | `build` job on `ubuntu-latest`: CMake configure/build, install `softhsm2`, run `ctest` with `CRA_KIT_REQUIRE_PKCS11_TEST=1`, smoke `version`/`init --help`, validate generated CycloneDX/SPDX with `requirements-ci.txt`, and run the two-build reproducibility check. `coverage` job: coverage build, required PKCS#11 tests, `gcovr --fail-under-line 50`, upload `coverage.xml` artifact. `sanitizers` job: ASan/UBSan build and CTest run. |
| `codeql.yml` | `push`, `pull_request` | CodeQL C analysis on `ubuntu-latest` with `security-events: write` and `contents: read`; configures and builds with CMake before analysis. |
| `fuzz.yml` | `push` to `main`, `pull_request` | Installs `clang`; validates `oss-fuzz/build.sh` with ASan/UBSan and runs each fuzz target for 2 s; then runs `map`, `vuln` and `sig` for 60 s each with the committed seed corpora. |
| `fuzz-nightly.yml` | `schedule` (`17 3 * * *`), `workflow_dispatch` | Same three targets and corpora, 300 s per target (`fail-fast: false`). |
| `fuzz-weekly.yml` | `schedule` (`43 4 * * 0`), `workflow_dispatch` | Same three targets and corpora, 1800 s per target (`fail-fast: false`). |
| `release.yml` | tags `v*`, `workflow_dispatch` | Static stripped builds for `x86_64-linux-musl`, `aarch64-linux-gnu` and `riscv64-linux-gnu`; qemu smoke tests for the cross targets; per-target self-SBOM/CBOM; format validation; build-provenance attestation; artifact upload; attach artifacts to the GitHub release on tag runs. |

CI is intentionally Linux x86-64 only; see the gaps below. A separate
`ci-style.yml` is not present because there is no formatting/lint configuration
in the repository to enforce; build warnings are `-Werror` in CMake.

## Fuzzing

The three libFuzzer targets share sources with the unit/integration suites:

| Target | Corpus | Covers |
| --- | --- | --- |
| `fuzz_map` | `tests/corpus/map` | GNU/LLD, armlink, IAR and generic linker-map parsers |
| `fuzz_vuln` | `tests/corpus/vuln` | OSV-style vulnerability matching |
| `fuzz_sig` | `tests/corpus/sig` | signature/DSSE parsing and verification plumbing |

Build all three the same way the `fuzz` workflow validates OSS-Fuzz packaging:

```sh
mkdir -p /tmp/oss-fuzz-out
CC=clang CXX=clang++ CFLAGS="-g -O1 -fsanitize=address,undefined" \
  CXXFLAGS="-g -O1 -fsanitize=address,undefined" \
  LIB_FUZZING_ENGINE="-fsanitize=fuzzer" OUT=/tmp/oss-fuzz-out \
  bash oss-fuzz/build.sh
/tmp/oss-fuzz-out/fuzz_map -max_total_time=60 -timeout=5 tests/corpus/map
/tmp/oss-fuzz-out/fuzz_vuln -max_total_time=60 -timeout=5 tests/corpus/vuln
/tmp/oss-fuzz-out/fuzz_sig -max_total_time=60 -timeout=5 tests/corpus/sig
```

`build.sh` also zips each seed corpus into `$OUT/fuzz_<name>_seed_corpus.zip`
when `zip` is available. To build one target directly, mirror the compile
command in `fuzz.yml` (for example `clang -g -O1
-fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -Isrc
tests/fuzz_map.c src/map_gnu.c src/map_arm.c src/map_iar.c src/map_other.c -o
/tmp/fuzz_map`). Budgets are 60 s per target in `fuzz.yml`, 300 s nightly and
1800 s weekly. The OSS-Fuzz project files live in `oss-fuzz/`; upstream
onboarding is still pending per `CHANGELOG.md`.

## Release

1. Update `VERSION` in the `project(cra-kit VERSION ...)` line of
   `CMakeLists.txt` and add a `CHANGELOG.md` section.
2. Tag the commit `vX.Y.Z` and push the tag, or run `release.yml` manually with
   `workflow_dispatch` (manual runs build and upload workflow artifacts but do
   not attach them to a GitHub release).
3. `release.yml` builds each static target with `-DCMAKE_C_FLAGS="-static"
   -DCMAKE_EXE_LINKER_FLAGS="-static -s"`, checks the binary is stripped, runs
   `cra-kit version` under qemu where needed, generates `sbom.self-<target>` and
   `cbom.self-<target>.json`, validates SBOM formats, attests `dist/*` with
   GitHub build provenance, uploads the target artifacts, and on tag runs
   creates/updates the GitHub release with `gh` and generated notes.

Release artifacts are static binaries plus self-SBOM/CBOM JSON. Local/install
packaging via `cpack` produces TGZ/DEB archives, but `release.yml` does not
invoke `cpack` or attach those packages. Static musl builds cannot load a
PKCS#11 provider with `dlopen` (see `docs/08-ASSURANCE.md`); use a dynamic build
for token-backed workflows.

## Known gaps and follow-ups

- **Platform coverage:** build, coverage, CodeQL and fuzzing run only on
  `ubuntu-latest` x86-64. ARM64 and RISC-V binaries are cross-compiled and
  qemu-smoke-tested only in the release workflow on tags/manual runs. There is
  no native macOS, Windows or Linux ARM CI, and no 32-bit ARM release target.
- **Sanitizers:** the full CTest suite is not run under ASan/UBSan in a
  workflow; only fuzz targets use ASan/UBSan in CI. Add a sanitizer job if that
  assurance claim needs CI enforcement.
- **Lint/style:** no clang-format, shellcheck or Python lint job exists, and no
  formatter configuration is checked in. `ci-style.yml` was intentionally not
  added.
- **Pinned toolchains and dependencies:** runner images are `ubuntu-latest` and
  apt packages (`softhsm2`, `clang`, `gcovr`) are unpinned; `requirements-ci.txt`
  pins Python packages but was validated with Python 3.12 while the CI runner's
  Python version floats. Dependabot only tracks GitHub Actions; Python pins and
  vendored C sources are updated manually. CodeQL has no scheduled run, and no
  dependency-review/secret-scanning workflow is configured.
- **Fuzzing:** nightly and weekly workflows run the same targets with different
  time budgets; a corpus regression job or corpus artifact upload is not
  configured, and OSS-Fuzz onboarding is pending.
- **Release:** no Windows/macOS binaries, no CPack TGZ/DEB attachment in
  `release.yml`, and no cross-target reproducibility check. The workflow
  generates self-SBOM/CBOM and GitHub provenance attestations but does not sign
  the self-SBOM with DSSE even though `SECURITY.md` says releases ship DSSE
  signatures; reconcile that before relying on the claim. Coverage enforces a
  line-only 50% floor.
- **README badges:** not added because `README.md` has uncommitted local edits.
  After those edits land, add `ci`/`codeql`/`release` status badges and link
  this development guide from the README docs list.
