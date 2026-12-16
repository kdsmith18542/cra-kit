# Cisco hash-sigs (vendored)

Origin: https://github.com/cisco/hash-sigs
Upstream commit: 77688282cbfc0070f5355efeae8d2ea2f57b9168 (2026-11-02)
License: BSD-3-Clause (see `license.txt`; copyright Cisco Systems, Inc.)

Minimal source set for HSS/LMS key generation, signing and verification:
the non-threaded `hss_lib.a` / `hss_verify.a` sources. Tests, demo,
`hss_thread_pthread.c`, and Makefile are not vendored. `hss_thread_single.c`
provides the single-threaded threading abstraction (no pthread dependency).

The code ships its own bundled SHA-256 (`sha256.c`). Local vendor patches:
`sha256.h` sets `USE_OPENSSL 0` (instead of the upstream default 1) so the
bundled implementation is compiled with no OpenSSL dependency; `hss_alloc.c`
and `lm_verify.c` add explicit `size_t` casts before unsigned multiplications
that are assigned to `size_t` (no behavior change; removes static-analysis
overflow warnings). Warning suppressions are applied per-file in
CMakeLists.txt.

Parameter sets used by cra-kit are fixed in `src/stateful.c`:
HSS levels = 2, LMS_SHA256_N32_H5 at both levels, LMOTS_SHA256_N32_W8.
