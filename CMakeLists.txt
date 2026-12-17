cmake_minimum_required(VERSION 3.16)
project(cra-kit VERSION 1.6.0 LANGUAGES C)

include(GNUInstallDirs)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Hardening (GCC/Clang) — lowercase relro/now required by GNU ld
add_compile_options(-Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE)
add_link_options(-Wl,-z,relro,-z,now,-z,noexecstack -pie)

option(CRA_KIT_ENABLE_COVERAGE "Instrument the build for code coverage" OFF)
if(CRA_KIT_ENABLE_COVERAGE)
  add_compile_options(--coverage)
  add_link_options(--coverage)
endif()

set(HASH_SIGS_SOURCES
  vendor/hash-sigs/endian.c
  vendor/hash-sigs/hash.c
  vendor/hash-sigs/hss.c
  vendor/hash-sigs/hss_alloc.c
  vendor/hash-sigs/hss_aux.c
  vendor/hash-sigs/hss_common.c
  vendor/hash-sigs/hss_compute.c
  vendor/hash-sigs/hss_derive.c
  vendor/hash-sigs/hss_generate.c
  vendor/hash-sigs/hss_keygen.c
  vendor/hash-sigs/hss_param.c
  vendor/hash-sigs/hss_reserve.c
  vendor/hash-sigs/hss_sign.c
  vendor/hash-sigs/hss_sign_inc.c
  vendor/hash-sigs/hss_thread_single.c
  vendor/hash-sigs/hss_verify.c
  vendor/hash-sigs/hss_verify_inc.c
  vendor/hash-sigs/hss_zeroize.c
  vendor/hash-sigs/lm_common.c
  vendor/hash-sigs/lm_ots_common.c
  vendor/hash-sigs/lm_ots_sign.c
  vendor/hash-sigs/lm_ots_verify.c
  vendor/hash-sigs/lm_verify.c
  vendor/hash-sigs/sha256.c
)

set(XMSS_SOURCES
  vendor/xmss/params.c
  vendor/xmss/hash.c
  vendor/xmss/hash_address.c
  vendor/xmss/randombytes.c
  vendor/xmss/wots.c
  vendor/xmss/xmss.c
  vendor/xmss/xmss_core.c
  vendor/xmss/xmss_commons.c
  vendor/xmss/utils.c
)

# Vendored code is kept unmodified where possible; suppress warnings that
# upstream does not build with -Wall -Wextra -Werror.
set_source_files_properties(${HASH_SIGS_SOURCES} ${XMSS_SOURCES}
  PROPERTIES COMPILE_OPTIONS "-O2;-Wno-sign-compare;-Wno-unused-parameter;-Wno-unused-variable;-Wno-unused-function;-Wno-unused-but-set-variable")
# Hash-based cryptography hashes large volumes via crypto.c; keep the
# vendor/hash-sigs, vendor/xmss and SHA-2 paths optimized in default builds.
set_source_files_properties(src/crypto.c src/stateful.c
  PROPERTIES COMPILE_OPTIONS "-O2")

set(SOURCES
  src/main.c
  src/cmd_init.c
  src/cmd_sbom.c
  src/cmd_check.c
  src/cmd_keygen.c
  src/cmd_verify.c
  src/cmd_sign.c
  src/cmd_diff.c
  src/cmd_vex.c
  src/cmd_cbom.c
  src/cmd_dsse.c
  src/cmd_docs.c
  src/util.c
  src/json.c
  src/map_gnu.c
  src/map_lld.c
  src/map_arm.c
  src/map_iar.c
  src/map_other.c
  src/elfread.c
  src/graph.c
  src/pkgown.c
  src/ingest_cc.c
  src/crypto.c
  src/ed25519.c
  src/keys.c
  src/mldsa.c
  src/stateful.c
  src/pkcs11_provider.c
  src/vuln.c
  src/policy.c
  vendor/monocypher/monocypher.c
  vendor/monocypher/monocypher-ed25519.c
  vendor/pqclean/ml-dsa-65/ntt.c
  vendor/pqclean/ml-dsa-65/packing.c
  vendor/pqclean/ml-dsa-65/poly.c
  vendor/pqclean/ml-dsa-65/polyvec.c
  vendor/pqclean/ml-dsa-65/reduce.c
  vendor/pqclean/ml-dsa-65/rounding.c
  vendor/pqclean/ml-dsa-65/sign.c
  vendor/pqclean/ml-dsa-65/symmetric-shake.c
  vendor/pqclean/common/fips202.c
  vendor/pqclean/common/randombytes.c
  ${HASH_SIGS_SOURCES}
  ${XMSS_SOURCES}
)

add_executable(cra-kit ${SOURCES})
target_include_directories(cra-kit PRIVATE src include vendor/monocypher
  vendor/pqclean/ml-dsa-65 vendor/pqclean/common vendor/hash-sigs vendor/xmss vendor/pkcs11)

# Reproducible: no build timestamp in binary
target_compile_definitions(cra-kit PRIVATE CRA_VERSION="${PROJECT_VERSION}" CRA_KIT_VERSION="${PROJECT_VERSION}")

enable_testing()
add_test(NAME help COMMAND cra-kit --help)
add_test(NAME version COMMAND cra-kit version)

# Unit tests: hashes, graph, purl/identity, archive hashing, map pruning
add_executable(test_graph
  tests/test_graph.c
  src/graph.c
  src/ingest_cc.c
  src/json.c
  src/map_gnu.c
  src/map_lld.c
  src/elfread.c
  src/crypto.c
)
target_include_directories(test_graph PRIVATE src)
add_test(NAME unit_graph
  COMMAND test_graph ${CMAKE_SOURCE_DIR}/tests/data ${CMAKE_BINARY_DIR})

# Unit tests: strict JSON parser
add_executable(test_json
  tests/test_json.c
  src/json.c
)
target_include_directories(test_json PRIVATE src)
add_test(NAME unit_json COMMAND test_json)

# Unit tests: Ed25519 RFC 8032 vectors + negative tests
add_executable(test_ed25519
  tests/test_ed25519.c
  src/ed25519.c
  src/crypto.c
  vendor/monocypher/monocypher.c
  vendor/monocypher/monocypher-ed25519.c
)
target_include_directories(test_ed25519 PRIVATE src vendor/monocypher)
add_test(NAME unit_ed25519 COMMAND test_ed25519)

# Unit tests: ML-DSA-65 KAT + roundtrip
add_executable(test_mldsa
  tests/test_mldsa.c
  src/mldsa.c
  vendor/pqclean/ml-dsa-65/ntt.c
  vendor/pqclean/ml-dsa-65/packing.c
  vendor/pqclean/ml-dsa-65/poly.c
  vendor/pqclean/ml-dsa-65/polyvec.c
  vendor/pqclean/ml-dsa-65/reduce.c
  vendor/pqclean/ml-dsa-65/rounding.c
  vendor/pqclean/ml-dsa-65/sign.c
  vendor/pqclean/ml-dsa-65/symmetric-shake.c
  vendor/pqclean/common/fips202.c
  vendor/pqclean/common/randombytes.c
)
target_include_directories(test_mldsa PRIVATE src
  vendor/pqclean/ml-dsa-65 vendor/pqclean/common)
add_test(NAME unit_mldsa COMMAND test_mldsa ${CMAKE_SOURCE_DIR}/tests/data)

# Unit tests: stateful hash-based signatures (LMS/HSS + XMSS KAT)
add_executable(test_stateful
  tests/test_stateful.c
  src/stateful.c
  src/crypto.c
  ${HASH_SIGS_SOURCES}
  ${XMSS_SOURCES}
)
target_include_directories(test_stateful PRIVATE src vendor/hash-sigs vendor/xmss)
add_test(NAME unit_stateful COMMAND test_stateful)

# Test-only PKCS#11 3.2 provider with ML-DSA-65 token keys (tests/test_m23.py).
if(UNIX)
  add_library(mock_pkcs11 MODULE
    tests/mock_pkcs11.c
    vendor/pqclean/ml-dsa-65/ntt.c
    vendor/pqclean/ml-dsa-65/packing.c
    vendor/pqclean/ml-dsa-65/poly.c
    vendor/pqclean/ml-dsa-65/polyvec.c
    vendor/pqclean/ml-dsa-65/reduce.c
    vendor/pqclean/ml-dsa-65/rounding.c
    vendor/pqclean/ml-dsa-65/sign.c
    vendor/pqclean/ml-dsa-65/symmetric-shake.c
    vendor/pqclean/common/fips202.c
    vendor/pqclean/common/randombytes.c)
  target_include_directories(mock_pkcs11 PRIVATE
    vendor/pkcs11 vendor/pqclean/ml-dsa-65 vendor/pqclean/common)
  # A shared module, so replace the executable-only -fPIE/-pie defaults.
  get_target_property(_mock_copts mock_pkcs11 COMPILE_OPTIONS)
  list(REMOVE_ITEM _mock_copts -fPIE)
  set_target_properties(mock_pkcs11 PROPERTIES
    C_VISIBILITY_PRESET hidden PREFIX ""
    COMPILE_OPTIONS "${_mock_copts};-fPIC"
    LINK_OPTIONS "-Wl,-z,relro,-z,now,-z,noexecstack")
  if(CRA_KIT_ENABLE_COVERAGE)
    target_link_options(mock_pkcs11 PRIVATE --coverage)
  endif()
endif()

find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  # Map fixtures (tests/data/*.map — note .gitignore exception;
  # these were previously swallowed by the *.map ignore rule)
  add_test(NAME sbom_arm
    COMMAND sh -c "$<TARGET_FILE:cra-kit> sbom --map ${CMAKE_SOURCE_DIR}/tests/data/map_arm_gcc.map --binary $<TARGET_FILE:cra-kit> --cdx ${CMAKE_BINARY_DIR}/arm.cdx.json && ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/check_sbom.py ${CMAKE_BINARY_DIR}/arm.cdx.json 6 unused.o spi.o")
  add_test(NAME sbom_riscv
    COMMAND sh -c "$<TARGET_FILE:cra-kit> sbom --map ${CMAKE_SOURCE_DIR}/tests/data/map_riscv_lld.map --binary $<TARGET_FILE:cra-kit> --cdx ${CMAKE_BINARY_DIR}/riscv.cdx.json && ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/check_sbom.py ${CMAKE_BINARY_DIR}/riscv.cdx.json 5")
  add_test(NAME sbom_musl
    COMMAND sh -c "$<TARGET_FILE:cra-kit> sbom --map ${CMAKE_SOURCE_DIR}/tests/data/map_x86_musl.map --binary $<TARGET_FILE:cra-kit> --cdx ${CMAKE_BINARY_DIR}/musl.cdx.json && ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/check_sbom.py ${CMAKE_BINARY_DIR}/musl.cdx.json 4 dead.o")
  # M2 integration: determinism, check exit codes, ccdb, self-build gate
  add_test(NAME m3_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m3.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m2_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m2.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m4_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m4.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m5_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m5.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m6_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m6.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m7_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m7.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m8_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m8.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m9_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m9.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m10_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m10.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m11_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m11.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m12_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m12.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m13_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m13.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m14_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m14.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m15_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m15.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m16_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m16.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m17_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m17.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m18_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m18.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m19_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m19.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m20_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m20.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  add_test(NAME m21_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m21.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  if(UNIX)
    add_test(NAME m23_integration
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m23.py
              $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} $<TARGET_FILE:mock_pkcs11>)
  endif()
  add_test(NAME m22_integration
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/test_m22.py
            $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  if(EXISTS ${CMAKE_SOURCE_DIR}/tests/bench_perf.py)
    add_test(NAME perf_50kloc
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/bench_perf.py
              $<TARGET_FILE:cra-kit> ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
  endif()
endif()

install(TARGETS cra-kit RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES docs/cra-kit.1 DESTINATION ${CMAKE_INSTALL_MANDIR}/man1)
install(FILES packaging/cra-kit.bash
        DESTINATION ${CMAKE_INSTALL_DATADIR}/bash-completion/completions
        RENAME cra-kit)
install(FILES packaging/_cra-kit
        DESTINATION ${CMAKE_INSTALL_DATADIR}/zsh/site-functions)
install(PROGRAMS scripts/refresh_snapshots.py
        DESTINATION ${CMAKE_INSTALL_DATADIR}/cra-kit)

# Packaging: TGZ release archives plus DEB when dpkg-deb is available.
set(CPACK_PACKAGE_NAME "cra-kit")
set(CPACK_PACKAGE_VERSION "${PROJECT_VERSION}")
set(CPACK_PACKAGE_VENDOR "cra-kit")
set(CPACK_PACKAGE_CONTACT "Keith <grywrm1337@gmail.com>")
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY
    "Offline CRA sidecar for C firmware: SBOM, signing, VEX, CBOM and vulnerability checks")
set(CPACK_RESOURCE_FILE_LICENSE "${CMAKE_SOURCE_DIR}/LICENSE")
set(CPACK_PACKAGE_INSTALL_DIRECTORY "cra-kit-${PROJECT_VERSION}")
set(CPACK_DEBIAN_PACKAGE_MAINTAINER "Keith <grywrm1337@gmail.com>")
set(CPACK_DEBIAN_PACKAGE_SECTION "devel")
set(CPACK_DEBIAN_PACKAGE_DEPENDS "libc6")
find_program(DPKG_DEB_EXECUTABLE dpkg-deb)
if(DPKG_DEB_EXECUTABLE)
  set(CPACK_GENERATOR "TGZ;DEB")
else()
  set(CPACK_GENERATOR "TGZ")
endif()
include(CPack)
