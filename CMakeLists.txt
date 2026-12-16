cmake_minimum_required(VERSION 3.16)
project(cra-kit VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Hardening (GCC/Clang)
add_compile_options(-Wall -Wextra -Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong)
add_link_options(-Wl,-z,RelRO,-z,Now,-z,noexecstack)

# Sources (skeleton — parsers are stubs, wired for M1/M2)
set(SOURCES
  src/main.c
  src/cmd_init.c
  src/cmd_sbom.c
  src/cmd_stub.c
  src/map_gnu.c
  src/map_lld.c
  src/elfread.c
  src/graph.c
  src/crypto.c
)

add_executable(cra-kit ${SOURCES})
target_include_directories(cra-kit PRIVATE src include)

# Reproducible: no build timestamp in binary
target_compile_definitions(cra-kit PRIVATE CRA_KIT_VERSION="${PROJECT_VERSION}")

enable_testing()
add_test(NAME help COMMAND cra-kit --help)
add_test(NAME version COMMAND cra-kit version)

# M1: map parsers on 3 real-world-style maps
find_package(Python3 COMPONENTS Interpreter QUIET)
if(Python3_Interpreter_FOUND)
  add_test(NAME sbom_arm
    COMMAND sh -c "$<TARGET_FILE:cra-kit> sbom --map ${CMAKE_SOURCE_DIR}/tests/data/map_arm_gcc.map --binary $<TARGET_FILE:cra-kit> --cdx ${CMAKE_BINARY_DIR}/arm.cdx.json && ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/check_sbom.py ${CMAKE_BINARY_DIR}/arm.cdx.json 4")
  add_test(NAME sbom_riscv
    COMMAND sh -c "$<TARGET_FILE:cra-kit> sbom --map ${CMAKE_SOURCE_DIR}/tests/data/map_riscv_lld.map --binary $<TARGET_FILE:cra-kit> --cdx ${CMAKE_BINARY_DIR}/riscv.cdx.json && ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/check_sbom.py ${CMAKE_BINARY_DIR}/riscv.cdx.json 4")
  add_test(NAME sbom_musl
    COMMAND sh -c "$<TARGET_FILE:cra-kit> sbom --map ${CMAKE_SOURCE_DIR}/tests/data/map_x86_musl.map --binary $<TARGET_FILE:cra-kit> --cdx ${CMAKE_BINARY_DIR}/musl.cdx.json && ${Python3_EXECUTABLE} ${CMAKE_SOURCE_DIR}/tests/check_sbom.py ${CMAKE_BINARY_DIR}/musl.cdx.json 3")
endif()
