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
