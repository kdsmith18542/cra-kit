// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <string.h>
#include "parsers.h"

// Skeleton: real impl mmaps ELF read-only, parses Build-ID note, DT_NEEDED, .comment.
int elf_get_build_id(const char *elf_path, char *out, size_t out_sz) {
    (void)elf_path;
    if (out_sz) out[0] = '\0';
    // TODO M1: implement without exec, bounded, no overflow.
    return 0;
}
