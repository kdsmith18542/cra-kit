// SPDX-License-Identifier: Apache-2.0
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include "parsers.h"

#define ELF_CAP (256u * 1024u * 1024u)

static int hex_of(const unsigned char *b, size_t n, char *out, size_t out_sz) {
    static const char *h = "0123456789abcdef";
    if (n * 2 + 1 > out_sz) return -1;
    for (size_t i = 0; i < n; i++) { out[2*i] = h[b[i] >> 4]; out[2*i+1] = h[b[i] & 15]; }
    out[2*n] = '\0';
    return 0;
}

static uint16_t rd16(const unsigned char *p, int le) {
    if (le) return (uint16_t)(p[0] | (p[1] << 8));
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd32(const unsigned char *p, int le) {
    if (le)
        return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
               ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t rd64(const unsigned char *p, int le) {
    if (le) {
        uint64_t lo = rd32(p, 1), hi = rd32(p + 4, 1);
        return lo | (hi << 32);
    } else {
        uint64_t hi = rd32(p, 0), lo = rd32(p + 4, 0);
        return (hi << 32) | lo;
    }
}

int elf_get_build_id(const char *elf_path, char *out, size_t out_sz) {
    if (out_sz) out[0] = '\0';
    if (!elf_path || !*elf_path) return 0;
    struct stat st;
    if (stat(elf_path, &st) != 0) return -1;
    if (st.st_size < 52 || (unsigned long long)st.st_size > ELF_CAP) return -1;
    long fsize = (long)st.st_size;
    FILE *f = fopen(elf_path, "rb");
    if (!f) return -1;

    unsigned char ident[16];
    if (fread(ident, 1, 16, f) != 16) { fclose(f); return -1; }
    if (ident[0] != 0x7f || ident[1] != 'E' || ident[2] != 'L' || ident[3] != 'F') {
        fclose(f);
        return -1;
    }
    int is64 = (ident[4] == 2);
    if (!is64 && ident[4] != 1) { fclose(f); return -1; }
    if (ident[5] != 1 && ident[5] != 2) { fclose(f); return -1; }
    int le = (ident[5] == 1);

    /* Read program header table location/size. */
    uint64_t phoff = 0;
    uint16_t phnum = 0, phentsize = 0;
    if (is64) {
        unsigned char eh[48];
        fseek(f, 16, SEEK_SET);
        if (fread(eh, 1, 48, f) != 48) { fclose(f); return -1; }
        phoff = rd64(eh + 16, le);
        phentsize = rd16(eh + 38, le);
        phnum = rd16(eh + 40, le);
    } else {
        unsigned char eh[36];
        fseek(f, 16, SEEK_SET);
        if (fread(eh, 1, 36, f) != 36) { fclose(f); return -1; }
        phoff = rd32(eh + 12, le);
        phentsize = rd16(eh + 26, le);
        phnum = rd16(eh + 28, le);
    }
    if (phnum > 100 || phentsize < (is64 ? 56u : 32u)) { fclose(f); return -1; }

    for (uint16_t i = 0; i < phnum; i++) {
        uint64_t off = 0, filesz = 0;
        uint32_t type = 0;
        uint64_t at = phoff + (uint64_t)i * phentsize;
        if (at + phentsize > (uint64_t)fsize) break;
        fseek(f, (long)at, SEEK_SET);
        if (is64) {
            unsigned char ph[56];
            if (fread(ph, 1, 56, f) != 56) break;
            type = rd32(ph, le);
            off = rd64(ph + 8, le);
            filesz = rd64(ph + 32, le);
        } else {
            unsigned char ph[32];
            if (fread(ph, 1, 32, f) != 32) break;
            type = rd32(ph, le);
            off = rd32(ph + 4, le);
            filesz = rd32(ph + 16, le);
        }
        if (type != 4) continue; /* PT_NOTE */
        if (off + filesz > (uint64_t)fsize || filesz > 64 * 1024) continue;
        /* Walk notes: namesz(4) descsz(4) type(4), name padded to 4, desc padded to 4. */
        uint64_t pos = off, end = off + filesz;
        while (pos + 12 <= end) {
            unsigned char hdr[12];
            fseek(f, (long)pos, SEEK_SET);
            if (fread(hdr, 1, 12, f) != 12) break;
            uint32_t namesz = rd32(hdr, le);
            uint32_t descsz = rd32(hdr + 4, le);
            uint32_t ntype = rd32(hdr + 8, le);
            if (namesz > 256 || descsz > 128) break;
            uint64_t name_at = pos + 12;
            uint64_t name_pad = (namesz + 3u) & ~3u;
            uint64_t desc_at = name_at + name_pad;
            uint64_t desc_pad = (descsz + 3u) & ~3u;
            if (desc_at + desc_pad > end + 4) break;
            char name[256] = {0};
            if (namesz) {
                fseek(f, (long)name_at, SEEK_SET);
                size_t rn = namesz < sizeof(name) - 1 ? namesz : sizeof(name) - 1;
                if (fread(name, 1, rn, f) != rn) break;
            }
            if (ntype == 3 && namesz >= 4 && strncmp(name, "GNU", 3) == 0 &&
                descsz >= 4 && descsz <= 64) {
                unsigned char desc[64];
                fseek(f, (long)desc_at, SEEK_SET);
                if (fread(desc, 1, descsz, f) != descsz) break;
                int rc = hex_of(desc, descsz, out, out_sz);
                fclose(f);
                return rc;
            }
            pos = desc_at + desc_pad;
        }
    }
    fclose(f);
    return 0; /* no Build-ID = empty string, not an error */
}
