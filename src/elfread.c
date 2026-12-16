// SPDX-License-Identifier: Apache-2.0
#define _POSIX_C_SOURCE 200809L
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
    FILE *f = fopen(elf_path, "rb");
    if (!f) return -1;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 52 || (unsigned long long)st.st_size > ELF_CAP) {
        fclose(f);
        return -1;
    }
    long fsize = (long)st.st_size;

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

/* ---- ELF metadata (.dynamic DT_NEEDED/RUNPATH + .comment) ---- */

#define ELF_META_MAX_LOADS 128
#define ELF_META_MAX_PHNUM 256
#define ELF_META_MAX_SECTIONS 16384
#define ELF_META_MAX_DYN_ENTRIES 16384
#define ELF_META_DYN_CAP (4u * 1024u * 1024u)
#define ELF_META_COMMENT_CAP 16384u

typedef struct {
    uint64_t vaddr;
    uint64_t off;
    uint64_t filesz;
} elf_load_t;

/* 1 read, 0 out-of-bounds/short, -1 I/O error. */
static int elf_read_exact(FILE *f, uint64_t off, unsigned char *buf,
                          size_t len, uint64_t fsize) {
    if (off > fsize || (uint64_t)len > fsize - off) return 0;
    if (len == 0) return 1;
    if (fseek(f, (long)off, SEEK_SET) != 0) return -1;
    if (fread(buf, 1, len, f) != len) return ferror(f) ? -1 : 0;
    return 1;
}

static int elf_map_vaddr(uint64_t vaddr, const elf_load_t *loads, size_t nloads,
                         uint64_t fsize, uint64_t *off_out, uint64_t *avail_out) {
    for (size_t i = 0; i < nloads; i++) {
        if (vaddr < loads[i].vaddr) continue;
        uint64_t delta = vaddr - loads[i].vaddr;
        if (delta >= loads[i].filesz) continue;
        if (loads[i].off > fsize || delta > fsize - loads[i].off) continue;
        uint64_t off = loads[i].off + delta;
        uint64_t avail = loads[i].filesz - delta;
        if (avail > fsize - off) avail = fsize - off;
        *off_out = off;
        *avail_out = avail;
        return 1;
    }
    return 0;
}

/* Write a value at dynamic value offset into buf.
 * Returns 1 complete NUL-terminated string, 2 truncated to cap-1 bytes,
 * 0 missing/malformed, -1 I/O error. */
static int elf_read_cstr(FILE *f, uint64_t fsize, uint64_t base_off,
                         uint64_t limit, uint64_t off, char *buf, size_t cap) {
    if (cap == 0) return 0;
    buf[0] = '\0';
    if (off >= limit) return 0;
    if (base_off > fsize || off > fsize - base_off) return 0;
    uint64_t abs = base_off + off;
    uint64_t avail = limit - off;
    if (avail > fsize - abs) avail = fsize - abs;
    if (avail == 0) return 0;
    size_t want = avail < (uint64_t)cap ? (size_t)avail : cap;
    if (fseek(f, (long)abs, SEEK_SET) != 0) return -1;
    if (fread(buf, 1, want, f) != want) return ferror(f) ? -1 : 0;
    for (size_t i = 0; i < want; i++) {
        if (buf[i] == '\0') return 1;
    }
    if (avail > (uint64_t)cap) {
        buf[cap - 1] = '\0';
        return 2;
    }
    buf[0] = '\0';
    return 0;
}

static int elf_is_printable(const char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

static int elf_is_trim_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static void elf_producer_append(cra_elf_meta_t *out, const unsigned char *s,
                                size_t len) {
    while (len && elf_is_trim_ws(*s)) { s++; len--; }
    while (len && elf_is_trim_ws(s[len - 1])) len--;
    if (!len) return;
    for (size_t i = 0; i < len; i++)
        if (s[i] < 0x20 || s[i] > 0x7e) return;
    size_t cur = strlen(out->producer);
    size_t max = sizeof(out->producer);
    size_t sep = cur ? 2u : 0u;
    if (cur + sep >= max - 1) return;
    size_t room = max - 1 - cur - sep;
    size_t take = len < room ? len : room;
    if (!take) return;
    if (sep) {
        out->producer[cur++] = ';';
        out->producer[cur++] = ' ';
    }
    memcpy(out->producer + cur, s, take);
    cur += take;
    out->producer[cur] = '\0';
}

static int elf_parse_dynamic(FILE *f, uint64_t fsize, int is64, int le,
                             const elf_load_t *loads, size_t nloads,
                             uint64_t dyn_off, uint64_t dyn_filesz,
                             cra_elf_meta_t *out) {
    uint64_t entsize = is64 ? 16u : 8u;
    if (dyn_off > fsize || dyn_filesz > fsize - dyn_off) return 0;
    if (dyn_filesz > ELF_META_DYN_CAP) dyn_filesz = ELF_META_DYN_CAP;
    uint64_t entries = dyn_filesz / entsize;
    if (entries > ELF_META_MAX_DYN_ENTRIES) entries = ELF_META_MAX_DYN_ENTRIES;

    uint64_t needed_off[CRA_ELF_META_MAX_NEEDED];
    size_t needed_n = 0;
    uint64_t strtab_vaddr = 0, strsz = 0;
    int have_strtab = 0, have_strsz = 0;
    int have_runpath = 0, have_rpath = 0;
    uint64_t runpath_off = 0, rpath_off = 0;

    unsigned char ent[16];
    for (uint64_t i = 0; i < entries; i++) {
        uint64_t at = dyn_off + i * entsize;
        int rr = elf_read_exact(f, at, ent, (size_t)entsize, fsize);
        if (rr < 0) return -1;
        if (rr == 0) break;
        uint64_t tag, val;
        if (is64) {
            tag = rd64(ent, le);
            val = rd64(ent + 8, le);
        } else {
            tag = rd32(ent, le);
            val = rd32(ent + 4, le);
        }
        if (tag == 0) break;
        if (tag == 1) { /* DT_NEEDED */
            if (needed_n < CRA_ELF_META_MAX_NEEDED)
                needed_off[needed_n++] = val;
        } else if (tag == 5) { /* DT_STRTAB */
            strtab_vaddr = val;
            have_strtab = 1;
        } else if (tag == 10) { /* DT_STRSZ */
            strsz = val;
            have_strsz = 1;
        } else if (tag == 15) { /* DT_RPATH */
            rpath_off = val;
            have_rpath = 1;
        } else if (tag == 29) { /* DT_RUNPATH */
            runpath_off = val;
            have_runpath = 1;
        }
    }
    if (!have_strtab || nloads == 0) return 0;

    uint64_t strtab_off = 0, avail = 0;
    if (!elf_map_vaddr(strtab_vaddr, loads, nloads, fsize, &strtab_off, &avail))
        return 0;
    uint64_t limit = avail;
    if (have_strsz && strsz < limit) limit = strsz;
    if (limit == 0) return 0;

    char tmp[CRA_ELF_NEEDED_MAX];
    for (size_t i = 0; i < needed_n; i++) {
        int cr = elf_read_cstr(f, fsize, strtab_off, limit, needed_off[i],
                               tmp, sizeof(tmp));
        if (cr < 0) return -1;
        if (cr != 1 || !tmp[0] || !elf_is_printable(tmp)) continue;
        if (out->needed_n < CRA_ELF_META_MAX_NEEDED) {
            snprintf(out->needed[out->needed_n],
                     sizeof(out->needed[out->needed_n]), "%s", tmp);
            out->needed_n++;
        }
    }
    /* Deterministic lexicographic order + dedup. */
    for (size_t i = 1; i < out->needed_n; i++) {
        char key[CRA_ELF_NEEDED_MAX];
        memcpy(key, out->needed[i], sizeof(key));
        size_t j = i;
        while (j > 0 && strcmp(out->needed[j - 1], key) > 0) {
            memcpy(out->needed[j], out->needed[j - 1], CRA_ELF_NEEDED_MAX);
            j--;
        }
        memcpy(out->needed[j], key, CRA_ELF_NEEDED_MAX);
    }
    size_t uniq = 0;
    for (size_t i = 0; i < out->needed_n; i++) {
        if (uniq == 0 || strcmp(out->needed[uniq - 1], out->needed[i]) != 0) {
            if (uniq != i)
                memcpy(out->needed[uniq], out->needed[i], CRA_ELF_NEEDED_MAX);
            uniq++;
        }
    }
    out->needed_n = uniq;

    if (have_runpath || have_rpath) {
        uint64_t roff = have_runpath ? runpath_off : rpath_off;
        int cr = elf_read_cstr(f, fsize, strtab_off, limit, roff,
                               out->runpath, sizeof(out->runpath));
        if (cr < 0) return -1;
        if (cr == 0 || !elf_is_printable(out->runpath)) out->runpath[0] = '\0';
    }
    return 0;
}

static int elf_parse_comments(FILE *f, uint64_t fsize, int is64, int le,
                              uint64_t shoff, uint16_t shentsize,
                              uint16_t shnum, uint16_t shstrndx,
                              cra_elf_meta_t *out) {
    uint64_t min_sh = is64 ? 64u : 40u;
    if (shoff == 0 || shentsize < min_sh || shoff > fsize) return 0;
    uint64_t nsec = shnum;
    uint64_t shstr = shstrndx;
    unsigned char sh[64];
    if (nsec == 0 || shstr == 0xffffu) {
        int rr = elf_read_exact(f, shoff, sh, (size_t)min_sh, fsize);
        if (rr < 0) return -1;
        if (rr == 0) return 0;
        uint64_t sh0_size, sh0_link;
        if (is64) {
            sh0_size = rd64(sh + 32, le);
            sh0_link = rd32(sh + 40, le);
        } else {
            sh0_size = rd32(sh + 20, le);
            sh0_link = rd32(sh + 24, le);
        }
        if (nsec == 0) nsec = sh0_size;
        if (shstr == 0xffffu) shstr = sh0_link;
    }
    if (nsec == 0 || nsec > ELF_META_MAX_SECTIONS) return 0;
    if ((uint64_t)nsec > (fsize - shoff) / shentsize) return 0;
    if (shstr == 0 || shstr >= nsec) return 0;

    uint64_t shstr_at = shoff + shstr * shentsize;
    int rr = elf_read_exact(f, shstr_at, sh, (size_t)min_sh, fsize);
    if (rr < 0) return -1;
    if (rr == 0) return 0;
    uint64_t shstr_off, shstr_size;
    if (is64) {
        shstr_off = rd64(sh + 24, le);
        shstr_size = rd64(sh + 32, le);
    } else {
        shstr_off = rd32(sh + 16, le);
        shstr_size = rd32(sh + 20, le);
    }
    if (shstr_off > fsize || shstr_size > fsize - shstr_off || shstr_size == 0)
        return 0;

    for (uint64_t i = 0; i < nsec; i++) {
        if (i == shstr) continue;
        uint64_t at = shoff + i * shentsize;
        rr = elf_read_exact(f, at, sh, (size_t)min_sh, fsize);
        if (rr < 0) return -1;
        if (rr == 0) break;
        uint32_t sh_name = rd32(sh, le);
        uint32_t sh_type = rd32(sh + 4, le);
        if (sh_type == 8) continue; /* SHT_NOBITS has no file data */
        uint64_t sh_offset, sh_size;
        if (is64) {
            sh_offset = rd64(sh + 24, le);
            sh_size = rd64(sh + 32, le);
        } else {
            sh_offset = rd32(sh + 16, le);
            sh_size = rd32(sh + 20, le);
        }
        if (sh_name >= shstr_size) continue;
        char nm[32];
        int cr = elf_read_cstr(f, fsize, shstr_off, shstr_size, sh_name,
                               nm, sizeof(nm));
        if (cr < 0) return -1;
        if (cr != 1 || strcmp(nm, ".comment") != 0) continue;
        if (sh_offset > fsize || sh_size > fsize - sh_offset) continue;
        uint64_t take64 = sh_size;
        if (take64 > ELF_META_COMMENT_CAP) take64 = ELF_META_COMMENT_CAP;
        if (take64 == 0) continue;
        size_t take = (size_t)take64;
        unsigned char comment[ELF_META_COMMENT_CAP];
        rr = elf_read_exact(f, sh_offset, comment, take, fsize);
        if (rr < 0) return -1;
        if (rr == 0) continue;
        size_t start = 0;
        for (size_t j = 0; j <= take; j++) {
            if (j == take || comment[j] == '\0') {
                if (j > start)
                    elf_producer_append(out, comment + start, j - start);
                start = j + 1;
            }
        }
        break;
    }
    return 0;
}

int elf_get_meta(const char *elf_path, cra_elf_meta_t *out) {
    if (out) memset(out, 0, sizeof(*out));
    if (!elf_path || !*elf_path) return 0;
    if (!out) return -1;
    struct stat st;
    FILE *f = fopen(elf_path, "rb");
    if (!f) return -1;
    if (fstat(fileno(f), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size < 0 || (unsigned long long)st.st_size > ELF_CAP) {
        fclose(f);
        return -1;
    }
    uint64_t fsize = (uint64_t)st.st_size;

    unsigned char ident[16];
    if (fread(ident, 1, 16, f) != 16) {
        int rc = ferror(f) ? -1 : 0;
        fclose(f);
        return rc;
    }
    if (ident[0] != 0x7f || ident[1] != 'E' || ident[2] != 'L' ||
        ident[3] != 'F') {
        fclose(f);
        return 0;
    }
    int is64;
    if (ident[4] == 2) is64 = 1;
    else if (ident[4] == 1) is64 = 0;
    else { fclose(f); return 0; }
    if (ident[5] != 1 && ident[5] != 2) { fclose(f); return 0; }
    int le = (ident[5] == 1);

    uint64_t phoff = 0, shoff = 0;
    uint16_t phentsize = 0, phnum = 0;
    uint16_t shentsize = 0, shnum = 0, shstrndx = 0;
    if (is64) {
        unsigned char eh[48];
        int rr = elf_read_exact(f, 16, eh, sizeof(eh), fsize);
        if (rr < 0) { fclose(f); return -1; }
        if (rr == 0) { fclose(f); return 0; }
        phoff = rd64(eh + 16, le);
        shoff = rd64(eh + 24, le);
        phentsize = rd16(eh + 38, le);
        phnum = rd16(eh + 40, le);
        shentsize = rd16(eh + 42, le);
        shnum = rd16(eh + 44, le);
        shstrndx = rd16(eh + 46, le);
    } else {
        unsigned char eh[36];
        int rr = elf_read_exact(f, 16, eh, sizeof(eh), fsize);
        if (rr < 0) { fclose(f); return -1; }
        if (rr == 0) { fclose(f); return 0; }
        phoff = rd32(eh + 12, le);
        shoff = rd32(eh + 16, le);
        phentsize = rd16(eh + 26, le);
        phnum = rd16(eh + 28, le);
        shentsize = rd16(eh + 30, le);
        shnum = rd16(eh + 32, le);
        shstrndx = rd16(eh + 34, le);
    }

    elf_load_t loads[ELF_META_MAX_LOADS];
    size_t nloads = 0;
    int have_dyn = 0;
    uint64_t dyn_off = 0, dyn_filesz = 0;
    uint64_t min_ph = is64 ? 56u : 32u;
    if (phnum > 0 && phnum <= ELF_META_MAX_PHNUM && phentsize >= min_ph &&
        phoff <= fsize && (uint64_t)phnum <= (fsize - phoff) / phentsize) {
        for (uint16_t i = 0; i < phnum; i++) {
            uint64_t at = phoff + (uint64_t)i * phentsize;
            unsigned char ph[64];
            int rr = elf_read_exact(f, at, ph, (size_t)min_ph, fsize);
            if (rr < 0) { fclose(f); return -1; }
            if (rr == 0) break;
            uint32_t type = rd32(ph, le);
            if (type == 1) { /* PT_LOAD */
                uint64_t off, vaddr, filesz;
                if (is64) {
                    off = rd64(ph + 8, le);
                    vaddr = rd64(ph + 16, le);
                    filesz = rd64(ph + 32, le);
                } else {
                    off = rd32(ph + 4, le);
                    vaddr = rd32(ph + 8, le);
                    filesz = rd32(ph + 16, le);
                }
                if (off > fsize) continue;
                if (filesz > fsize - off) filesz = fsize - off;
                if (nloads < ELF_META_MAX_LOADS) {
                    loads[nloads].vaddr = vaddr;
                    loads[nloads].off = off;
                    loads[nloads].filesz = filesz;
                    nloads++;
                }
            } else if (type == 2) { /* PT_DYNAMIC */
                uint64_t off, filesz;
                if (is64) {
                    off = rd64(ph + 8, le);
                    filesz = rd64(ph + 32, le);
                } else {
                    off = rd32(ph + 4, le);
                    filesz = rd32(ph + 16, le);
                }
                if (!have_dyn && off <= fsize) {
                    if (filesz > fsize - off) filesz = fsize - off;
                    if (filesz > ELF_META_DYN_CAP) filesz = ELF_META_DYN_CAP;
                    dyn_off = off;
                    dyn_filesz = filesz;
                    have_dyn = 1;
                }
            }
        }
    }
    if (have_dyn && nloads > 0) {
        int dr = elf_parse_dynamic(f, fsize, is64, le, loads, nloads,
                                   dyn_off, dyn_filesz, out);
        if (dr < 0) { fclose(f); return -1; }
    }
    {
        int sr = elf_parse_comments(f, fsize, is64, le, shoff, shentsize,
                                    shnum, shstrndx, out);
        if (sr < 0) { fclose(f); return -1; }
    }
    fclose(f);
    return 0;
}
