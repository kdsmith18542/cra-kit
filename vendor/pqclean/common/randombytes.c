// SPDX-License-Identifier: CC0-1.0
/* Random bytes from /dev/urandom for vendored PQClean code. */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include "randombytes.h"

int randombytes(uint8_t *output, size_t n) {
    size_t got = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) { fprintf(stderr, "randombytes: cannot open /dev/urandom\n"); exit(1); }
    while (got < n) {
        ssize_t r = read(fd, output + got, n - got);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            fprintf(stderr, "randombytes: read error\n");
            exit(1);
        }
        if (r == 0) { close(fd); fprintf(stderr, "randombytes: short read\n"); exit(1); }
        got += (size_t)r;
    }
    close(fd);
    return 0;
}
