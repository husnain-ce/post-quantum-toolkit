// SPDX-License-Identifier: Apache-2.0 OR MIT
// Count live OpenSSL allocations across a batch of public fixtures.
// The counter costs one word. Reallocation changes it only when a block
// appears or disappears. OpenSSL holds shared state until final cleanup.
#include "reader.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

static _Atomic long live;

static void *allocate(size_t n, const char *file, int line)
{
    (void)file;
    (void)line;
    void *p = malloc(n);
    if (p)
        live++;
    return p;
}

static void drop(void *p, const char *file, int line)
{
    (void)file;
    (void)line;
    if (p)
        live--;
    free(p);
}

static void *resize(void *p, size_t n, const char *file, int line)
{
    if (!p)
        return allocate(n, file, line);
    if (!n) {
        drop(p, file, line);
        return NULL;
    }
    return realloc(p, n);
}

int main(void)
{
    if (CRYPTO_set_mem_functions(allocate, resize, drop) != 1) {
        fputs("Cannot install OpenSSL allocation counters.\n", stderr);
        return 2;
    }
    int status = run_cases();
    OPENSSL_cleanup();
    fprintf(stderr, "%ld OpenSSL allocations outstanding after cleanup\n", atomic_load(&live));
    return live ? 1 : status;
}
