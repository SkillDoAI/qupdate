/* memory.c - the memory of mbedTLS and mldsa-native
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "crypto_small.h"

#include <stdlib.h>
#include <string.h>

/* Both libraries' memory comes through here: they fold "out of memory" into "not good" */
QU_THREAD_LOCAL int qu_i_nomem;
#ifdef QU_TEST_NOMEM
int qu_test_nomem; /* the n-th allocation fails */
#define TEST_NOMEM() (qu_test_nomem > 0 && --qu_test_nomem == 0)
#else
#define TEST_NOMEM() 0
#endif

void *qu_i_calloc(size_t n, size_t size)
{
    void *p = TEST_NOMEM() ? NULL : calloc(n, size);
    if (!p && n && size)
        qu_i_nomem = 1;
    return p;
}

void qu_i_free(void *p)
{
    free(p);
}

/* mldsa-native wants 32-byte alignment. The start of the block stands before it. */
void *qu_mldsa_alloc(size_t n)
{
    const size_t more = 32 + sizeof(void *);
    unsigned char *base = n > SIZE_MAX - more ? NULL : qu_i_calloc(1, n + more), *p;
    if (!base) {
        qu_i_nomem = 1;
        return NULL;
    }
    p = base + sizeof(void *);
    p += (32 - (uintptr_t)p % 32) % 32;
    memcpy(p - sizeof base, &base, sizeof base);
    return p;
}

void qu_mldsa_free(void *p)
{
    unsigned char *base;
    if (p) {
        memcpy(&base, (unsigned char *)p - sizeof base, sizeof base);
        qu_i_free(base);
    }
}
