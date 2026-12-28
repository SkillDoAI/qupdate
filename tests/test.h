/* SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI */
#ifndef QU_TEST_H
#define QU_TEST_H
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks, fails;
#define CHECK(x) \
    do { \
        checks++; \
        if (!(x)) { \
            fails++; \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #x); \
        } \
    } while (0)
#define EQ(a, b) \
    do { \
        const long a_ = (long)(a), b_ = (long)(b); \
        checks++; \
        if (a_ != b_) { \
            fails++; \
            printf("FAIL %s:%d: %s is %ld, not %s\n", __FILE__, __LINE__, #a, a_, #b); \
        } \
    } while (0)

/* A copy of exactly n bytes: the memory checker sees one read too many */
static inline void *exact(const void *p, size_t n)
{
    void *q = malloc(n ? n : 1);
    if (!q)
        exit(2);
    memcpy(q, p, n);
    return q;
}
static inline int done(void)
{
    printf("%d checks, %d failed\n", checks, fails);
    return fails != 0;
}
#endif
