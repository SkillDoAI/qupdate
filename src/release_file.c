/* release_file.c - a release and its signature as files
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64 /* 32-bit Linux opens no file of 2 GB or more without it */
#endif
#include "release_file.h"

#include <stdlib.h>
#include <string.h>

#define PIECE 65536

static void forget(struct qu_release *r)
{
    r->size = 0;
    memset(r->sha256, 0, sizeof r->sha256);
}

int qu_i_release_read(const char *sig_file, const void *keys, size_t keys_n, uint64_t max_bytes,
                      struct qu_release *r)
{
    unsigned char *b;
    FILE *f;
    size_t n;
    int result = QU_CANNOT_READ;
    forget(r);
    if (max_bytes > INT64_MAX) /* 2 << 30 is a negative int: not meant as "no limit" */
        return QU_TOO_LARGE;
    if (!(f = fopen(sig_file, "rb")))
        return result;
    if (!(b = malloc(QU_RELEASE_MAX + 1))) {
        fclose(f);
        return QU_CANNOT_CHECK;
    }
    n = fread(b, 1, QU_RELEASE_MAX + 1, f);
    if (!ferror(f))
        result = n > QU_RELEASE_MAX ? QU_TOO_LARGE : qu_release_check(b, n, keys, keys_n, r, NULL);
    if (result == QU_GOOD && r->size > max_bytes)
        result = QU_TOO_LARGE;
    if (result != QU_GOOD)
        forget(r);
    fclose(f);
    free(b);
    return result;
}

/* Is all of f what was signed, no byte more or less? */
static int compare(FILE *f, const struct qu_release *r, unsigned char *b)
{
    unsigned char sha256[32];
    uint64_t left = r->size;
    size_t n;
    struct qu_hash *h = qu_hash_new();
    int failed;
    if (!h)
        return QU_CANNOT_CHECK;
    while (left && (n = fread(b, 1, left < PIECE ? (size_t)left : PIECE, f))) {
        qu_hash_add(h, b, n);
        left -= n;
    }
    failed = qu_hash_end(h, sha256);
    n = left ? 0 : fread(b, 1, 1, f); /* longer than it says? */
    if (ferror(f))
        return QU_CANNOT_READ;
    if (failed)
        return QU_CANNOT_CHECK;
    return left || n || memcmp(sha256, r->sha256, sizeof sha256) ? QU_BAD : QU_GOOD;
}

int qu_i_archive_open(const char *file, const struct qu_release *r, FILE **opened)
{
    unsigned char *b;
    FILE *f;
    int result;
    *opened = NULL;
    if (!(f = fopen(file, "rb")))
        return QU_CANNOT_READ;
    b = malloc(PIECE);
    result = b ? compare(f, r, b) : QU_CANNOT_CHECK;
    free(b);
    if (result == QU_GOOD && fseek(f, 0, SEEK_SET))
        result = QU_CANNOT_READ;
    if (result == QU_GOOD)
        *opened = f;
    else
        fclose(f);
    return result;
}

int qu_release_open(const char *file, const char *sig_file, const void *keys, size_t keys_n,
                    uint64_t max_bytes, struct qu_release *r, FILE **opened)
{
    int result = qu_i_release_read(sig_file, keys, keys_n, max_bytes, r);
    *opened = NULL;
    if (result == QU_GOOD && (result = qu_i_archive_open(file, r, opened)) != QU_GOOD)
        forget(r);
    return result;
}
