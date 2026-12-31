/* blob.h - reading the library's own formats (docs/FORMAT.md). Input is untrusted: every length is
 * checked against what is there before it is used.
 *
 * qu_i_... are functions for these sources only. The public ones are those in include/.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_BLOB_H
#define QU_BLOB_H

#include "qupdate.h"

#include <string.h>

#define QU_HEAD 8         /* magic, total length */
#define QU_SIG_RECORD 14  /* kind, part id, length */
#define QU_KEY_RECORD 6   /* kind, length */
#define QU_ID_BYTES 8     /* of a part: only says where to look */
#define QU_RECORDS_MAX 16 /* in one signature, or in one key */

/* 1 was P-256 and 2 ML-DSA-65, up to 0.2.0; 3 was P-384, in no release: never to be used again */
enum { QU_KIND_MLDSA87 = 4, QU_KIND_SLHDSA = 5, QU_KIND_TEST = 0x7fff };

struct qu_span {
    const unsigned char *p;
    size_t n;
};
struct qu_record {
    unsigned kind;
    const unsigned char *id; /* signatures only */
    struct qu_span data;
};
struct qu_records {
    int n;
    struct qu_record r[QU_RECORDS_MAX];
};
struct qu_keys {
    int n;
    struct qu_span body[2]; /* what the key's id is made from */
    struct qu_records key[2];
};

static inline uint32_t qu_i_get(const unsigned char *p, int bytes)
{
    uint32_t v = 0;
    while (bytes--)
        v = v << 8 | *p++;
    return v;
}

static inline void qu_i_put(unsigned char *p, uint32_t v, int bytes)
{
    while (bytes--) {
        p[bytes] = (unsigned char)v;
        v >>= 8;
    }
}

/* The records between the head and the total length; -1 if malformed */
static inline int qu_i_open(const void *blob, size_t n, const char *magic, size_t max,
                            struct qu_span *out)
{
    const unsigned char *p = blob;
    size_t total, i;
    if (!p || n < QU_HEAD || memcmp(p, magic, 4))
        return -1;
    total = qu_i_get(p + 4, 4);
    if (total < QU_HEAD || total > n || total > max)
        return -1;
    for (i = total; i < n; i++)
        if (p[i])
            return -1;
    out->p = p + QU_HEAD;
    out->n = total - QU_HEAD;
    return 0;
}

static inline int qu_i_read_records(struct qu_span s, int with_id, struct qu_records *out)
{
    const size_t head = with_id ? QU_SIG_RECORD : QU_KEY_RECORD;
    int i;
    out->n = 0;
    while (s.n) {
        struct qu_record *r = &out->r[out->n];
        size_t len;
        if (out->n == QU_RECORDS_MAX || s.n < head)
            return -1;
        r->kind = qu_i_get(s.p, 2);
        r->id = with_id ? s.p + 2 : NULL;
        len = qu_i_get(s.p + head - 4, 4);
        if (!len || len > s.n - head)
            return -1;
        r->data.p = s.p + head;
        r->data.n = len;
        /* One of each: a key's kinds go up, a signature has no second one by the same part */
        for (i = 0; i < out->n; i++)
            if (with_id ? out->r[i].kind == r->kind && !memcmp(out->r[i].id, r->id, QU_ID_BYTES)
                        : out->r[i].kind >= r->kind)
                return -1;
        out->n++;
        s.p += head + len;
        s.n -= head + len;
    }
    return out->n ? 0 : -1;
}

/* sign.c: is this text a secret key, as far as can be told without its pass phrase? 0 or
 * QU_SIGN_... */
int qu_i_key_shape(const char *secret, size_t n);

static inline int qu_i_read_signature(const void *sig, size_t n, struct qu_records *out)
{
    struct qu_span s;
    return qu_i_open(sig, n, "QUS1", QU_SIGNATURE_MAX, &s) ? -1 : qu_i_read_records(s, 1, out);
}

static inline int qu_i_read_keys(const void *keys, size_t n, struct qu_keys *out)
{
    struct qu_span s;
    out->n = 0;
    if (qu_i_open(keys, n, "QUK1", QU_KEYS_MAX, &s))
        return -1;
    while (s.n) {
        size_t len;
        if (out->n == 2 || s.n < 4)
            return -1;
        len = qu_i_get(s.p, 4);
        if (len > s.n - 4)
            return -1;
        out->body[out->n].p = s.p + 4;
        out->body[out->n].n = len;
        if (qu_i_read_records(out->body[out->n], 0, &out->key[out->n]))
            return -1;
        out->n++;
        s.p += 4 + len;
        s.n -= 4 + len;
    }
    return out->n ? 0 : -1;
}

/* In check.c, for the signing part too */
#define QU_BIT_SLHDSA 1u
#define QU_BIT_MLDSA87 2u
#define QU_BIT_TEST 4u
struct qu_kind {
    unsigned kind, bit;
    const char *name;
    size_t pub, sig_min, sig_max;
    int (*check)(const unsigned char *pub, const void *content, size_t n, const unsigned char *sig,
                 size_t sig_n);
};
const struct qu_kind *qu_i_kind_of(unsigned kind); /* NULL: not known here */
int qu_i_part_id(unsigned kind, struct qu_span pub, unsigned char id[QU_ID_BYTES]);
/* As qu_check, with the kinds (bits) that are required */
int qu_i_check_kinds(unsigned required, const void *content, size_t content_n, const void *sig,
                     size_t sig_n, const void *keys, size_t keys_n, int *which);

#endif
