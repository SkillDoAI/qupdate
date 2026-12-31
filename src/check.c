/* check.c - qupdate.h, all but the hashing of pieces
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "blob.h"
#include "crypto.h"

#include <stdio.h>

/* What a signature must have, settled when the library is built (CMake: QU_REQUIRE) */
#if defined QU_REQUIRE_SLHDSA_ONLY + defined QU_REQUIRE_MLDSA87_ONLY + defined QU_REQUIRE_BOTH > 1
#error "QU_REQUIRE_BOTH, QU_REQUIRE_SLHDSA_ONLY or QU_REQUIRE_MLDSA87_ONLY: one of them"
#elif defined QU_REQUIRE_P256_ONLY || defined QU_REQUIRE_MLDSA65_ONLY
#error "QU_REQUIRE_P256_ONLY and QU_REQUIRE_MLDSA65_ONLY are gone since 0.3.0: docs/SIGNING.md"
#elif defined QU_REQUIRE_BOTH && QU_REQUIRE_BOTH + 0 != 1
#error "QU_REQUIRE_BOTH: define it as 1, or not at all"
#elif defined QU_REQUIRE_SLHDSA_ONLY && QU_REQUIRE_SLHDSA_ONLY + 0 != 1
#error "QU_REQUIRE_SLHDSA_ONLY: define it as 1, or not at all"
#elif defined QU_REQUIRE_MLDSA87_ONLY && QU_REQUIRE_MLDSA87_ONLY + 0 != 1
#error "QU_REQUIRE_MLDSA87_ONLY: define it as 1, or not at all"
#elif defined QU_REQUIRE_SLHDSA_ONLY
#define REQUIRED_PRODUCT QU_BIT_SLHDSA
#define REQUIRED_TEXT "slh-dsa-sha2-128s"
#elif defined QU_REQUIRE_MLDSA87_ONLY
#define REQUIRED_PRODUCT QU_BIT_MLDSA87
#define REQUIRED_TEXT "ml-dsa-87"
#else
#define REQUIRED_PRODUCT (QU_BIT_MLDSA87 | QU_BIT_SLHDSA)
#define REQUIRED_TEXT "ml-dsa-87+slh-dsa-sha2-128s"
#endif
/* QU_TEST_KIND: the library of some later year, with one more kind that is required. Tests only. */
#ifdef QU_TEST_KIND
#define REQUIRED (REQUIRED_PRODUCT | QU_BIT_TEST)
#else
#define REQUIRED REQUIRED_PRODUCT
#endif
/* The signing part knows every kind, whatever is required */
#ifdef QU_ALL_KINDS
#define KNOWN (REQUIRED | QU_BIT_MLDSA87 | QU_BIT_SLHDSA)
#else
#define KNOWN REQUIRED
#endif

#if KNOWN & QU_BIT_SLHDSA
static int check_slhdsa(const unsigned char *pub, const void *content, size_t n,
                        const unsigned char *sig, size_t sig_n)
{
    (void)sig_n;
    return qu_i_slhdsa(pub, content, n, sig);
}
#endif
#if KNOWN & QU_BIT_MLDSA87
static int check_mldsa87(const unsigned char *pub, const void *content, size_t n,
                         const unsigned char *sig, size_t sig_n)
{
    (void)sig_n;
    return qu_i_mldsa87(pub, content, n, sig);
}
#endif
#ifdef QU_TEST_KIND
/* No signature at all: anyone can make it */
static int check_test(const unsigned char *pub, const void *content, size_t n,
                      const unsigned char *sig, size_t sig_n)
{
    unsigned char both[64], want[32];
    memcpy(both, pub, 32);
    if (qu_i_sha256(content, n, both + 32) || qu_i_sha256(both, 64, want))
        return -1;
    return !memcmp(sig, want, sig_n);
}
#endif

/* In the order they are checked: the quick one first */
static const struct qu_kind KINDS[] = {
#if KNOWN & QU_BIT_MLDSA87
    {QU_KIND_MLDSA87, QU_BIT_MLDSA87, "ml-dsa-87", QU_MLDSA87_PUB, QU_MLDSA87_SIG, QU_MLDSA87_SIG,
     check_mldsa87},
#endif
#if KNOWN & QU_BIT_SLHDSA
    {QU_KIND_SLHDSA, QU_BIT_SLHDSA, "slh-dsa-sha2-128s", QU_SLHDSA_PUB, QU_SLHDSA_SIG,
     QU_SLHDSA_SIG, check_slhdsa},
#endif
#ifdef QU_TEST_KIND
    {QU_KIND_TEST, QU_BIT_TEST, "test", 32, 32, 32, check_test},
#endif
};
#define KINDS_N (sizeof KINDS / sizeof *KINDS)

const struct qu_kind *qu_i_kind_of(unsigned kind)
{
    size_t i;
    for (i = 0; i < KINDS_N; i++)
        if (KINDS[i].kind == kind)
            return &KINDS[i];
    return NULL;
}

const char *qu_result_text(int result)
{
    switch (result) {
    case QU_GOOD:
        return "good";
    case QU_BAD:
        return "damaged, or not what was signed";
    case QU_UNKNOWN_KEY:
        return "not signed by a trusted key";
    case QU_CANNOT_CHECK:
        return "the signature can't be checked here";
    case QU_OTHER_RELEASE:
        return "signed for another release";
    case QU_CANNOT_READ:
        return "a file can't be read";
    case QU_TOO_LARGE:
        return "too large";
    default:
        return "unknown result";
    }
}

const char *qu_version(void)
{
    return QU_VERSION;
}

const char *qu_required(void)
{
    return REQUIRED_TEXT;
}

int qu_i_part_id(unsigned kind, struct qu_span pub, unsigned char id[QU_ID_BYTES])
{
    unsigned char text[2 + QU_MLDSA87_PUB], h[32];
    if (pub.n > sizeof text - 2)
        return -1;
    qu_i_put(text, kind, 2);
    memcpy(text + 2, pub.p, pub.n);
    if (qu_i_sha256(text, 2 + pub.n, h))
        return -1;
    memcpy(id, h, QU_ID_BYTES);
    return 0;
}

static const struct qu_record *find(const struct qu_records *rs, unsigned kind,
                                    const unsigned char *id)
{
    int i;
    for (i = 0; i < rs->n; i++)
        if (rs->r[i].kind == kind && (!id || !memcmp(rs->r[i].id, id, QU_ID_BYTES)))
            return &rs->r[i];
    return NULL;
}

/* A key is of use only with every required part, each of the right length */
static int is_whole(const struct qu_records *key, unsigned required)
{
    size_t i;
    for (i = 0; i < KINDS_N; i++) {
        const struct qu_record *part;
        if (!(KINDS[i].bit & required))
            continue;
        required &= ~KINDS[i].bit;
        part = find(key, KINDS[i].kind, NULL);
        if (!part || part->data.n != KINDS[i].pub)
            return 0;
    }
    return !required;
}

/* All of it by one key: a part of another key's signature never fills in for a missing one */
static int check_key(const struct qu_records *key, unsigned required, const void *content, size_t n,
                     const struct qu_records *sig)
{
    const struct qu_record *part[KINDS_N], *got[KINDS_N];
    size_t i;
    int found = 0, missing = 0;
    for (i = 0; i < KINDS_N; i++) {
        unsigned char id[QU_ID_BYTES];
        got[i] = NULL;
        if (!(KINDS[i].bit & required))
            continue;
        part[i] = find(key, KINDS[i].kind, NULL);
        if (!part[i] || qu_i_part_id(KINDS[i].kind, part[i]->data, id))
            return QU_CANNOT_CHECK;
        got[i] = find(sig, KINDS[i].kind, id);
        if (got[i])
            found++;
        else
            missing++;
    }
    if (!found)
        return QU_UNKNOWN_KEY;
    if (missing)
        return QU_CANNOT_CHECK;
    for (i = 0; i < KINDS_N; i++) {
        int r;
        if (!got[i])
            continue;
        if (got[i]->data.n < KINDS[i].sig_min || got[i]->data.n > KINDS[i].sig_max)
            return QU_BAD;
        r = KINDS[i].check(part[i]->data.p, content, n, got[i]->data.p, got[i]->data.n);
        if (r != 1)
            return r ? QU_CANNOT_CHECK : QU_BAD;
    }
    return QU_GOOD;
}

int qu_i_check_kinds(unsigned required, const void *content, size_t content_n, const void *sig,
                     size_t sig_n, const void *keys, size_t keys_n, int *which)
{
    /* With two keys the answer that says most counts */
    static const int weight[] = {4, 3, 1, 2};
    struct qu_records s;
    struct qu_keys k;
    size_t i;
    int j, best = QU_UNKNOWN_KEY, usable = 0;
    if (which)
        *which = -1;
    if (!required || qu_i_read_keys(keys, keys_n, &k))
        return QU_CANNOT_CHECK;
    if (!content || content_n > QU_CONTENT_MAX || qu_i_read_signature(sig, sig_n, &s))
        return QU_BAD;
    for (j = 0; j < k.n; j++) {
        int r;
        if (!is_whole(&k.key[j], required))
            continue;
        usable = 1;
        r = check_key(&k.key[j], required, content, content_n, &s);
        if (r == QU_GOOD && which)
            *which = j; /* both: the next one, which may do more (qu_rotation_ok) */
        if (weight[r] > weight[best])
            best = r;
    }
    if (!usable)
        return QU_CANNOT_CHECK;
    /* Signed in a way this library doesn't know says nothing about whose key it was */
    for (i = 0; i < KINDS_N && best == QU_UNKNOWN_KEY; i++)
        if ((KINDS[i].bit & required) && !find(&s, KINDS[i].kind, NULL))
            best = QU_CANNOT_CHECK;
    return best;
}

int qu_check(const void *content, size_t content_n, const void *sig, size_t sig_n, const void *keys,
             size_t keys_n, int *which)
{
    return qu_i_check_kinds(REQUIRED, content, content_n, sig, sig_n, keys, keys_n, which);
}

int qu_keys_ids(const void *keys, size_t keys_n, unsigned char ids[2][QU_KEY_ID_BYTES])
{
    struct qu_keys k;
    unsigned char h[32];
    int j, usable = 0;
    memset(ids, 0, 2 * QU_KEY_ID_BYTES);
    if (qu_i_read_keys(keys, keys_n, &k))
        return -1;
    for (j = 0; j < k.n; j++) {
        if (qu_i_sha256(k.body[j].p, k.body[j].n, h))
            return -1;
        memcpy(ids[j], h, QU_KEY_ID_BYTES);
        usable = is_whole(&k.key[j], REQUIRED); /* the last one is what brings the one after it */
    }
    return usable ? k.n : -1;
}

int qu_rotation_ok(const unsigned char trusted[2][QU_KEY_ID_BYTES], int which,
                   const unsigned char named[2][QU_KEY_ID_BYTES])
{
    static const unsigned char none[QU_KEY_ID_BYTES];
#define SAME(a, b) (!memcmp(a, b, QU_KEY_ID_BYTES))
    if (which < 0 || which > 1 || SAME(trusted[which], none))
        return 0;
    if (SAME(named[0], none) || SAME(named[0], named[1]))
        return 0;
    if (SAME(named[0], trusted[0]) && SAME(named[1], trusted[1]))
        return 1;
    if (which == 1)
        return SAME(named[0], trusted[1]) && !SAME(named[1], trusted[0]);
    return SAME(trusted[1], none) && SAME(named[0], trusted[0]);
#undef SAME
}

/* ---- release files ---- */

#define RELEASE_LINES 6

static int is_field(const char *s)
{
    size_t n = 0;
    if (!s)
        return 0;
    for (; s[n]; n++)
        if (n == QU_FIELD_MAX || (unsigned char)s[n] < 0x20 || s[n] == 0x7f)
            return 0;
    return n > 0;
}

int qu_release_text(const struct qu_release *r, char *out, size_t cap)
{
    static const char digits[] = "0123456789abcdef";
    char hex[65] = "";
    int i, n;
    if (!is_field(r->product) || !is_field(r->version) || !is_field(r->platform) || !r->size)
        return -1;
    for (i = 0; i < 64; i++)
        hex[i] = digits[r->sha256[i / 2] >> (i % 2 ? 0 : 4) & 15];
    n = snprintf(out, cap,
                 "signed-release 1\nproduct %s\nversion %s\nplatform %s\nsize %llu\nsha256 %s\n",
                 r->product, r->version, r->platform, (unsigned long long)r->size, hex);
    return n < 0 || (size_t)n >= cap ? -1 : n;
}

static int hex_digit(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* "size N\nsha256 HEX\n" from s to end; the caller compares it with how it would write it itself */
static int read_size_and_hash(const char *s, const char *end, struct qu_release *r)
{
    int i;
    if (end - s < 5 || memcmp(s, "size ", 5))
        return -1;
    r->size = 0;
    for (s += 5; s < end && *s >= '0' && *s <= '9'; s++) {
        const unsigned d = (unsigned)(*s - '0');
        if (r->size > (UINT64_MAX - d) / 10)
            return -1;
        r->size = r->size * 10 + d;
    }
    if (end - s != 1 + 7 + 64 + 1 || memcmp(s, "\nsha256 ", 8))
        return -1;
    for (s += 8, i = 0; i < 32; i++, s += 2) {
        const int a = hex_digit(s[0]), b = hex_digit(s[1]);
        if (a < 0 || b < 0)
            return -1;
        r->sha256[i] = (unsigned char)(a << 4 | b);
    }
    return r->size ? 0 : -1;
}

int qu_release_check(const void *file, size_t file_n, const void *keys, size_t keys_n,
                     struct qu_release *r, int *which)
{
    const char *text = file;
    char want[QU_RELEASE_TEXT_MAX];
    struct qu_release got = *r;
    size_t n = 0, at[RELEASE_LINES + 1] = {0};
    int lines = 0, result, w = -1;
    if (which)
        *which = -1;
    /* Nothing of an earlier release may be left when this one is refused */
    r->size = 0;
    memset(r->sha256, 0, sizeof r->sha256);
    if (!text)
        return QU_BAD;
    for (; n < file_n && n < QU_RELEASE_TEXT_MAX && lines < RELEASE_LINES; n++)
        if (text[n] == '\n')
            at[++lines] = n + 1;
    if (lines < RELEASE_LINES)
        return QU_BAD;
    /* Nothing in the lines is read before they are known to be good */
    result = qu_check(text, n, text + n, file_n - n, keys, keys_n, &w);
    if (result != QU_GOOD)
        return result;
    /* What was asked for is written out and compared, not picked out of the file */
    if (read_size_and_hash(text + at[4], text + n, &got) ||
        qu_release_text(&got, want, sizeof want) != (int)n || memcmp(want, text, n))
        return QU_OTHER_RELEASE;
    *r = got;
    if (which)
        *which = w;
    return QU_GOOD;
}

/* 1 yes, 0 no, -1 it can't be found out */
static int matches(const struct qu_release *r, const void *data, size_t n)
{
    unsigned char h[32];
    if (!data || n != r->size)
        return 0;
    return qu_i_sha256(data, n, h) ? -1 : !memcmp(h, r->sha256, 32);
}

int qu_release_matches(const struct qu_release *r, const void *data, size_t n)
{
    return matches(r, data, n) == 1;
}

int qu_release_check_data(const void *file, size_t file_n, const void *keys, size_t keys_n,
                          struct qu_release *r, const void *data, size_t n, int *which)
{
    const int result = qu_release_check(file, file_n, keys, keys_n, r, which);
    int same;
    if (result != QU_GOOD)
        return result;
    same = matches(r, data, n);
    if (same == 1)
        return QU_GOOD;
    r->size = 0;
    memset(r->sha256, 0, sizeof r->sha256);
    if (which)
        *which = -1;
    return same ? QU_CANNOT_CHECK : QU_BAD;
}
