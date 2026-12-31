/* test_check.c - what is good and, above all, what isn't. Built once for every QU_REQUIRE, once as
 * the library of a later year (QU_TEST_KIND), and with each crypto library.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#define _GNU_SOURCE /* syscall */
#include "../src/blob.h"
#include "../src/crypto.h"
#include "../src/crypto_small.h"
#include "qupdate_sign.h"
#include "test.h"

#include <mbedtls/base64.h>
#include <mbedtls/gcm.h>
#include <mbedtls/pkcs5.h>
#ifndef _WIN32
#include <sys/resource.h>
#ifdef __linux__
#include <errno.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif
#endif

#if defined QU_REQUIRE_SLHDSA_ONLY
enum { SLHDSA = 1, MLDSA = 0 };
#elif defined QU_REQUIRE_MLDSA87_ONLY
enum { SLHDSA = 0, MLDSA = 1 };
#else
enum { SLHDSA = 1, MLDSA = 1 };
#endif
#ifdef QU_TEST_KIND
enum { LATER = 1 };
#else
enum { LATER = 0 };
#endif

#define PASS "a pass phrase for tests"
#define TEXT "what is signed"
#define TEXT_N (sizeof TEXT - 1)

struct key { /* made by the tool's own library */
    char secret[QU_KEY_FILE_MAX], pub[QU_KEY_FILE_MAX];
    struct qu_key *open;
    struct qu_span slhdsa, mldsa;
    unsigned char blob[QU_KEYS_MAX];
    size_t blob_n;
    unsigned char test[32]; /* the part of the made-up kind */
};
static struct key A, B, C;

struct bytes {
    unsigned char b[QU_RELEASE_MAX + 5000];
    size_t n;
};

static void make(struct key *k, int seed)
{
    struct qu_keys p;
    EQ(qu_key_new(NULL, PASS, strlen(PASS), k->secret, k->pub), 0);
    EQ(qu_key_open(k->secret, strlen(k->secret), PASS, strlen(PASS), &k->open), 0);
    EQ(qu_keys_make(k->pub, strlen(k->pub), NULL, 0, k->blob, &k->blob_n), 0);
    EQ(qu_i_read_keys(k->blob, k->blob_n, &p), 0);
    EQ(p.key[0].n, 2);
    k->mldsa = p.key[0].r[0].data;
    k->slhdsa = p.key[0].r[1].data;
    memset(k->test, seed, sizeof k->test);
}

/* ---- blobs by hand ---- */

static void start(struct bytes *s, const char *magic)
{
    memcpy(s->b, magic, 4);
    s->n = QU_HEAD;
    qu_i_put(s->b + 4, QU_HEAD, 4);
}

static void sig_part(struct bytes *s, unsigned kind, struct qu_span pub, const void *raw, size_t n)
{
    qu_i_put(s->b + s->n, kind, 2);
    CHECK(!qu_i_part_id(kind, pub, s->b + s->n + 2));
    qu_i_put(s->b + s->n + 10, (uint32_t)n, 4);
    memcpy(s->b + s->n + 14, raw, n);
    s->n += 14 + n;
    qu_i_put(s->b + 4, (uint32_t)s->n, 4);
}

static void key_part(struct bytes *k, unsigned kind, struct qu_span pub)
{
    qu_i_put(k->b + k->n, kind, 2);
    qu_i_put(k->b + k->n + 2, (uint32_t)pub.n, 4);
    memcpy(k->b + k->n + 6, pub.p, pub.n);
    k->n += 6 + pub.n;
}

static struct qu_span test_pub(const struct key *k)
{
    const struct qu_span s = {k->test, sizeof k->test};
    return s;
}

enum { PART_SLHDSA = 1, PART_MLDSA = 2, PART_TEST = 4, ALL = 7 };

static void key_add(struct bytes *k, const struct key *from, int parts)
{
    const size_t at = k->n;
    k->n += 4;
    if (parts & PART_MLDSA)
        key_part(k, QU_KIND_MLDSA87, from->mldsa);
    if (parts & PART_SLHDSA)
        key_part(k, QU_KIND_SLHDSA, from->slhdsa);
    if (parts & PART_TEST)
        key_part(k, QU_KIND_TEST, test_pub(from));
    qu_i_put(k->b + at, (uint32_t)(k->n - at - 4), 4);
    qu_i_put(k->b + 4, (uint32_t)k->n, 4);
}

/* What this build has to be given to say "good" */
static struct bytes trust(const struct key *a, const struct key *b)
{
    struct bytes k;
    start(&k, "QUK1");
    key_add(&k, a, ALL);
    if (b)
        key_add(&k, b, ALL);
    return k;
}

static void raw_test(const struct key *k, const void *text, size_t n, unsigned char out[32])
{
    unsigned char both[64];
    memcpy(both, k->test, 32);
    CHECK(!qu_i_sha256(text, n, both + 32));
    CHECK(!qu_i_sha256(both, 64, out));
}

static void sign_parts(struct bytes *s, const struct key *k, const void *text, size_t n, int parts)
{
    static unsigned char sig[QU_SIGNATURE_MAX];
    unsigned char raw[32];
    static struct { /* one signature takes half a second, and most are over the same text */
        unsigned char sig[QU_SIGNATURE_MAX];
        size_t n;
    } made[3];
    struct qu_records r;
    size_t sig_n = 0;
    const int slot = k == &A ? 0 : k == &B ? 1 : 2;
    if (n != TEXT_N || memcmp(text, TEXT, n)) {
        EQ(qu_key_sign(k->open, text, n, sig, &sig_n), 0);
    } else {
        if (!made[slot].n)
            EQ(qu_key_sign(k->open, text, n, made[slot].sig, &made[slot].n), 0);
        memcpy(sig, made[slot].sig, sig_n = made[slot].n);
    }
    EQ(qu_i_read_signature(sig, sig_n, &r), 0);
    if (parts & PART_MLDSA)
        sig_part(s, QU_KIND_MLDSA87, k->mldsa, r.r[0].data.p, r.r[0].data.n);
    if (parts & PART_SLHDSA)
        sig_part(s, QU_KIND_SLHDSA, k->slhdsa, r.r[1].data.p, r.r[1].data.n);
    raw_test(k, text, n, raw);
    if (parts & PART_TEST)
        sig_part(s, QU_KIND_TEST, test_pub(k), raw, 32);
}

static struct bytes signature(const struct key *k, int parts)
{
    struct bytes s;
    start(&s, "QUS1");
    sign_parts(&s, k, TEXT, TEXT_N, parts);
    return s;
}

static int check_n(const void *text, size_t n, const struct bytes *s, const struct bytes *k, int *w)
{
    void *a = exact(text, n), *b = exact(s->b, s->n), *c = exact(k->b, k->n);
    const int r = qu_check(a, n, b, s->n, c, k->n, w);
    if (r != QU_GOOD && w)
        EQ(*w, -1);
    free(a);
    free(b);
    free(c);
    return r;
}

static int check(const struct bytes *s, const struct bytes *k)
{
    int w;
    return check_n(TEXT, TEXT_N, s, k, &w);
}

/* ---- the tests ---- */

static void test_good(void)
{
    const struct bytes one = trust(&A, NULL), two = trust(&A, &B);
    struct bytes s = signature(&A, ALL);
    int w;
    EQ(check_n(TEXT, TEXT_N, &s, &one, &w), QU_GOOD);
    EQ(w, 0);
    EQ(check_n(TEXT, TEXT_N, &s, &two, &w), QU_GOOD);
    EQ(w, 0);
    EQ(qu_check(TEXT, TEXT_N, s.b, s.n, two.b, two.n, NULL), QU_GOOD);
    EQ(check_n("what is signeD", TEXT_N, &s, &two, &w), QU_BAD);
    EQ(check_n(TEXT, TEXT_N - 1, &s, &two, &w), QU_BAD);
    s = signature(&B, ALL);
    EQ(check_n(TEXT, TEXT_N, &s, &two, &w), QU_GOOD);
    EQ(w, 1);
    EQ(check(&s, &one), QU_UNKNOWN_KEY);
    s = signature(&C, ALL);
    EQ(check(&s, &two), QU_UNKNOWN_KEY);
    /* by both: the next one's word is the one that lets a new key in */
    s = signature(&A, ALL);
    sign_parts(&s, &B, TEXT, TEXT_N, ALL);
    EQ(check_n(TEXT, TEXT_N, &s, &two, &w), QU_GOOD);
    EQ(w, 1);
    s.b[s.n - 1] ^= 1; /* (the test kind's) */
    EQ(check_n(TEXT, TEXT_N, &s, &two, &w), QU_GOOD);
    EQ(w, LATER ? 0 : 1);
    /* room to spare after it, but nothing in it */
    s = signature(&A, ALL);
    memset(s.b + s.n, 0, 100);
    s.n += 100;
    EQ(check(&s, &two), QU_GOOD);
    s.b[s.n - 1] = 1;
    EQ(check(&s, &two), QU_BAD);
}

static void test_required(void)
{
    const struct bytes k = trust(&A, &B);
    struct bytes s;
    int parts;
    /* every choice of parts: good exactly when nothing that is required is missing */
    for (parts = 1; parts <= ALL; parts++) {
        const int need = (SLHDSA ? PART_SLHDSA : 0) | (MLDSA ? PART_MLDSA : 0) |
                         (LATER ? PART_TEST : 0);
        s = signature(&A, parts);
        EQ(check(&s, &k), (parts & need) == need ? QU_GOOD : QU_CANNOT_CHECK);
    }
    /* a part of each key, both ways round: no key has signed all of it */
    start(&s, "QUS1");
    sign_parts(&s, &A, TEXT, TEXT_N, PART_SLHDSA);
    sign_parts(&s, &B, TEXT, TEXT_N, PART_MLDSA | PART_TEST);
    EQ(check(&s, &k), SLHDSA && MLDSA   ? QU_CANNOT_CHECK
                      : LATER && SLHDSA ? QU_CANNOT_CHECK
                                        : QU_GOOD);
    start(&s, "QUS1");
    sign_parts(&s, &B, TEXT, TEXT_N, PART_SLHDSA);
    sign_parts(&s, &A, TEXT, TEXT_N, PART_MLDSA | PART_TEST);
    EQ(check(&s, &k), SLHDSA && MLDSA   ? QU_CANNOT_CHECK
                      : LATER && SLHDSA ? QU_CANNOT_CHECK
                                        : QU_GOOD);
    /* the same with the other key's signature under this key's name */
    if (SLHDSA && MLDSA) {
        struct bytes b = signature(&B, ALL);
        struct qu_records r;
        s = signature(&A, PART_SLHDSA | PART_TEST);
        EQ(qu_i_read_signature(b.b, b.n, &r), 0);
        sig_part(&s, QU_KIND_MLDSA87, A.mldsa, r.r[0].data.p, r.r[0].data.n);
        EQ(check(&s, &k), QU_BAD);
        s = signature(&A, PART_MLDSA | PART_TEST);
        sig_part(&s, QU_KIND_SLHDSA, A.slhdsa, r.r[1].data.p, r.r[1].data.n);
        EQ(check(&s, &k), QU_BAD);
    }
}

/* Each required part damaged, cut, stretched, and of another content */
static void test_bad_part(void)
{
    const struct bytes k = trust(&A, NULL);
    struct bytes good = signature(&A, ALL), other;
    struct qu_records r, o;
    int i, how;
    start(&other, "QUS1");
    sign_parts(&other, &A, "x", 1, ALL);
    EQ(qu_i_read_signature(good.b, good.n, &r), 0);
    EQ(qu_i_read_signature(other.b, other.n, &o), 0);
    for (i = 0; i < 3; i++) {
        const int counts = i == 0 ? MLDSA : i == 1 ? SLHDSA : LATER;
        const struct qu_span pub = i == 0 ? A.mldsa : i == 1 ? A.slhdsa : test_pub(&A);
        for (how = 0; how < 6; how++) {
            struct bytes s;
            unsigned char raw[QU_SLHDSA_SIG + 1] = {0};
            size_t n = r.r[i].data.n;
            int j;
            memcpy(raw, r.r[i].data.p, n);
            switch (how) {
            case 0:
                raw[n / 2] ^= 1;
                break;
            case 1:
                raw[n - 1] ^= 1;
                break;
            case 2:
                n--;
                break;
            case 3:
                n++;
                break;
            case 4:
                n = 1;
                break;
            default:
                n = o.r[i].data.n;
                memcpy(raw, o.r[i].data.p, n);
            }
            start(&s, "QUS1");
            for (j = 0; j < 3; j++) {
                const struct qu_span p = j == 0 ? A.mldsa : j == 1 ? A.slhdsa : test_pub(&A);
                if (j != i)
                    sig_part(&s, r.r[j].kind, p, r.r[j].data.p, r.r[j].data.n);
            }
            sig_part(&s, r.r[i].kind, pub, raw, n);
            EQ(check(&s, &k), counts ? QU_BAD : QU_GOOD);
        }
    }
}

/* A change-over to a new kind of signature, seen from the old library and from the new one */
static void test_change_over(void)
{
    static const unsigned char junk[1000] = {1};
    const struct qu_span junk_pub = {junk, 700};
    struct bytes s, k;
    /* the old library's trusted keys know nothing of the new kind; a release carries both */
    start(&k, "QUK1");
    key_add(&k, &A, PART_SLHDSA | PART_MLDSA);
    s = signature(&A, ALL);
    EQ(check(&s, &k), LATER ? QU_CANNOT_CHECK : QU_GOOD);
    /* the new one never takes the old kind alone, though the key is trusted and has the new part */
    k = trust(&A, NULL);
    s = signature(&A, PART_SLHDSA | PART_MLDSA);
    EQ(check(&s, &k), LATER ? QU_CANNOT_CHECK : QU_GOOD);
    /* only the new kind: the old library can't tell, and says so */
    s = signature(&A, PART_TEST);
    EQ(check(&s, &k), QU_CANNOT_CHECK);
    /* kinds that nobody knows, in the signature and in the key, before and after ours */
    start(&s, "QUS1");
    sig_part(&s, 900, junk_pub, junk, sizeof junk);
    sign_parts(&s, &A, TEXT, TEXT_N, ALL);
    sig_part(&s, 0xffff, junk_pub, junk, 1);
    EQ(check(&s, &k), QU_GOOD);
    start(&s, "QUS1");
    sig_part(&s, 900, junk_pub, junk, sizeof junk);
    EQ(check(&s, &k), QU_CANNOT_CHECK);
    k.n = QU_HEAD + 4;
    key_part(&k, QU_KIND_MLDSA87, A.mldsa);
    key_part(&k, QU_KIND_SLHDSA, A.slhdsa);
    key_part(&k, 900, junk_pub);
    key_part(&k, QU_KIND_TEST, test_pub(&A));
    qu_i_put(k.b + QU_HEAD, (uint32_t)(k.n - QU_HEAD - 4), 4);
    qu_i_put(k.b + 4, (uint32_t)k.n, 4);
    s = signature(&A, ALL);
    EQ(check(&s, &k), QU_GOOD);
    /* signed by the old key and by one with the new kind: each library finds its own */
    start(&k, "QUK1");
    key_add(&k, &A, PART_SLHDSA | PART_MLDSA);
    start(&s, "QUS1");
    sign_parts(&s, &A, TEXT, TEXT_N, PART_SLHDSA | PART_MLDSA);
    sign_parts(&s, &B, TEXT, TEXT_N, ALL);
    EQ(check(&s, &k), LATER ? QU_CANNOT_CHECK : QU_GOOD);
    k = trust(&B, NULL);
    EQ(check(&s, &k), QU_GOOD);
    /* docs/SIGNING.md, "Moving to a new kind": trusts B with the old kinds and C with all. After
     * that, both sign: B for the old library, C for the new one, which doesn't take B alone */
    start(&k, "QUK1");
    key_add(&k, &B, PART_SLHDSA | PART_MLDSA);
    key_add(&k, &C, ALL);
    s = signature(&B, PART_SLHDSA | PART_MLDSA);
    EQ(check(&s, &k), LATER ? QU_CANNOT_CHECK : QU_GOOD);
    sign_parts(&s, &C, TEXT, TEXT_N, ALL);
    EQ(check(&s, &k), QU_GOOD);
    start(&k, "QUK1");
    key_add(&k, &A, PART_SLHDSA | PART_MLDSA);
    key_add(&k, &B, PART_SLHDSA | PART_MLDSA);
    EQ(check(&s, &k), LATER ? QU_CANNOT_CHECK : QU_GOOD);
}

static void test_keys(void)
{
    struct bytes k = trust(&A, NULL), s = signature(&A, ALL);
    unsigned char ids[2][QU_KEY_ID_BYTES], again[2][QU_KEY_ID_BYTES];
    static const unsigned char none[QU_KEY_ID_BYTES];
    size_t i;
    int parts;
    /* no second key: its id is empty, and nothing fits it */
    EQ(qu_keys_ids(k.b, k.n, ids), 1);
    CHECK(memcmp(ids[0], none, 32) && !memcmp(ids[1], none, 32));
    CHECK(
        memcmp(ids[0] + 16, none, 16)); /* all of the hash, not a part that can be made to match */
    {
        struct bytes z = signature(&A, ALL);
        struct qu_records r;
        EQ(qu_i_read_signature(z.b, z.n, &r), 0);
        for (i = 0; i < 3; i++) /* every part claims to be by the key with the empty id */
            memset(z.b + (r.r[i].id - z.b), 0, 8);
        EQ(check(&z, &k), QU_UNKNOWN_KEY);
    }
    /* an empty key, in the first or second place, makes the trusted keys malformed */
    start(&k, "QUK1");
    EQ(check(&s, &k), QU_CANNOT_CHECK);
    key_add(&k, &A, 0);
    EQ(check(&s, &k), QU_CANNOT_CHECK);
    k = trust(&A, NULL);
    key_add(&k, &A, 0);
    EQ(check(&s, &k), QU_CANNOT_CHECK);
    EQ(qu_keys_ids(k.b, k.n, again), -1);
    /* three keys */
    k = trust(&A, &B);
    EQ(qu_keys_ids(k.b, k.n, again), 2);
    CHECK(!memcmp(ids[0], again[0], 32) && memcmp(again[1], none, 32));
    key_add(&k, &C, ALL);
    EQ(check(&s, &k), QU_CANNOT_CHECK);
    /* a key without a required part is of no use, alone or beside another one */
    for (parts = 1; parts < ALL; parts++) {
        const int need = (SLHDSA ? PART_SLHDSA : 0) | (MLDSA ? PART_MLDSA : 0) |
                         (LATER ? PART_TEST : 0);
        const int whole = (parts & need) == need;
        start(&k, "QUK1");
        key_add(&k, &A, parts);
        EQ(check(&s, &k), whole ? QU_GOOD : QU_CANNOT_CHECK);
        EQ(qu_keys_ids(k.b, k.n, again), whole ? 1 : -1);
        key_add(&k, &B, ALL);
        EQ(check(&s, &k), whole ? QU_GOOD : QU_UNKNOWN_KEY);
    }
    /* the last key has to be whole, or nothing could ever replace the list */
    for (parts = 1; parts < ALL; parts++) {
        const int need = (SLHDSA ? PART_SLHDSA : 0) | (MLDSA ? PART_MLDSA : 0) |
                         (LATER ? PART_TEST : 0);
        start(&k, "QUK1");
        key_add(&k, &A, parts);
        key_add(&k, &B, ALL);
        EQ(qu_keys_ids(k.b, k.n, again), 2);
        start(&k, "QUK1");
        key_add(&k, &A, ALL);
        key_add(&k, &B, parts);
        EQ(qu_keys_ids(k.b, k.n, again), (parts & need) == need ? 2 : -1);
    }
    EQ(strcmp(qu_required(), !SLHDSA  ? "ml-dsa-87"
                             : !MLDSA ? "slh-dsa-sha2-128s"
                                      : "ml-dsa-87+slh-dsa-sha2-128s"),
       0);
    /* another key under its own right id: that signature isn't its */
    for (parts = 0; parts < 2; parts++) {
        const size_t first = QU_HEAD + 4 + 6, second = first + QU_MLDSA87_PUB + 6;
        const size_t at = parts ? second : first;
        k = trust(&A, NULL);
        k.b[at + 20] ^= 1;
        s = signature(&A, ALL);
        CHECK(!qu_i_part_id(parts ? QU_KIND_SLHDSA : QU_KIND_MLDSA87,
                            (struct qu_span){k.b + at, parts ? QU_SLHDSA_PUB : QU_MLDSA87_PUB},
                            s.b + QU_HEAD + (parts ? QU_SIG_RECORD + QU_MLDSA87_SIG : 0) + 2));
        EQ(check(&s, &k), (parts ? SLHDSA : MLDSA) ? QU_BAD : QU_GOOD);
    }
    /* a part of a key that is too short, under its own right id */
    for (parts = 0; parts < 2; parts++) {
        struct qu_span slhdsa = A.slhdsa, mldsa = A.mldsa;
        struct bytes z;
        if (parts)
            mldsa.n--;
        else
            slhdsa.n--;
        start(&k, "QUK1");
        k.n += 4;
        key_part(&k, QU_KIND_MLDSA87, mldsa);
        key_part(&k, QU_KIND_SLHDSA, slhdsa);
        key_part(&k, QU_KIND_TEST, test_pub(&A));
        qu_i_put(k.b + QU_HEAD, (uint32_t)(k.n - QU_HEAD - 4), 4);
        qu_i_put(k.b + 4, (uint32_t)k.n, 4);
        s = signature(&A, ALL);
        start(&z, "QUS1");
        {
            struct qu_records r;
            unsigned char raw[32];
            EQ(qu_i_read_signature(s.b, s.n, &r), 0);
            sig_part(&z, QU_KIND_SLHDSA, slhdsa, r.r[1].data.p, r.r[1].data.n);
            sig_part(&z, QU_KIND_MLDSA87, mldsa, r.r[0].data.p, r.r[0].data.n);
            raw_test(&A, TEXT, TEXT_N, raw);
            sig_part(&z, QU_KIND_TEST, test_pub(&A), raw, 32);
        }
        EQ(check(&z, &k), (parts ? MLDSA : SLHDSA) ? QU_CANNOT_CHECK : QU_GOOD);
    }
    /* parts out of order, or twice */
    start(&k, "QUK1");
    k.n += 4;
    key_part(&k, QU_KIND_SLHDSA, A.slhdsa);
    key_part(&k, QU_KIND_MLDSA87, A.mldsa);
    qu_i_put(k.b + QU_HEAD, (uint32_t)(k.n - QU_HEAD - 4), 4);
    qu_i_put(k.b + 4, (uint32_t)k.n, 4);
    s = signature(&A, ALL);
    EQ(check(&s, &k), QU_CANNOT_CHECK);
    k = trust(&A, NULL);
    EQ(qu_check(TEXT, TEXT_N, s.b, s.n, NULL, 0, NULL), QU_CANNOT_CHECK);
    EQ(qu_check(TEXT, TEXT_N, NULL, 0, k.b, k.n, NULL), QU_BAD);
    EQ(qu_check(NULL, 0, s.b, s.n, k.b, k.n, NULL), QU_BAD);
}

static void test_limits(void)
{
    const struct bytes k = trust(&A, &B);
    struct bytes s;
    static unsigned char big[QU_CONTENT_MAX + 1];
    unsigned char out[1];
    int i, w;
    start(&s, "QUS1");
    sign_parts(&s, &A, big, QU_CONTENT_MAX, ALL);
    EQ(check_n(big, QU_CONTENT_MAX, &s, &k, &w), QU_GOOD);
    EQ(check_n(big, QU_CONTENT_MAX + 1, &s, &k, &w), QU_BAD);
    EQ(qu_check(TEXT, QU_CONTENT_MAX + 1, s.b, s.n, k.b, k.n, &w), QU_BAD); /* not even read */
    start(&s, "QUS1");
    sign_parts(&s, &A, "", 0, ALL);
    EQ(check_n("", 0, &s, &k, &w), QU_GOOD);
    /* the same part twice; 16 records and one more */
    s = signature(&A, ALL);
    sign_parts(&s, &A, TEXT, TEXT_N, SLHDSA ? PART_SLHDSA : PART_MLDSA);
    EQ(check(&s, &k), QU_BAD);
    s = signature(&A, ALL);
    for (i = 3; i < QU_RECORDS_MAX; i++)
        sig_part(&s, 1000 + (unsigned)i, A.slhdsa, "x", 1);
    EQ(check(&s, &k), QU_GOOD);
    sig_part(&s, 2000, A.slhdsa, "x", 1);
    EQ(check(&s, &k), QU_BAD);
    /* the longest signature, and one byte more */
    s = signature(&A, ALL);
    {
        static unsigned char fill[QU_SIGNATURE_MAX];
        const size_t room = QU_SIGNATURE_MAX - s.n - 14;
        struct bytes t = s;
        sig_part(&t, 3000, A.slhdsa, fill, room);
        EQ(t.n, QU_SIGNATURE_MAX);
        EQ(check(&t, &k), QU_GOOD);
        t = s;
        sig_part(&t, 3000, A.slhdsa, fill, room + 1);
        EQ(check(&t, &k), QU_BAD);
    }
    { /* zero bytes behind it, as many as the caller likes; the length that is stated has its limit
       */
        static unsigned char more[QU_RELEASE_MAX + 5000];
        const struct bytes good = signature(&A, ALL);
        const size_t ends[] = {good.n + 1, QU_SIGNATURE_MAX, QU_SIGNATURE_MAX + 1, sizeof more};
        for (i = 0; i < 4; i++) {
            memcpy(more, good.b, good.n);
            EQ(qu_check(TEXT, TEXT_N, more, ends[i], k.b, k.n, &w), QU_GOOD);
            more[ends[i] - 1] ^= 1;
            EQ(qu_check(TEXT, TEXT_N, more, ends[i], k.b, k.n, &w), QU_BAD);
            more[ends[i] - 1] ^= 1;
        }
        qu_i_put(more + 4, QU_SIGNATURE_MAX + 1, 4);
        EQ(qu_check(TEXT, TEXT_N, more, sizeof more, k.b, k.n, &w), QU_BAD);
        memset(more, 0, sizeof more);
        memcpy(more, k.b, k.n);
        EQ(qu_check(TEXT, TEXT_N, good.b, good.n, more, QU_KEYS_MAX, &w), QU_GOOD);
        EQ(qu_check(TEXT, TEXT_N, good.b, good.n, more, QU_KEYS_MAX + 1, &w), QU_GOOD);
        more[QU_KEYS_MAX] = 1;
        EQ(qu_check(TEXT, TEXT_N, good.b, good.n, more, QU_KEYS_MAX + 1, &w), QU_CANNOT_CHECK);
        qu_i_put(more + 4, QU_KEYS_MAX + 1, 4);
        EQ(qu_check(TEXT, TEXT_N, good.b, good.n, more, QU_KEYS_MAX + 1, &w), QU_CANNOT_CHECK);
    }
    /* lengths that would wrap */
    for (i = 0; i < 4; i++) {
        s = signature(&A, ALL);
        qu_i_put(s.b + (i & 1 ? 4 : QU_HEAD + 10), i & 2 ? 0xffffffff : 0x80000000, 4);
        EQ(check(&s, &k), QU_BAD);
    }
    (void)out;
}

static void test_cut_and_flipped(void)
{
    const struct bytes k = trust(&A, &B), s = signature(&A, PART_SLHDSA | PART_MLDSA);
    const struct bytes full = signature(&A, ALL);
    size_t i;
    int good = 0;
    for (i = 0; i < full.n; i++) {
        struct bytes t = full;
        t.n = i;
        good += check(&t, &k) == QU_GOOD;
        qu_i_put(t.b + 4, (uint32_t)i, 4); /* a length that agrees */
        if (i >= QU_HEAD && i < QU_HEAD + 14 + 60)
            good += check(&t, &k) == QU_GOOD;
    }
    EQ(good, 0);
    for (i = 0; i < k.n; i += 7) {
        struct bytes t = k;
        t.n = i;
        EQ(check(&full, &t), QU_CANNOT_CHECK);
    }
    if (SLHDSA && MLDSA && !LATER) /* no bit in it can change */
        for (i = 0; i < s.n; i += i < 200 || i + 200 > s.n ? 1 : 13) {
            struct bytes t = s;
            t.b[i] ^= (unsigned char)(1 << i % 8);
            good += check(&t, &k) == QU_GOOD;
        }
    EQ(good, 0);
}

static void test_rotation(void)
{
    /* (they differ in the last byte only) */
    static const unsigned char a[32] = {[31] = 1}, b[32] = {[31] = 2}, c[32] = {[31] = 3}, none[32];
    const unsigned char *const id[] = {none, a, b, c};
    /* trusted, who signed, named: allowed */
    static const char yes[][6] = {"ab0ab", "ab1ab", "ab1bc", "ab1b-", "a-0a-", "a-0ab", "a-0ac"};
    int t0, t1, w, n0, n1;
    for (t0 = 0; t0 < 4; t0++)
        for (t1 = 0; t1 < 4; t1++)
            for (w = 0; w < 2; w++)
                for (n0 = 0; n0 < 4; n0++)
                    for (n1 = 0; n1 < 4; n1++) {
                        unsigned char t[2][32], n[2][32];
                        char name[6];
                        size_t i;
                        int want = 0;
                        if (t0 != 1 || (t1 != 0 && t1 != 2))
                            continue; /* the other ones only rename these */
                        memcpy(t[0], id[t0], 32);
                        memcpy(t[1], id[t1], 32);
                        memcpy(n[0], id[n0], 32);
                        memcpy(n[1], id[n1], 32);
                        snprintf(name, sizeof name, "%c%c%c%c%c", "-abc"[t0], "-abc"[t1], "01"[w],
                                 "-abc"[n0], "-abc"[n1]);
                        for (i = 0; i < sizeof yes / sizeof *yes; i++)
                            want |= !strcmp(name, yes[i]);
                        if (qu_rotation_ok(t, w, n) != want)
                            printf("rotation %s\n", name);
                        EQ(qu_rotation_ok(t, w, n), want);
                        EQ(qu_rotation_ok(t, w ? 2 : -1, n), 0);
                    }
}

static struct bytes release(const char *text, size_t n)
{
    struct bytes f, s;
    start(&s, "QUS1");
    sign_parts(&s, &A, text, n, ALL);
    memcpy(f.b, text, n);
    memcpy(f.b + n, s.b, s.n);
    f.n = n + s.n;
    return f;
}

static int release_check(const struct bytes *f, const char *product, const char *version,
                         const char *platform, struct qu_release *r)
{
    const struct bytes k = trust(&A, &B);
    void *p = exact(f->b, f->n);
    int w, res;
    memset(r, 0xa5, sizeof *r); /* as if it had held another release */
    r->product = product;
    r->version = version;
    r->platform = platform;
    res = qu_release_check(p, f->n, k.b, k.n, r, &w);
    EQ(w, res == QU_GOOD ? 0 : -1);
    if (res) {
        static const unsigned char zero[32];
        EQ(r->size, 0);
        CHECK(!memcmp(r->sha256, zero, 32));
    }
    free(p);
    return res;
}

static void test_release(void)
{
    static const char data[] = "the download";
    struct qu_release r = {"app", "1.2", "linux", sizeof data, {0}};
    char text[QU_RELEASE_TEXT_MAX], longest[QU_FIELD_MAX + 2];
    struct bytes f;
    size_t i;
    int n, w;
    CHECK(!qu_i_sha256(data, sizeof data, r.sha256));
    n = qu_release_text(&r, text, sizeof text);
    CHECK(n > 0);
    EQ(qu_release_text(&r, text, (size_t)n), -1);
    EQ(qu_release_text(&r, text, (size_t)n + 1), n);
    f = release(text, (size_t)n);
    EQ(release_check(&f, "app", "1.2", "linux", &r), QU_GOOD);
    EQ(r.size, sizeof data);
    EQ(qu_release_matches(&r, data, sizeof data), 1);
    EQ(qu_release_matches(&r, data, sizeof data - 1), 0);
    EQ(qu_release_matches(&r, "the downloaD", sizeof data), 0);
    {
        const struct bytes k = trust(&A, &B);
        EQ(qu_release_check_data(f.b, f.n, k.b, k.n, &r, data, sizeof data, &w), QU_GOOD);
        CHECK(!w && r.size == sizeof data);
        EQ(qu_release_check_data(f.b, f.n, k.b, k.n, &r, "the downloaD", sizeof data, &w), QU_BAD);
        CHECK(w == -1 && !r.size && !qu_release_matches(&r, data, sizeof data));
        EQ(qu_release_check_data(f.b, f.n, k.b, k.n, &r, data, sizeof data - 1, NULL), QU_BAD);
        EQ(qu_release_check_data(f.b, f.n, k.b, k.n, &r, NULL, 0, NULL), QU_BAD);
        r.version = "1.3";
        EQ(qu_release_check_data(f.b, f.n, k.b, k.n, &r, data, sizeof data, NULL),
           QU_OTHER_RELEASE);
    }
    EQ(release_check(&f, "App", "1.2", "linux", &r), QU_OTHER_RELEASE);
    EQ(release_check(&f, "app", "1.20", "linux", &r), QU_OTHER_RELEASE);
    EQ(release_check(&f, "app", "1.", "linux", &r), QU_OTHER_RELEASE);
    EQ(release_check(&f, "app", "1.2", "linux2", &r), QU_OTHER_RELEASE);
    EQ(release_check(&f, "app", "1.2\nplatform linux", "x", &r), QU_OTHER_RELEASE);
    EQ(release_check(&f, "", "1.2", "linux", &r), QU_OTHER_RELEASE);
    EQ(release_check(&f, NULL, "1.2", "linux", &r), QU_OTHER_RELEASE);
    /* any change to the lines */
    for (i = 0; i < (size_t)n; i++) {
        struct bytes g = f;
        g.b[i] ^= 1;
        CHECK(release_check(&g, "app", "1.2", "linux", &r) != QU_GOOD);
        g.n = i;
        EQ(release_check(&g, "app", "1.2", "linux", &r), QU_BAD);
    }
    /* signed, but not as qu_release_text writes it: refused all the same */
    {
        static const char *const odd[][2] = {{"size 13", "size 013"},
                                             {"size 13", "size 0"},
                                             {"size 13", "size -13"},
                                             {"size 13", "size 13 "},
                                             {"size 13", "size "},
                                             {"size 13", "size 18446744073709551616"},
                                             {"size 13", "size 18446744073709551629"},
                                             {"size 13", "size 99999999999999999999"},
                                             {"size 13", "Size 13"},
                                             {"signed-release 1", "signed-release 2"},
                                             {"product app", "product  app"},
                                             {"sha256 ", "sha256 0"},
                                             {"sha256 ", "sha512 "}};
        for (i = 0; i < sizeof odd / sizeof *odd; i++) {
            char t[QU_RELEASE_TEXT_MAX + 64];
            const char *at;
            text[n] = 0;
            at = strstr(text, odd[i][0]);
            CHECK(at != NULL);
            snprintf(t, sizeof t, "%.*s%s%s", (int)(at - text), text, odd[i][1],
                     at + strlen(odd[i][0]));
            f = release(t, strlen(t));
            EQ(release_check(&f, "app", "1.2", "linux", &r), QU_OTHER_RELEASE);
        }
        for (i = 0; i < 6; i++) { /* a hash with a digit that is none, or a large one */
            const char last = text[n - 2];
            text[n - 2] = "/:`gFG"[i];
            f = release(text, (size_t)n);
            EQ(release_check(&f, "app", "1.2", "linux", &r), QU_OTHER_RELEASE);
            text[n - 2] = last;
        }
    }
    /* fields */
    memset(longest, 'x', sizeof longest);
    longest[QU_FIELD_MAX] = 0;
    r = (struct qu_release){longest, longest, longest, UINT64_MAX, {0}};
    EQ(n = (size_t)qu_release_text(&r, text, sizeof text), strlen(text));
    f = release(text, n);
    r = (struct qu_release){longest, longest, longest, 0, {0}};
    EQ(release_check(&f, longest, longest, longest, &r), QU_GOOD);
    CHECK(r.size == UINT64_MAX);
    longest[QU_FIELD_MAX] = 'x';
    longest[QU_FIELD_MAX + 1] = 0;
    EQ(qu_release_text(&r, text, sizeof text), -1);
    r = (struct qu_release){"a", "b", "c\x7f", 1, {0}};
    EQ(qu_release_text(&r, text, sizeof text), -1);
    r.platform = "c\t";
    EQ(qu_release_text(&r, text, sizeof text), -1);
    r.platform = "f\xc3\xbcr";
    CHECK(qu_release_text(&r, text, sizeof text) > 0);
    r.size = 0;
    EQ(qu_release_text(&r, text, sizeof text), -1);
    /* a hash in pieces */
    {
        struct qu_hash *h = qu_hash_new();
        unsigned char x[32], y[32];
        CHECK(h != NULL);
        qu_hash_add(h, data, 5);
        qu_hash_add(h, data + 5, sizeof data - 5);
        EQ(qu_hash_end(h, x), 0);
        CHECK(!qu_i_sha256(data, sizeof data, y) && !memcmp(x, y, 32));
        { /* and a long one, which may take the processor's own instructions */
            static unsigned char many[9000];
            memset(many, 7, sizeof many);
            h = qu_hash_new();
            for (size_t at = 0; at < sizeof many; at += 9)
                qu_hash_add(h, many + at, 9);
            EQ(qu_hash_end(h, x), 0);
            CHECK(!qu_i_sha256(many, sizeof many, y) && !memcmp(x, y, 32));
        }
    }
}

/* Nothing at all, everywhere: no crash, and never good */
static void test_nothing(void)
{
    static char pub[QU_KEY_FILE_MAX];
    static unsigned char big[QU_KEYS_MAX], sig[QU_SIGNATURE_MAX];
    const struct bytes k = trust(&A, &B);
    struct qu_release r = {"app", "1", "x", 1, {0}};
    unsigned char ids[2][QU_KEY_ID_BYTES], h[32];
    struct qu_key *key;
    size_t n = 0;
    int w = 5;
    CHECK(qu_check(NULL, 0, NULL, 0, NULL, 0, &w) != QU_GOOD && w == -1);
    CHECK(qu_check("x", 1, NULL, 0, k.b, k.n, &w) != QU_GOOD && w == -1);
    CHECK(qu_check(NULL, 0, "QUS1", 4, k.b, k.n, NULL) != QU_GOOD);
    CHECK(qu_verify_all("x", 1, NULL, 0, NULL, 0, &w) != QU_GOOD && w == -1);
    CHECK(qu_verify_all(NULL, 0, NULL, 0, k.b, k.n, NULL) != QU_GOOD);
    CHECK(qu_release_check(NULL, 0, k.b, k.n, &r, &w) != QU_GOOD && w == -1);
    CHECK(qu_release_check("\n\n\n\n\n\n", 6, NULL, 0, &r, NULL) != QU_GOOD);
    EQ(qu_release_matches(&r, NULL, 0), 0);
    EQ(qu_keys_ids(NULL, 0, ids), -1);
    r = (struct qu_release){NULL, NULL, NULL, 1, {0}};
    EQ(qu_release_text(&r, pub, sizeof pub), -1);
    qu_hash_add(NULL, "x", 1); /* qu_hash_new had no memory, and nobody looked */
    EQ(qu_hash_end(NULL, h), -1);
    EQ(qu_key_open(NULL, 0, NULL, 0, &key), QU_SIGN_FORMAT);
    CHECK(!key);
    qu_key_close(NULL);
    EQ(qu_key_new(NULL, NULL, 0, pub, pub), QU_SIGN_PASS);
    CHECK(qu_keys_make(NULL, 0, NULL, 0, big, &n));
    n = sizeof big;
    CHECK(qu_to_sign(NULL, 0, NULL, 1, NULL, 0, big, &n));
    n = sizeof big;
    EQ(qu_to_sign(A.pub, strlen(A.pub), "ml-dsa-87", 0, NULL, 0, big, &n), 0);
    EQ(n, 0);
    CHECK(qu_attach(A.pub, strlen(A.pub), "ml-dsa-87", NULL, 0, NULL, 0, sig, &n));
    pub[0] = 0;
    CHECK(qu_public_add(pub, NULL, NULL, 0));
    CHECK(qu_public_add(pub, "slh-dsa-sha2-128s", NULL, 0));
}

static void test_signing(void)
{
    static char secret[QU_KEY_FILE_MAX], pub[QU_KEY_FILE_MAX], bad[QU_KEY_FILE_MAX];
    static unsigned char sig[QU_SIGNATURE_MAX], old[QU_SIGNATURE_MAX], raw[4000];
    unsigned char keys[QU_KEYS_MAX];
    struct qu_key *k;
    struct qu_records r;
    size_t n, m, keys_n, i;
    const size_t secret_n = strlen(A.secret);
    int w;
    EQ(qu_key_new(NULL, "short", 5, secret, pub), QU_SIGN_PASS);
    EQ(qu_key_new("rot13", PASS, strlen(PASS), secret, pub), QU_SIGN_KIND);
    EQ(qu_key_open(A.secret, secret_n, "wrong", 5, &k), QU_SIGN_PASS);
    CHECK(k == NULL);
    EQ(qu_key_open(A.pub, strlen(A.pub), PASS, strlen(PASS), &k), QU_SIGN_FORMAT);
    for (i = 60; i < secret_n - 60; i += 311) { /* one letter changed: never opens */
        memcpy(bad, A.secret, secret_n + 1);
        if (i < 75) /* (the number of rounds stands there) */
            continue;
        bad[i] = bad[i] == 'A' ? 'B' : 'A';
        CHECK(qu_key_open(bad, secret_n, PASS, strlen(PASS), &k) != 0 && !k);
    }
    /* pasted around: spaces, other line ends, text before and after */
    m = (size_t)snprintf(bad, sizeof bad, "my key:\r\n  ");
    for (i = 0; i < secret_n; i++) {
        if (A.secret[i] == '\n')
            bad[m++] = '\r';
        bad[m++] = A.secret[i];
        if (A.secret[i] == '\n')
            bad[m++] = ' ';
    }
    bad[m++] = '!';
    EQ(qu_key_open(bad, m, PASS, strlen(PASS), &k), 0);
    qu_key_close(k);
    memcpy(bad, A.secret, 200); /* but a 0 is no space */
    bad[200] = 0;
    memcpy(bad + 201, A.secret + 200, secret_n - 200);
    EQ(qu_key_open(bad, secret_n + 1, PASS, strlen(PASS), &k), QU_SIGN_FORMAT);
    /* a second signature leaves the first as it is */
    n = 0;
    EQ(qu_key_sign(A.open, TEXT, TEXT_N, sig, &n), 0);
    memcpy(old, sig, n);
    m = n;
    EQ(qu_key_sign(A.open, TEXT, TEXT_N, sig, &m), QU_SIGN_TWICE);
    CHECK(m == n && !memcmp(old, sig, n));
    EQ(qu_key_sign(B.open, TEXT, TEXT_N, sig, &m), 0);
    CHECK(m > n && !memcmp(old + QU_HEAD, sig + QU_HEAD, n - QU_HEAD));
    EQ(qu_i_read_signature(sig, m, &r), 0);
    EQ(r.n, 4);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, B.blob, B.blob_n, &w), QU_GOOD);
    EQ(w, 0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, C.blob, C.blob_n, &w), QU_UNKNOWN_KEY);
    EQ(qu_verify_all("x", 1, sig, m, B.blob, B.blob_n, &w), QU_BAD);
    EQ(qu_keys_make(A.pub, strlen(A.pub), B.pub, strlen(B.pub), keys, &keys_n), 0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, keys, keys_n, &w), QU_GOOD);
    EQ(qu_keys_make(A.pub, strlen(A.pub), A.pub, strlen(A.pub), keys, &keys_n), QU_SIGN_TWICE);
    EQ(keys_n, 0); /* and not a list of one */
    /* both keys signed: the next one counts, as for qu_check */
    EQ(qu_keys_make(A.pub, strlen(A.pub), B.pub, strlen(B.pub), keys, &keys_n), 0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, keys, keys_n, &w), QU_GOOD);
    EQ(w, 1);
    { /* zero bytes behind a public key; keys of a key service */
        static unsigned char long_key[QU_KEYS_MAX];
        static const unsigned char head[] = {0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
                                             0x01, 0x65, 0x03, 0x04, 0x03, 0x14, 0x03, 0x21, 0x00};
        unsigned char spki[sizeof head + QU_SLHDSA_PUB];
        for (i = 0; i < 2; i++) {
            size_t len = (size_t)snprintf(bad, sizeof bad, "-----BEGIN QUPDATE PUBLIC KEY-----\n"),
                   b64;
            memcpy(long_key, A.blob, A.blob_n);
            EQ(mbedtls_base64_encode((unsigned char *)bad + len, sizeof bad - len, &b64, long_key,
                                     A.blob_n + 3 * i),
               0);
            strcpy(bad + len + b64, "\n-----END QUPDATE PUBLIC KEY-----\n");
            EQ(qu_keys_make(bad, strlen(bad), NULL, 0, keys, &keys_n), i ? QU_SIGN_FORMAT : 0);
        }
        memcpy(spki, head, sizeof head);
        memcpy(spki + sizeof head, A.slhdsa.p, QU_SLHDSA_PUB);
        *bad = 0;
        EQ(qu_public_add(bad, "slh-dsa-sha2-128s", spki, sizeof spki), 0);
        { /* a key with a part of a kind of later: nothing of it may get lost */
            static const unsigned char later[] = {0x7f, 0, 0, 0, 0, 4, 'n', 'e', 'w', '!'};
            size_t len = (size_t)snprintf(bad, sizeof bad, "-----BEGIN QUPDATE PUBLIC KEY-----\n"),
                   b64, part_n = 6 + A.mldsa.n;
            memcpy(long_key, "QUK1", 4);
            qu_i_put(long_key + 4, 12 + part_n + sizeof later, 4);
            qu_i_put(long_key + 8, part_n + sizeof later, 4);
            memcpy(long_key + 12, A.mldsa.p - 6, part_n);
            memcpy(long_key + 12 + part_n, later, sizeof later);
            EQ(mbedtls_base64_encode((unsigned char *)bad + len, sizeof bad - len, &b64, long_key,
                                     12 + part_n + sizeof later),
               0);
            strcpy(bad + len + b64, "\n-----END QUPDATE PUBLIC KEY-----\n");
            EQ(qu_keys_make(bad, strlen(bad), NULL, 0, keys, &keys_n), 0);
            EQ(qu_public_add(bad, "slh-dsa-sha2-128s", spki, sizeof spki), QU_SIGN_KIND);
        }
        EQ(qu_public_add(A.pub, "slh-dsa-sha2-128s", spki, sizeof spki), QU_SIGN_TWICE);
        strcpy(bad, "none of ours");
        EQ(qu_public_add(bad, "slh-dsa-sha2-128s", spki, sizeof spki), QU_SIGN_FORMAT);
        *bad = 0;
        EQ(qu_public_add(bad, "slh-dsa-sha2-128s", spki, sizeof spki - 1), QU_SIGN_FORMAT);
        EQ(qu_public_add(bad, "ml-dsa-87", spki, sizeof spki), QU_SIGN_FORMAT);
        spki[14] = 0x15; /* SLH-DSA-SHA2-128f */
        EQ(qu_public_add(bad, "slh-dsa-sha2-128s", spki, sizeof spki), QU_SIGN_FORMAT);
    }
    /* one kind only: verify wants all that the key has, and no more */
    EQ(qu_key_new("ml-dsa-87", PASS, strlen(PASS), secret, pub), 0);
    EQ(qu_key_open(secret, strlen(secret), PASS, strlen(PASS), &k), 0);
    n = 0;
    EQ(qu_key_sign(k, TEXT, TEXT_N, sig, &n), 0);
    qu_key_close(k);
    EQ(qu_keys_make(pub, strlen(pub), NULL, 0, keys, &keys_n), 0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, n, keys, keys_n, &w), QU_GOOD);
#if !defined QU_TEST_KIND
    EQ(qu_check(TEXT, TEXT_N, sig, n, keys, keys_n, &w), SLHDSA ? QU_CANNOT_CHECK : QU_GOOD);
#endif
    EQ(qu_verify_all(TEXT, TEXT_N, sig, n, A.blob, A.blob_n, &w), QU_CANNOT_CHECK);
    /* good by the first key, but the next one has a part of a kind of later */
    m = 0;
    EQ(qu_key_sign(B.open, TEXT, TEXT_N, sig, &m), 0);
    EQ(qu_keys_make(B.pub, strlen(B.pub), A.pub, strlen(A.pub), keys, &keys_n), 0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, keys, keys_n, &w), QU_GOOD);
    EQ(w, 0);
    {
        struct qu_keys two;
        EQ(qu_i_read_keys(keys, keys_n, &two), 0);
        qu_i_put(keys + (two.key[1].r[two.key[1].n - 1].data.p - keys) - QU_KEY_RECORD, 0x7f01, 2);
        EQ(qu_i_read_keys(keys, keys_n, &two),
           0); /* its kinds still go up: a list like any other */
        EQ(two.key[1].r[two.key[1].n - 1].kind, 0x7f01);
    }
#if !defined QU_TEST_KIND
    EQ(qu_check(TEXT, TEXT_N, sig, m, keys, keys_n, &w),
       QU_GOOD); /* (one good key is enough here) */
#endif
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, keys, keys_n, &w), QU_CANNOT_CHECK);
    EQ(w, -1);
    /* signatures from elsewhere are checked before they go in */
    n = 0;
    EQ(qu_key_sign(B.open, TEXT, TEXT_N, old, &n), 0);
    EQ(qu_i_read_signature(old, n, &r), 0);
    m = 0;
    EQ(qu_attach(A.pub, strlen(A.pub), "slh-dsa-sha2-128s", r.r[1].data.p, r.r[1].data.n, TEXT,
                 TEXT_N, sig, &m),
       QU_SIGN_UNFIT);
    EQ(qu_attach(B.pub, strlen(B.pub), "slh-dsa-sha2-128s", r.r[1].data.p, r.r[1].data.n, "x", 1,
                 sig, &m),
       QU_SIGN_UNFIT);
    EQ(qu_attach(B.pub, strlen(B.pub), "ml-dsa-87", r.r[1].data.p, r.r[1].data.n, TEXT, TEXT_N, sig,
                 &m),
       QU_SIGN_UNFIT);
    EQ(qu_attach(B.pub, strlen(B.pub), "rot13", r.r[1].data.p, r.r[1].data.n, TEXT, TEXT_N, sig,
                 &m),
       QU_SIGN_KIND);
    EQ(m, 0);
    EQ(qu_attach(B.pub, strlen(B.pub), "ml-dsa-87", r.r[0].data.p, r.r[0].data.n, TEXT, TEXT_N, sig,
                 &m),
       0);
    EQ(qu_attach(B.pub, strlen(B.pub), "slh-dsa-sha2-128s", r.r[1].data.p, r.r[1].data.n, TEXT,
                 TEXT_N, sig, &m),
       0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, B.blob, B.blob_n, &w), QU_GOOD);
    n = sizeof raw;
    EQ(qu_to_sign(B.pub, strlen(B.pub), "ml-dsa-87", 1, TEXT, TEXT_N, raw, &n), 0);
    EQ(n, 64);
    n = 63;
    EQ(qu_to_sign(B.pub, strlen(B.pub), "ml-dsa-87", 1, TEXT, TEXT_N, raw, &n), QU_SIGN_ROOM);
    n = sizeof raw; /* it has none */
    EQ(qu_to_sign(B.pub, strlen(B.pub), "slh-dsa-sha2-128s", 1, TEXT, TEXT_N, raw, &n),
       QU_SIGN_KIND);
}

/* ---- what goes wrong while signing ---- */

static void test_texts(void)
{
    int i, j;
    for (i = -1; i <= QU_TOO_LARGE + 1; i++)
        for (j = -1; j < i; j++) /* (-1 and one too many: "unknown result") */
            CHECK(!strcmp(qu_result_text(i), qu_result_text(j)) == (j < 0 && i > QU_TOO_LARGE));
    for (i = -1; i <= QU_SIGN_UNFIT + 1; i++)
        for (j = -1; j < i; j++)
            CHECK(!strcmp(qu_sign_error_text(i), qu_sign_error_text(j)) ==
                  (j < 0 && i > QU_SIGN_UNFIT));
    CHECK(!qu_kind_name(-1) && !qu_kind_name(2));
}

/* A key file, or another with that name between its lines */
static size_t pem(const char *name, const void *blob, size_t n, char out[QU_KEY_FILE_MAX])
{
    size_t at = (size_t)snprintf(out, QU_KEY_FILE_MAX, "-----BEGIN %s-----\n", name), b64;
    EQ(mbedtls_base64_encode((unsigned char *)out + at, QU_KEY_FILE_MAX - at, &b64, blob, n), 0);
    at += b64;
    return at + (size_t)snprintf(out + at, QU_KEY_FILE_MAX - at, "\n-----END %s-----\n", name);
}

enum { HEAD = 44, TAG = 16 }; /* of a secret key, see sign.c */

/* Its secrets, to or from what stands in the file */
static void cipher(int mode, unsigned char *blob, size_t n, const unsigned char *in,
                   unsigned char *out)
{
    const size_t head = HEAD + qu_i_get(blob + 40, 4);
    unsigned char key[32], tag[TAG];
    mbedtls_gcm_context g;
    mbedtls_gcm_init(&g);
    EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)PASS, strlen(PASS),
                                     blob + 12, 16, qu_i_get(blob + 8, 4), 32, key),
       0);
    EQ(mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256), 0);
    EQ(mbedtls_gcm_crypt_and_tag(&g, mode, n - head - TAG, blob + 28, 12, blob, head, in, out, TAG,
                                 tag),
       0);
    if (mode == MBEDTLS_GCM_ENCRYPT)
        memcpy(blob + n - TAG, tag, TAG);
    mbedtls_gcm_free(&g);
}

static int opens(const unsigned char *blob, size_t n)
{
    static char text[QU_KEY_FILE_MAX];
    struct qu_key *k;
    const int r = qu_key_open(text, pem("QUPDATE SECRET KEY", blob, n, text), PASS, strlen(PASS),
                              &k);
    CHECK(!r == (k != NULL));
    qu_key_close(k);
    return r;
}

/* A's key with one round only, and what else such a file may hold: secret and n */
/* without its pass phrase */
static int shape(const unsigned char *blob, size_t n)
{
    static char text[QU_KEY_FILE_MAX];
    return qu_i_key_shape(text, pem("QUPDATE SECRET KEY", blob, n, text));
}

static void test_secret(char secret[QU_KEY_FILE_MAX], size_t *secret_n)
{
    static unsigned char blob[8192], x[8192], parts[96];
    const char *from = strchr(A.secret, '\n') + 1, *to = strstr(from, "-----END");
    size_t n, i, m, pub_n;
    EQ(mbedtls_base64_decode(blob, sizeof blob, &n, (const unsigned char *)from,
                             (size_t)(to - from)),
       0);
    pub_n = qu_i_get(blob + 40, 4);
    m = n - HEAD - pub_n - TAG;
    EQ(m, 32 + 48);
    cipher(MBEDTLS_GCM_DECRYPT, blob, n, blob + HEAD + pub_n, parts);
    qu_i_put(blob + 8, 1, 4);
    cipher(MBEDTLS_GCM_ENCRYPT, blob, n, parts, blob + HEAD + pub_n);
    *secret_n = pem("QUPDATE SECRET KEY", blob, n, secret);
    EQ(opens(blob, n), 0);
    /* numbers in it that can't be */
    {
        const struct {
            size_t at, bytes;
            uint32_t v;
        } wrong[] = {{0, 2, 0x5858}, /* another magic word */
                     {4, 4, (uint32_t)n - 1},
                     {4, 4, (uint32_t)n + 1},
                     {8, 4, 0}, /* rounds */
                     {8, 4, 10000001},
                     {40, 4, (uint32_t)(n - HEAD - TAG + 1)}, /* the public part */
                     {40, 4, 0xffffffff},
                     {40, 4, 0},
                     {40, 4, (uint32_t)pub_n - 1},
                     {HEAD, 2, 0x5858},
                     {HEAD + 4, 4, (uint32_t)pub_n + 1}};
        for (i = 0; i < sizeof wrong / sizeof *wrong; i++) {
            memcpy(x, blob, n);
            qu_i_put(x + wrong[i].at, wrong[i].v, (int)wrong[i].bytes);
            EQ(opens(x, n), QU_SIGN_FORMAT);
            EQ(shape(x, n), QU_SIGN_FORMAT);
        }
    }
    EQ(shape(blob, n), 0);
#ifdef QU_TEST_NOMEM
    /* with the right pass phrase and a wrong one: neither the secrets nor the key to them stay */
    for (i = 0; i < 2; i++) {
        extern int qu_test_wiped[2];
        struct qu_key *k;
        qu_test_wiped[0] = qu_test_wiped[1] = 0;
        EQ(qu_key_open(secret, *secret_n, i ? "x" : PASS, i ? 1 : strlen(PASS), &k),
           i ? QU_SIGN_PASS : 0);
        EQ(qu_test_wiped[0], 1);
        EQ(qu_test_wiped[1], 1);
        qu_key_close(k);
    }
#endif
    EQ(opens(blob, HEAD + TAG - 1), QU_SIGN_FORMAT);
    memcpy(x, blob, n);
    x[HEAD + 20] ^= 1; /* the public part is authentic too */
    EQ(opens(x, n), QU_SIGN_PASS);
    /* one secret too few or too many for the public part */
    for (i = 0; i <= 96; i += 16) {
        const size_t all = HEAD + pub_n + i + TAG;
        if (i == m)
            continue;
        qu_i_put(x + 4, (uint32_t)all, 4);
        cipher(MBEDTLS_GCM_ENCRYPT, x, all, parts, x + HEAD + pub_n);
        EQ(opens(x, all), QU_SIGN_FORMAT);
    }
    /* whole, but the secrets are of another key than the public part, or can't be one */
    memcpy(x, blob, n);
    for (i = 0; i < 3; i++) {
        unsigned char other[32 + 48];
        memcpy(other, parts, sizeof other);
        if (i == 2)
            memset(other + 32, 0, 48);
        else
            other[i ? 32 + 15 : 31] ^= 1;
        cipher(MBEDTLS_GCM_ENCRYPT, x, n, other, x + HEAD + pub_n);
        EQ(opens(x, n), QU_SIGN_FORMAT);
    }
    /* and one with a part of a kind of later, whose secret would not be used */
    memcpy(x, blob, n);
    qu_i_put(x + HEAD + QU_HEAD + 4 + 6 + QU_MLDSA87_PUB, 0x7f01, 2);
    cipher(MBEDTLS_GCM_ENCRYPT, x, n, parts, x + HEAD + pub_n);
    EQ(opens(x, n), QU_SIGN_KIND);
    EQ(shape(x, n), QU_SIGN_KIND);
    /* the same with one secret, as many as there are parts of a known kind */
    qu_i_put(x + 4, (uint32_t)n - 48, 4);
    cipher(MBEDTLS_GCM_ENCRYPT, x, n - 48, parts, x + HEAD + pub_n);
    EQ(opens(x, n - 48), QU_SIGN_KIND);
    EQ(shape(x, n - 48), QU_SIGN_KIND);
    /* the last public part, SLH-DSA's, is a byte short, and its secret is left out */
    memcpy(x, blob, n);
    m = HEAD + (pub_n - 1) + 32 + TAG;
    qu_i_put(x + 4, (uint32_t)m, 4);
    qu_i_put(x + 40, (uint32_t)pub_n - 1, 4);
    qu_i_put(x + HEAD + 4, (uint32_t)pub_n - 1, 4);
    qu_i_put(x + HEAD + QU_HEAD, (uint32_t)(pub_n - 1 - QU_HEAD - 4), 4);
    qu_i_put(x + HEAD + QU_HEAD + 4 + 6 + QU_MLDSA87_PUB + 2, QU_SLHDSA_PUB - 1, 4);
    cipher(MBEDTLS_GCM_ENCRYPT, x, m, parts, x + HEAD + pub_n - 1);
    EQ(opens(x, m), QU_SIGN_FORMAT);
    EQ(shape(x, m), QU_SIGN_FORMAT);
}

static void test_sign_limits(void)
{
    static char pub[QU_KEY_FILE_MAX], big[QU_KEY_FILE_MAX];
    static unsigned char x[QU_CONTENT_MAX + 1], raw[QU_CONTENT_MAX], keys[QU_KEYS_MAX];
    static struct bytes s, k;
    struct qu_records r;
    size_t n = sizeof raw, m, i, pub_n;
    const size_t a_n = strlen(A.pub);
    const struct bytes good = signature(&A, PART_SLHDSA);
    EQ(qu_i_read_signature(good.b, good.n, &r), 0);
    /* content */
    EQ(qu_to_sign(A.pub, a_n, "slh-dsa-sha2-128s", 0, x, sizeof x, raw, &n), QU_SIGN_ROOM);
    EQ(qu_to_sign(A.pub, a_n, "slh-dsa-sha2-128s", 0, x, QU_CONTENT_MAX, raw, &n), 0);
    EQ(n, QU_CONTENT_MAX);
    EQ(qu_to_sign(A.pub, a_n, "slh-dsa-sha2-128s", 0, x, 0, raw, &n), 0);
    EQ(n, 0);
    EQ(qu_to_sign(A.pub, a_n, NULL, 0, x, 1, raw, &n), QU_SIGN_KIND);
    EQ(qu_to_sign("x", 1, "slh-dsa-sha2-128s", 0, x, 1, raw, &n), QU_SIGN_FORMAT);
    m = 0;
    EQ(qu_key_sign(A.open, x, sizeof x, s.b, &m), QU_SIGN_ROOM);
    EQ(qu_attach(A.pub, a_n, "slh-dsa-sha2-128s", r.r[0].data.p, r.r[0].data.n, x, sizeof x, s.b,
                 &m),
       QU_SIGN_ROOM);
    m = QU_SIGNATURE_MAX + 1;
    EQ(qu_key_sign(A.open, TEXT, TEXT_N, s.b, &m), QU_SIGN_ROOM);
    EQ(qu_attach(A.pub, a_n, "slh-dsa-sha2-128s", r.r[0].data.p, r.r[0].data.n, TEXT, TEXT_N, s.b,
                 &m),
       QU_SIGN_FORMAT);
    m = 9;
    EQ(qu_key_sign(A.open, TEXT, TEXT_N, s.b, &m), QU_SIGN_FORMAT);
    EQ(m, 9);
    /* the lengths a raw signature can have */
    m = 0;
    for (i = 0; i < 2; i++)
        EQ(qu_attach(A.pub, a_n, "slh-dsa-sha2-128s", x, i ? QU_SLHDSA_SIG + 1 : QU_SLHDSA_SIG - 1,
                     TEXT, TEXT_N, s.b, &m),
           QU_SIGN_UNFIT);
    /* a signature with as many parts as there may be, and one with no room for another */
    start(&s, "QUS1");
    for (i = 0; i < QU_RECORDS_MAX; i++)
        sig_part(&s, 0x7f00 + (unsigned)i, test_pub(&A), "x", 1);
    m = s.n;
    EQ(qu_key_sign(A.open, TEXT, TEXT_N, s.b, &m), QU_SIGN_ROOM);
    EQ(m, s.n);
    start(&s, "QUS1");
    sig_part(&s, 0x7f00, test_pub(&A), x, QU_SIGNATURE_MAX - QU_HEAD - QU_SIG_RECORD);
    m = s.n;
    EQ(qu_key_sign(A.open, TEXT, TEXT_N, s.b, &m), QU_SIGN_ROOM);
    /* public keys: parts of a wrong length, two keys, nothing, too long; two that don't fit */
    for (i = 0; i < 2; i++) {
        struct qu_span wrong = i ? A.mldsa : A.slhdsa;
        wrong.n--;
        start(&k, "QUK1");
        qu_i_put(k.b + QU_HEAD, (uint32_t)(QU_KEY_RECORD + wrong.n), 4);
        k.n += 4;
        key_part(&k, i ? QU_KIND_MLDSA87 : QU_KIND_SLHDSA, wrong);
        qu_i_put(k.b + 4, (uint32_t)k.n, 4);
        pub_n = pem("QUPDATE PUBLIC KEY", k.b, k.n, pub);
        EQ(qu_keys_make(pub, pub_n, NULL, 0, keys, &n), QU_SIGN_FORMAT);
        EQ(qu_keys_make(A.pub, a_n, pub, pub_n, keys, &n), QU_SIGN_FORMAT);
        EQ(n, 0);
        EQ(qu_public_add(pub, i ? "slh-dsa-sha2-128s" : "ml-dsa-87", x, 1), QU_SIGN_FORMAT);
    }
    EQ(qu_keys_make(A.pub, a_n, B.pub, strlen(B.pub), keys, &n), 0);
    EQ(qu_keys_make(pub, pem("QUPDATE PUBLIC KEY", keys, n, pub), NULL, 0, keys, &n),
       QU_SIGN_FORMAT);
    EQ(qu_keys_make("", 0, NULL, 0, keys, &n), QU_SIGN_FORMAT);
    EQ(qu_keys_make(NULL, 0, NULL, 0, keys, &n), QU_SIGN_FORMAT);
    EQ(qu_keys_make(A.pub, QU_KEY_FILE_MAX + 1, NULL, 0, keys, &n), QU_SIGN_FORMAT);
    EQ(qu_keys_make(A.pub, a_n - 10, NULL, 0, keys, &n), QU_SIGN_FORMAT); /* no END */
    for (i = 0; i < 2; i++) {
        const struct qu_span large = {x + i, 9000};
        x[1 + i] = 1; /* (not the same part in both) */
        start(&k, "QUK1");
        qu_i_put(k.b + QU_HEAD, (uint32_t)(QU_KEY_RECORD + large.n), 4);
        k.n += 4;
        key_part(&k, 0x7f00, large);
        qu_i_put(k.b + 4, (uint32_t)k.n, 4);
        pem("QUPDATE PUBLIC KEY", k.b, k.n, i ? big : pub);
    }
    EQ(qu_keys_make(pub, strlen(pub), NULL, 0, keys, &n), 0);
    EQ(qu_keys_make(pub, strlen(pub), big, strlen(big), keys, &n), QU_SIGN_ROOM);
    EQ(qu_to_sign(pub, strlen(pub), "slh-dsa-sha2-128s", 0, x, 1, raw, &n), QU_SIGN_KIND);
}

#ifdef QU_TEST_NOMEM
extern int qu_test_nomem;
/* x() with its n-th allocation failing, for every n: it fails and says why, or it got round it */
#define EACH_NOMEM(least, x)                    \
    do {                                        \
        int n_, r_;                             \
        for (n_ = 1; n_ < 100000; n_++) {       \
            qu_test_nomem = n_;                 \
            r_ = (x);                           \
            if (qu_test_nomem > 0)              \
                break;                          \
            CHECK(!r_ || r_ == QU_SIGN_FAILED); \
        }                                       \
        qu_test_nomem = 0;                      \
        EQ(r_, 0);                              \
        CHECK(n_ > least);                      \
    } while (0)

static int sign_again(void)
{
    static unsigned char sig[QU_SIGNATURE_MAX];
    size_t n = 0;
    const int r = qu_key_sign(A.open, TEXT, TEXT_N, sig, &n);
    CHECK(!r == !!n);
    return r;
}

static int open_again(const char *secret, size_t n)
{
    struct qu_key *k;
    const int r = qu_key_open(secret, n, PASS, strlen(PASS), &k);
    CHECK(!r == (k != NULL));
    qu_key_close(k);
    return r;
}

static int add_again(const char *spki, size_t n)
{
    static char pub[QU_KEY_FILE_MAX];
    *pub = 0;
    return qu_public_add(pub, "ml-dsa-87", spki, n);
}

static void test_no_memory_signing(const char *secret, size_t secret_n)
{
    static unsigned char out[QU_SIGNATURE_MAX];
    static char a[QU_KEY_FILE_MAX], b[QU_KEY_FILE_MAX];
    const struct bytes s = signature(&A, ALL);
    struct qu_records r;
    const size_t a_n = strlen(A.pub);
    size_t n;
    int i;
    EQ(qu_i_read_signature(s.b, s.n, &r), 0);
    EACH_NOMEM(12, open_again(secret, secret_n));
    EACH_NOMEM(20, sign_again());
    {
        static const unsigned char head[] = {0x30, 0x82, 0x0a, 0x32, 0x30, 0x0b, 0x06, 0x09,
                                             0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
                                             0x13, 0x03, 0x82, 0x0a, 0x21, 0x00};
        unsigned char spki[sizeof head + QU_MLDSA87_PUB];
        memcpy(spki, head, sizeof head);
        memcpy(spki + sizeof head, A.mldsa.p, QU_MLDSA87_PUB);
        n = pem("PUBLIC KEY", spki, sizeof spki, a);
        EACH_NOMEM(1, add_again(a, n));
    }
    /* (SLH-DSA and the files take none) */
    EACH_NOMEM(2,
               (n = sizeof out, qu_to_sign(A.pub, a_n, qu_kind_name(0), 1, TEXT, TEXT_N, out, &n)));
    EACH_NOMEM(8, (n = 0, qu_attach(A.pub, a_n, qu_kind_name(0), r.r[0].data.p, r.r[0].data.n, TEXT,
                                    TEXT_N, out, &n)));
    /* (600000 rounds each time: only the first ones, and what is made has to open) */
    for (i = 1; i < 4; i++) {
        int e;
        struct qu_key *k;
        qu_test_nomem = i;
        e = qu_key_new(NULL, PASS, strlen(PASS), a, b);
        qu_test_nomem = 0;
        CHECK(e == QU_SIGN_FAILED || !e);
        if (!e) {
            EQ(qu_key_open(a, strlen(a), PASS, strlen(PASS), &k), 0);
            qu_key_close(k);
        }
    }
}
#endif

/* The n-th allocation fails, for every n: that is never "bad", and never "good" by accident */
#ifdef QU_TEST_OPENSSL
#include <openssl/crypto.h>
#include <openssl/err.h>
static int ossl_nomem;
static void *ossl_malloc(size_t n, const char *file, int line)
{
    (void)file, (void)line;
    return ossl_nomem > 0 && --ossl_nomem == 0 ? NULL : malloc(n);
}
static void *ossl_realloc(void *p, size_t n, const char *file, int line)
{
    (void)file, (void)line;
    return ossl_nomem > 0 && --ossl_nomem == 0 ? NULL : realloc(p, n);
}
static void ossl_free(void *p, const char *file, int line)
{
    (void)file, (void)line;
    free(p);
}

/* OpenSSL can do without some of what it asks for. The caller's errors and marks stay. */
static void test_openssl(void)
{
    const struct bytes k = trust(&A, &B), good = signature(&B, ALL);
    int n, r, w, silent = 0;
    for (n = 1; n < 100000; n++) {
        ERR_clear_error();
        ERR_raise(ERR_LIB_USER, 1);
        ERR_set_mark();
        ERR_raise(ERR_LIB_USER, 2);
        ossl_nomem = n;
        r = check_n(TEXT, TEXT_N, &good, &k, &w);
        CHECK(r == QU_GOOD || ossl_nomem == 0);
        silent += r != QU_GOOD && r != QU_CANNOT_CHECK;
        if (ossl_nomem > 0)
            break;
        ossl_nomem = n;
        r = check_n("else", 4, &good, &k, &w);
        CHECK(r == QU_BAD || r == QU_CANNOT_CHECK);
        ossl_nomem = 0;
        EQ(ERR_GET_REASON(ERR_peek_last_error()), 2);
        ERR_pop_to_mark();
        EQ(ERR_GET_REASON(ERR_get_error()), 1);
        EQ(ERR_get_error(), 0);
    }
    ossl_nomem = 0;
    ERR_clear_error();
    ERR_raise(ERR_LIB_USER, ERR_R_MALLOC_FAILURE); /* the caller's own trouble is none of ours */
    EQ(check_n("else", 4, &good, &k, &w), QU_BAD);
    EQ(ERR_GET_REASON(ERR_get_error()), ERR_R_MALLOC_FAILURE);
    { /* the download is right: what goes wrong is no proof against it */
        static const char data[] = "the download";
        struct qu_release rel = {"app", "1", "x", sizeof data, {0}};
        char text[QU_RELEASE_TEXT_MAX];
        struct bytes f;
        int bad = 0, m;
        CHECK(!qu_i_sha256(data, sizeof data, rel.sha256));
        EQ(m = qu_release_text(&rel, text, sizeof text), strlen(text));
        f = release(text, (size_t)m);
        for (m = 1; m < 100000; m++) {
            ossl_nomem = m;
            r = qu_release_check_data(f.b, f.n, k.b, k.n, &rel, data, sizeof data, &w);
            CHECK(r == QU_GOOD || (ossl_nomem == 0 && w == -1 && !rel.size));
            bad += r != QU_GOOD && r != QU_CANNOT_CHECK;
            if (ossl_nomem > 0)
                break;
        }
        ossl_nomem = 0;
        CHECK(m > 10 && bad <= 1);
    }
    EQ(check_n("else", 4, &good, &k, &w), QU_BAD);
    EQ(silent, 0);
    printf("no memory in OpenSSL: %d allocations, each failed once, %d read as bad\n", n - 1,
           silent);
}
#endif

static void test_no_memory(void)
{
    qu_i_nomem = 0;
    CHECK(!qu_mldsa_alloc(SIZE_MAX) && qu_i_nomem);
#ifdef QU_TEST_NOMEM
    const struct bytes k = trust(&A, &B), s = signature(&B, ALL);
    int n, r = -1, w;
    for (n = 1; n < 100000; n++) {
        qu_test_nomem = n;
        r = check_n(TEXT, TEXT_N, &s, &k, &w);
        if (qu_test_nomem > 0)
            break;
        EQ(r, QU_CANNOT_CHECK);
    }
    qu_test_nomem = 0;
    EQ(r, QU_GOOD);
#ifndef QU_TEST_OPENSSL
    qu_test_nomem = 1;
    CHECK(!qu_hash_new() && qu_test_nomem == 0);
#endif
    CHECK(n > (MLDSA ? 8 : 0)); /* (SLH-DSA takes none) */
    printf("no memory: %d allocations, each failed once\n", n - 1);
#endif
}

/* test.h: each address in a copy of its own, for the memory checker */
static void test_sig_url(void)
{
    static const char *const no[] = {"",
                                     "a",
                                     "?://x/",
                                     "#://x/a",
                                     "://",
                                     "https://h",
                                     "https://h/",
                                     "https://h?t=/a",
                                     "x?y://z/a",
                                     "https://h/a/",
                                     "https://h/a/?t=1"},
                             *const good[][2] = {{"https://h/a", "https://h/a.sig"},
                                                 {"https://h/a?t=1/", "https://h/a.sig?t=1/"},
                                                 {"https://h:1/b/a#c", "https://h:1/b/a.sig#c"}};
    char out[64];
    size_t i, cap;
    for (i = 0; i < sizeof no / sizeof *no; i++) {
        char *url = exact(no[i], strlen(no[i]) + 1);
        CHECK(sig_url(out, sizeof out, url) == -1);
        free(url);
    }
    for (i = 0; i < sizeof good / sizeof *good; i++)
        for (cap = 0; cap <= strlen(good[i][1]) + 1; cap++) { /* the last one just fits */
            char *room = malloc(cap + 1);
            const int fits = cap > strlen(good[i][1]);
            room[cap] = 'x';
            EQ(sig_url(room, cap, good[i][0]), fits ? 0 : -1);
            EQ(room[cap], 'x');
            CHECK(!fits || !strcmp(room, good[i][1]));
            free(room);
        }
}

static void test_version(void)
{
    char text[32];
    snprintf(text, sizeof text, "%d.%d.%d", QU_VERSION_MAJOR, QU_VERSION_MINOR, QU_VERSION_PATCH);
    CHECK(!strcmp(text, QU_VERSION));
    CHECK(!strcmp(qu_version(), QU_VERSION));
}

static char scratch[2][1000]; /* names of files, this program's own */
static void put_file(int i, const void *b, size_t n)
{
    FILE *f = fopen(scratch[i], "wb");
    CHECK(f && fwrite(b, 1, n, f) == n);
    if (f)
        fclose(f);
}

/* The same as files: what is handed out is open at its beginning, and only if it is good */
static void test_files(void)
{
    static unsigned char data[200000], sig[QU_RELEASE_MAX + 1], back[sizeof data + 2];
    static const size_t sizes[] = {1, 65535, 65536, 65537, 131072, sizeof data - 1};
    const struct bytes k = trust(&A, &B), other = trust(&B, NULL);
    size_t i, sig_n = 0;
    FILE *f;
    for (i = 0; i < sizeof data; i++)
        data[i] = (unsigned char)(i * 7 + (i >> 9));
    for (i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        const size_t n = sizes[i];
        struct qu_release r = {.product = "app", .version = "1.2", .platform = "linux", .size = n};
        char text[QU_RELEASE_TEXT_MAX];
        struct bytes s;
        CHECK(!qu_i_sha256(data, n, r.sha256));
        s = release(text, (size_t)qu_release_text(&r, text, sizeof text));
        put_file(0, data, n);
        put_file(1, s.b, s.n);
#define OPEN(keys, max) qu_release_open(scratch[0], scratch[1], (keys).b, (keys).n, max, &r, &f)
#define REFUSED(want, keys, max)              \
    do {                                      \
        r.size = 1;                           \
        f = stdout;                           \
        EQ(OPEN(keys, max), want);            \
        CHECK(!f && !r.size && !r.sha256[0]); \
    } while (0)
        EQ(OPEN(k, n), QU_GOOD);
        CHECK(f && r.size == n);
        if (f) {
            EQ(fread(back, 1, sizeof back, f), n);
            CHECK(!memcmp(back, data, n));
            fclose(f);
        }
        REFUSED(QU_TOO_LARGE, k, n - 1);
        put_file(0, data, n + 1);
        REFUSED(QU_BAD, k, INT64_MAX);
        REFUSED(QU_TOO_LARGE, k, UINT64_MAX);
        put_file(0, data, n - 1);
        REFUSED(QU_BAD, k, n);
        data[n - 1] ^= 1;
        put_file(0, data, n);
        data[n - 1] ^= 1;
        REFUSED(QU_BAD, k, n);
        put_file(0, data, n);
#ifdef QU_TEST_NOMEM /* each allocation fails once: nothing is handed out, and the file isn't \
                        blamed */
        int at, got = -1;
        for (at = 1; at < 100000; at++) {
            r.size = 1;
            f = stdout;
            qu_test_nomem = at;
            got = qu_release_open(scratch[0], scratch[1], k.b, k.n, n, &r, &f);
            if (qu_test_nomem > 0)
                break;
            EQ(got, QU_CANNOT_CHECK);
            CHECK(!f && !r.size);
        }
        qu_test_nomem = 0;
        EQ(got, QU_GOOD);
        CHECK(f && at > (MLDSA ? 8 : 1)); /* (SLH-DSA takes none) */
        if (f)
            fclose(f);
#endif
        r.version = "1.3";
        REFUSED(QU_OTHER_RELEASE, k, n);
        r.version = "1.2";
        REFUSED(QU_UNKNOWN_KEY, other, n);
        memset(sig, 0, sizeof sig);
        memcpy(sig, s.b, s.n);
        sig_n = s.n;
        put_file(1, sig, QU_RELEASE_MAX); /* (zeros behind it don't count) */
        EQ(OPEN(k, n), QU_GOOD);
        if (f)
            fclose(f);
        put_file(1, sig, QU_RELEASE_MAX + 1);
        REFUSED(QU_TOO_LARGE, k, n);
        put_file(1, sig, sig_n - 1);
        REFUSED(QU_BAD, k, n);
        put_file(1, sig, 0);
        REFUSED(QU_BAD, k, n);
        remove(scratch[1]);
        REFUSED(QU_CANNOT_READ, k, n);
        r.size = 1;
        f = stdout;
        EQ(qu_release_open(scratch[0], ".", k.b, k.n, n, &r, &f), QU_CANNOT_READ);
        CHECK(!f && !r.size);
        put_file(1, sig, sig_n);
        remove(scratch[0]);
        REFUSED(QU_CANNOT_READ, k, n);
        memcpy(scratch[0], ".", 2); /* a folder: some systems open it, none reads it */
        REFUSED(QU_CANNOT_READ, k, n);
        memcpy(scratch[0], scratch[1], sizeof scratch[0]);
        scratch[0][strlen(scratch[0]) - 1] = '0';
    }
    remove(scratch[1]);
    CHECK(!strcmp(qu_result_text(QU_CANNOT_READ), "a file can't be read"));
    CHECK(!strcmp(qu_result_text(QU_TOO_LARGE), "too large"));
}

#ifndef _WIN32
#ifdef __linux__ /* the library finds this one first */
static int no_getrandom;
ssize_t getrandom(void *out, size_t n, unsigned flags)
{
    if (!no_getrandom)
        return syscall(SYS_getrandom, out, n, flags);
    errno = ENOSYS;
    return -1;
}
#endif

/* No file can be opened either, so there are no random numbers: no signature. Opening takes none */
static void test_no_random(void)
{
    static unsigned char sig[QU_SIGNATURE_MAX];
    struct rlimit was, none;
    struct qu_key *k;
    size_t n = 0;
    int r, opened;
    EQ(getrlimit(RLIMIT_NOFILE, &was), 0);
    none = was;
    none.rlim_cur = 0;
    EQ(setrlimit(RLIMIT_NOFILE, &none), 0);
#ifdef __linux__
    no_getrandom = 1;
#endif
    opened = qu_key_open(A.secret, strlen(A.secret), PASS, strlen(PASS), &k);
    r = qu_key_sign(A.open, TEXT, TEXT_N, sig, &n);
#ifdef __linux__
    no_getrandom = 0;
#endif
    EQ(setrlimit(RLIMIT_NOFILE, &was), 0);
    EQ(opened, 0);
    qu_key_close(k);
    EQ(r, QU_SIGN_FAILED);
    CHECK(!n);
}
#endif

int main(int argc, char **argv)
{
    if (argc < 1 || snprintf(scratch[0], sizeof scratch[0], "%s.0", argv[0]) >= 1000 ||
        snprintf(scratch[1], sizeof scratch[1], "%s.1", argv[0]) >= 1000)
        return 2;
    static char secret[QU_KEY_FILE_MAX];
    size_t secret_n;
#ifdef QU_TEST_OPENSSL
    if (!CRYPTO_set_mem_functions(ossl_malloc, ossl_realloc, ossl_free))
        return 2;
#endif
    make(&A, 1);
    make(&B, 2);
    make(&C, 3);
    test_good();
    test_required();
    test_bad_part();
    test_change_over();
    test_keys();
    test_limits();
    test_cut_and_flipped();
    test_rotation();
    test_release();
    test_files();
    test_nothing();
    test_sig_url();
    test_version();
    test_signing();
    test_texts();
    test_secret(secret, &secret_n);
    test_sign_limits();
#ifndef _WIN32
    test_no_random();
#endif
#ifdef QU_TEST_NOMEM
    test_no_memory_signing(secret, secret_n);
#endif
    test_no_memory();
#ifdef QU_TEST_OPENSSL
    test_openssl();
#endif
    qu_key_close(A.open);
    qu_key_close(B.open);
    qu_key_close(C.open);
    return done();
}
