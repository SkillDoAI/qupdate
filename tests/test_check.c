/* test_check.c - what is good and, above all, what isn't. Built once for every QU_REQUIRE, once as
 * the library of a later year (QU_TEST_KIND), and with each crypto library.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "../src/blob.h"
#include "../src/crypto.h"
#include "../src/crypto_small.h"
#include "qupdate_sign.h"
#include "test.h"

#include <mbedtls/base64.h>

#if defined QU_REQUIRE_P256_ONLY
enum { P256 = 1, MLDSA = 0 };
#elif defined QU_REQUIRE_MLDSA65_ONLY
enum { P256 = 0, MLDSA = 1 };
#else
enum { P256 = 1, MLDSA = 1 };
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
    struct qu_span p256, mldsa;
    unsigned char blob[QU_KEYS_MAX];
    size_t blob_n;
    unsigned char test[32]; /* the part of the made-up kind */
};
static struct key A, B, C;

struct bytes {
    unsigned char b[40000];
    size_t n;
};

static void make(struct key *k, int seed)
{
    struct qu_keys p;
    EQ(qu_key_new(NULL, PASS, strlen(PASS), k->secret, k->pub), 0);
    EQ(qu_key_open(k->secret, strlen(k->secret), PASS, strlen(PASS), &k->open), 0);
    EQ(qu_keys_make(k->pub, strlen(k->pub), NULL, 0, k->blob, &k->blob_n), 0);
    EQ(qu_read_keys(k->blob, k->blob_n, &p), 0);
    EQ(p.key[0].n, 2);
    k->p256 = p.key[0].r[0].data;
    k->mldsa = p.key[0].r[1].data;
    memset(k->test, seed, sizeof k->test);
}

/* ---- blobs by hand ---- */

static void start(struct bytes *s, const char *magic)
{
    memcpy(s->b, magic, 4);
    s->n = QU_HEAD;
    qu_put(s->b + 4, QU_HEAD, 4);
}

static void sig_part(struct bytes *s, unsigned kind, struct qu_span pub, const void *raw, size_t n)
{
    qu_put(s->b + s->n, kind, 2);
    CHECK(!qu_part_id(kind, pub, s->b + s->n + 2));
    qu_put(s->b + s->n + 10, (uint32_t)n, 4);
    memcpy(s->b + s->n + 14, raw, n);
    s->n += 14 + n;
    qu_put(s->b + 4, (uint32_t)s->n, 4);
}

static void key_part(struct bytes *k, unsigned kind, struct qu_span pub)
{
    qu_put(k->b + k->n, kind, 2);
    qu_put(k->b + k->n + 2, (uint32_t)pub.n, 4);
    memcpy(k->b + k->n + 6, pub.p, pub.n);
    k->n += 6 + pub.n;
}

static struct qu_span test_pub(const struct key *k)
{
    const struct qu_span s = {k->test, sizeof k->test};
    return s;
}

enum { PART_P256 = 1, PART_MLDSA = 2, PART_TEST = 4, ALL = 7 };

static void key_add(struct bytes *k, const struct key *from, int parts)
{
    const size_t at = k->n;
    k->n += 4;
    if (parts & PART_P256)
        key_part(k, QU_KIND_P256, from->p256);
    if (parts & PART_MLDSA)
        key_part(k, QU_KIND_MLDSA65, from->mldsa);
    if (parts & PART_TEST)
        key_part(k, QU_KIND_TEST, test_pub(from));
    qu_put(k->b + at, (uint32_t)(k->n - at - 4), 4);
    qu_put(k->b + 4, (uint32_t)k->n, 4);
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
    CHECK(!qu_c_sha256(text, n, both + 32));
    CHECK(!qu_c_sha256(both, 64, out));
}

static void sign_parts(struct bytes *s, const struct key *k, const void *text, size_t n, int parts)
{
    static unsigned char sig[QU_SIGNATURE_MAX];
    unsigned char raw[32];
    struct qu_records r;
    size_t sig_n = 0;
    EQ(qu_key_sign(k->open, text, n, sig, &sig_n), 0);
    EQ(qu_read_signature(sig, sig_n, &r), 0);
    if (parts & PART_P256)
        sig_part(s, QU_KIND_P256, k->p256, r.r[0].data.p, r.r[0].data.n);
    if (parts & PART_MLDSA)
        sig_part(s, QU_KIND_MLDSA65, k->mldsa, r.r[1].data.p, r.r[1].data.n);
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
    s.b[s.n - 1] ^= 1; /* (the test kind's, or the end of ML-DSA's) */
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
        const int need = (P256 ? PART_P256 : 0) | (MLDSA ? PART_MLDSA : 0) | (LATER ? PART_TEST : 0);
        s = signature(&A, parts);
        EQ(check(&s, &k), (parts & need) == need ? QU_GOOD : QU_CANNOT_CHECK);
    }
    /* a part of each key, both ways round: no key has signed all of it */
    start(&s, "QUS1");
    sign_parts(&s, &A, TEXT, TEXT_N, PART_P256);
    sign_parts(&s, &B, TEXT, TEXT_N, PART_MLDSA | PART_TEST);
    EQ(check(&s, &k), P256 && MLDSA ? QU_CANNOT_CHECK : LATER && P256 ? QU_CANNOT_CHECK : QU_GOOD);
    start(&s, "QUS1");
    sign_parts(&s, &B, TEXT, TEXT_N, PART_P256);
    sign_parts(&s, &A, TEXT, TEXT_N, PART_MLDSA | PART_TEST);
    EQ(check(&s, &k), P256 && MLDSA ? QU_CANNOT_CHECK : LATER && P256 ? QU_CANNOT_CHECK : QU_GOOD);
    /* the same with the other key's signature under this key's name */
    if (P256 && MLDSA) {
        struct bytes b = signature(&B, ALL);
        struct qu_records r;
        s = signature(&A, PART_P256 | PART_TEST);
        EQ(qu_read_signature(b.b, b.n, &r), 0);
        sig_part(&s, QU_KIND_MLDSA65, A.mldsa, r.r[1].data.p, r.r[1].data.n);
        EQ(check(&s, &k), QU_BAD);
        s = signature(&A, PART_MLDSA | PART_TEST);
        sig_part(&s, QU_KIND_P256, A.p256, r.r[0].data.p, r.r[0].data.n);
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
    EQ(qu_read_signature(good.b, good.n, &r), 0);
    EQ(qu_read_signature(other.b, other.n, &o), 0);
    for (i = 0; i < 3; i++) {
        const int counts = i == 0 ? P256 : i == 1 ? MLDSA : LATER;
        const struct qu_span pub = i == 0 ? A.p256 : i == 1 ? A.mldsa : test_pub(&A);
        for (how = 0; how < 6; how++) {
            struct bytes s;
            unsigned char raw[4000] = {0};
            size_t n = r.r[i].data.n;
            int j;
            memcpy(raw, r.r[i].data.p, n);
            switch (how) {
            case 0: raw[n / 2] ^= 1; break;
            case 1: raw[n - 1] ^= 1; break;
            case 2: n--; break;
            case 3: n++; break;
            case 4: n = 1; break;
            default: n = o.r[i].data.n; memcpy(raw, o.r[i].data.p, n);
            }
            start(&s, "QUS1");
            for (j = 0; j < 3; j++) {
                const struct qu_span p = j == 0 ? A.p256 : j == 1 ? A.mldsa : test_pub(&A);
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
    key_add(&k, &A, PART_P256 | PART_MLDSA);
    s = signature(&A, ALL);
    EQ(check(&s, &k), LATER ? QU_CANNOT_CHECK : QU_GOOD);
    /* the new one never takes the old kind alone, though the key is trusted and has the new part */
    k = trust(&A, NULL);
    s = signature(&A, PART_P256 | PART_MLDSA);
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
    key_part(&k, QU_KIND_P256, A.p256);
    key_part(&k, QU_KIND_MLDSA65, A.mldsa);
    key_part(&k, 900, junk_pub);
    key_part(&k, QU_KIND_TEST, test_pub(&A));
    qu_put(k.b + QU_HEAD, (uint32_t)(k.n - QU_HEAD - 4), 4);
    qu_put(k.b + 4, (uint32_t)k.n, 4);
    s = signature(&A, ALL);
    EQ(check(&s, &k), QU_GOOD);
    /* signed by the old key and by one with the new kind: each library finds its own */
    start(&k, "QUK1");
    key_add(&k, &A, PART_P256 | PART_MLDSA);
    start(&s, "QUS1");
    sign_parts(&s, &A, TEXT, TEXT_N, PART_P256 | PART_MLDSA);
    sign_parts(&s, &B, TEXT, TEXT_N, ALL);
    EQ(check(&s, &k), LATER ? QU_CANNOT_CHECK : QU_GOOD);
    k = trust(&B, NULL);
    EQ(check(&s, &k), QU_GOOD);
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
    CHECK(memcmp(ids[0] + 16, none, 16)); /* all of the hash, not a part that can be made to match */
    {
        struct bytes z = signature(&A, ALL);
        struct qu_records r;
        EQ(qu_read_signature(z.b, z.n, &r), 0);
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
        const int need = (P256 ? PART_P256 : 0) | (MLDSA ? PART_MLDSA : 0) | (LATER ? PART_TEST : 0);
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
        const int need = (P256 ? PART_P256 : 0) | (MLDSA ? PART_MLDSA : 0) | (LATER ? PART_TEST : 0);
        start(&k, "QUK1");
        key_add(&k, &A, parts);
        key_add(&k, &B, ALL);
        EQ(qu_keys_ids(k.b, k.n, again), 2);
        start(&k, "QUK1");
        key_add(&k, &A, ALL);
        key_add(&k, &B, parts);
        EQ(qu_keys_ids(k.b, k.n, again), (parts & need) == need ? 2 : -1);
    }
    EQ(strcmp(qu_required(), !P256 ? "ml-dsa-65" : !MLDSA ? "p-256" : "p-256+ml-dsa-65"), 0);
    /* a P-256 key that is no point on the curve, and one in the short form */
    if (P256) {
        k = trust(&A, NULL);
        k.b[QU_HEAD + 4 + 6 + 40] ^= 1;
        s = signature(&A, ALL);
        CHECK(!qu_part_id(QU_KIND_P256, (struct qu_span) {k.b + QU_HEAD + 10, 65}, s.b + QU_HEAD + 2));
        EQ(check(&s, &k), QU_CANNOT_CHECK);
    }
    /* a part of a key that is too short, under its own right id */
    for (parts = 0; parts < 2; parts++) {
        struct qu_span p256 = A.p256, mldsa = A.mldsa;
        struct bytes z;
        if (parts)
            mldsa.n--;
        else
            p256.n = 33;
        start(&k, "QUK1");
        k.n += 4;
        key_part(&k, QU_KIND_P256, p256);
        key_part(&k, QU_KIND_MLDSA65, mldsa);
        key_part(&k, QU_KIND_TEST, test_pub(&A));
        qu_put(k.b + QU_HEAD, (uint32_t)(k.n - QU_HEAD - 4), 4);
        qu_put(k.b + 4, (uint32_t)k.n, 4);
        s = signature(&A, ALL);
        start(&z, "QUS1");
        {
            struct qu_records r;
            unsigned char raw[32];
            EQ(qu_read_signature(s.b, s.n, &r), 0);
            sig_part(&z, QU_KIND_P256, p256, r.r[0].data.p, r.r[0].data.n);
            sig_part(&z, QU_KIND_MLDSA65, mldsa, r.r[1].data.p, r.r[1].data.n);
            raw_test(&A, TEXT, TEXT_N, raw);
            sig_part(&z, QU_KIND_TEST, test_pub(&A), raw, 32);
        }
        EQ(check(&z, &k), (parts ? MLDSA : P256) ? QU_CANNOT_CHECK : QU_GOOD);
    }
    /* parts out of order, or twice */
    start(&k, "QUK1");
    k.n += 4;
    key_part(&k, QU_KIND_MLDSA65, A.mldsa);
    key_part(&k, QU_KIND_P256, A.p256);
    qu_put(k.b + QU_HEAD, (uint32_t)(k.n - QU_HEAD - 4), 4);
    qu_put(k.b + 4, (uint32_t)k.n, 4);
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
    sign_parts(&s, &A, TEXT, TEXT_N, P256 ? PART_P256 : PART_MLDSA);
    EQ(check(&s, &k), QU_BAD);
    s = signature(&A, ALL);
    for (i = 3; i < QU_RECORDS_MAX; i++)
        sig_part(&s, 1000 + (unsigned)i, A.p256, "x", 1);
    EQ(check(&s, &k), QU_GOOD);
    sig_part(&s, 2000, A.p256, "x", 1);
    EQ(check(&s, &k), QU_BAD);
    /* the longest signature, and one byte more */
    s = signature(&A, ALL);
    {
        static unsigned char fill[QU_SIGNATURE_MAX];
        const size_t room = QU_SIGNATURE_MAX - s.n - 14;
        struct bytes t = s;
        sig_part(&t, 3000, A.p256, fill, room);
        EQ(t.n, QU_SIGNATURE_MAX);
        EQ(check(&t, &k), QU_GOOD);
        t = s;
        sig_part(&t, 3000, A.p256, fill, room + 1);
        EQ(check(&t, &k), QU_BAD);
    }
    /* lengths that would wrap */
    for (i = 0; i < 4; i++) {
        s = signature(&A, ALL);
        qu_put(s.b + (i & 1 ? 4 : QU_HEAD + 10), i & 2 ? 0xffffffff : 0x80000000, 4);
        EQ(check(&s, &k), QU_BAD);
    }
    (void)out;
}

static void test_cut_and_flipped(void)
{
    const struct bytes k = trust(&A, &B), s = signature(&A, PART_P256 | PART_MLDSA);
    const struct bytes full = signature(&A, ALL);
    size_t i;
    int good = 0;
    for (i = 0; i < full.n; i++) {
        struct bytes t = full;
        t.n = i;
        good += check(&t, &k) == QU_GOOD;
        qu_put(t.b + 4, (uint32_t)i, 4); /* a length that agrees */
        if (i >= QU_HEAD && i < QU_HEAD + 14 + 60)
            good += check(&t, &k) == QU_GOOD;
    }
    EQ(good, 0);
    for (i = 0; i < k.n; i += 7) {
        struct bytes t = k;
        t.n = i;
        EQ(check(&full, &t), QU_CANNOT_CHECK);
    }
    if (P256 && MLDSA && !LATER) /* no bit in it can change */
        for (i = 0; i < s.n; i += i < 200 ? 1 : 13) {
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
    memset(r, 0, sizeof *r);
    r->product = product;
    r->version = version;
    r->platform = platform;
    res = qu_release_check(p, f->n, k.b, k.n, r, &w);
    EQ(w, res == QU_GOOD ? 0 : -1);
    if (res)
        EQ(r->size, 0);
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
    int n;
    CHECK(!qu_c_sha256(data, sizeof data, r.sha256));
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
        static const char *const odd[][2] = {
            {"size 13", "size 013"}, {"size 13", "size 0"}, {"size 13", "size -13"},
            {"size 13", "size 13 "}, {"size 13", "size "}, {"size 13", "size 18446744073709551629"},
            {"size 13", "Size 13"}, {"signed-release 1", "signed-release 2"},
            {"product app", "product  app"}, {"sha256 ", "sha256 0"}, {"sha256 ", "sha512 "}};
        for (i = 0; i < sizeof odd / sizeof *odd; i++) {
            char t[QU_RELEASE_TEXT_MAX + 64];
            const char *at;
            text[n] = 0;
            at = strstr(text, odd[i][0]);
            CHECK(at != NULL);
            snprintf(t, sizeof t, "%.*s%s%s", (int)(at - text), text, odd[i][1],
                     at + strlen(odd[i][0]));
            f = release(t, strlen(t));
            CHECK(release_check(&f, "app", "1.2", "linux", &r) != QU_GOOD);
        }
    }
    /* fields */
    memset(longest, 'x', sizeof longest);
    longest[QU_FIELD_MAX] = 0;
    r = (struct qu_release) {longest, longest, longest, UINT64_MAX, {0}};
    CHECK(qu_release_text(&r, text, sizeof text) > 0);
    longest[QU_FIELD_MAX] = 'x';
    longest[QU_FIELD_MAX + 1] = 0;
    EQ(qu_release_text(&r, text, sizeof text), -1);
    r = (struct qu_release) {"a", "b", "c\x7f", 1, {0}};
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
        CHECK(!qu_c_sha256(data, sizeof data, y) && !memcmp(x, y, 32));
    }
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
    /* a second signature leaves the first as it is */
    n = 0;
    EQ(qu_key_sign(A.open, TEXT, TEXT_N, sig, &n), 0);
    memcpy(old, sig, n);
    m = n;
    EQ(qu_key_sign(A.open, TEXT, TEXT_N, sig, &m), QU_SIGN_TWICE);
    CHECK(m == n && !memcmp(old, sig, n));
    EQ(qu_key_sign(B.open, TEXT, TEXT_N, sig, &m), 0);
    CHECK(m > n && !memcmp(old + QU_HEAD, sig + QU_HEAD, n - QU_HEAD));
    EQ(qu_read_signature(sig, m, &r), 0);
    EQ(r.n, 4);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, B.blob, B.blob_n, &w), QU_GOOD);
    EQ(w, 0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, C.blob, C.blob_n, &w), QU_UNKNOWN_KEY);
    EQ(qu_verify_all("x", 1, sig, m, B.blob, B.blob_n, &w), QU_BAD);
    EQ(qu_keys_make(A.pub, strlen(A.pub), B.pub, strlen(B.pub), keys, &keys_n), 0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, keys, keys_n, &w), QU_GOOD);
    EQ(qu_keys_make(A.pub, strlen(A.pub), A.pub, strlen(A.pub), keys, &keys_n), QU_SIGN_TWICE);
    /* both keys signed: the next one counts, as for qu_check */
    EQ(qu_keys_make(A.pub, strlen(A.pub), B.pub, strlen(B.pub), keys, &keys_n), 0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, keys, keys_n, &w), QU_GOOD);
    EQ(w, 1);
    { /* zero bytes behind a public key; a P-256 key off the curve */
        static unsigned char long_key[QU_KEYS_MAX];
        static const unsigned char head[] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48,
                                             0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48,
                                             0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};
        unsigned char spki[sizeof head + QU_P256_PUB];
        for (i = 0; i < 2; i++) {
            size_t len = (size_t)sprintf(bad, "-----BEGIN QUPDATE PUBLIC KEY-----\n"), b64;
            memcpy(long_key, A.blob, A.blob_n);
            EQ(mbedtls_base64_encode((unsigned char *)bad + len, sizeof bad - len, &b64, long_key,
                                     A.blob_n + 3 * i), 0);
            strcpy(bad + len + b64, "\n-----END QUPDATE PUBLIC KEY-----\n");
            EQ(qu_keys_make(bad, strlen(bad), NULL, 0, keys, &keys_n), i ? QU_SIGN_FORMAT : 0);
        }
        memcpy(spki, head, sizeof head);
        memcpy(spki + sizeof head, A.p256.p, QU_P256_PUB);
        *bad = 0;
        EQ(qu_public_add(bad, "p-256", spki, sizeof spki), 0);
        spki[sizeof spki - 1] ^= 1;
        *bad = 0;
        EQ(qu_public_add(bad, "p-256", spki, sizeof spki), QU_SIGN_FORMAT);
    }
    /* one kind only: verify wants all that the key has, and no more */
    EQ(qu_key_new("ml-dsa-65", PASS, strlen(PASS), secret, pub), 0);
    EQ(qu_key_open(secret, strlen(secret), PASS, strlen(PASS), &k), 0);
    n = 0;
    EQ(qu_key_sign(k, TEXT, TEXT_N, sig, &n), 0);
    qu_key_close(k);
    EQ(qu_keys_make(pub, strlen(pub), NULL, 0, keys, &keys_n), 0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, n, keys, keys_n, &w), QU_GOOD);
#if !defined QU_TEST_KIND
    EQ(qu_check(TEXT, TEXT_N, sig, n, keys, keys_n, &w), P256 ? QU_CANNOT_CHECK : QU_GOOD);
#endif
    EQ(qu_verify_all(TEXT, TEXT_N, sig, n, A.blob, A.blob_n, &w), QU_CANNOT_CHECK);
    /* signatures from elsewhere are checked before they go in */
    n = 0;
    EQ(qu_key_sign(B.open, TEXT, TEXT_N, old, &n), 0);
    EQ(qu_read_signature(old, n, &r), 0);
    m = 0;
    EQ(qu_attach(A.pub, strlen(A.pub), "p-256", r.r[0].data.p, r.r[0].data.n, TEXT, TEXT_N, sig, &m),
       QU_SIGN_UNFIT);
    EQ(qu_attach(B.pub, strlen(B.pub), "p-256", r.r[0].data.p, r.r[0].data.n, "x", 1, sig, &m),
       QU_SIGN_UNFIT);
    EQ(qu_attach(B.pub, strlen(B.pub), "ml-dsa-65", r.r[0].data.p, r.r[0].data.n, TEXT, TEXT_N, sig,
                 &m), QU_SIGN_UNFIT);
    EQ(qu_attach(B.pub, strlen(B.pub), "rot13", r.r[0].data.p, r.r[0].data.n, TEXT, TEXT_N, sig, &m),
       QU_SIGN_KIND);
    EQ(m, 0);
    EQ(qu_attach(B.pub, strlen(B.pub), "ml-dsa-65", r.r[1].data.p, r.r[1].data.n, TEXT, TEXT_N, sig,
                 &m), 0);
    EQ(qu_attach(B.pub, strlen(B.pub), "p-256", r.r[0].data.p, r.r[0].data.n, TEXT, TEXT_N, sig, &m),
       0);
    EQ(qu_verify_all(TEXT, TEXT_N, sig, m, B.blob, B.blob_n, &w), QU_GOOD);
    n = sizeof raw;
    EQ(qu_to_sign(B.pub, strlen(B.pub), "ml-dsa-65", 1, TEXT, TEXT_N, raw, &n), 0);
    EQ(n, 64);
    n = 31;
    EQ(qu_to_sign(B.pub, strlen(B.pub), "p-256", 1, TEXT, TEXT_N, raw, &n), QU_SIGN_ROOM);
}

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
    EQ(check_n("else", 4, &good, &k, &w), QU_BAD);
    CHECK(silent <= 1); /* 3.5.10: BUF_MEM_grow() in ossl_ecdsa_verify() raises no error */
    printf("no memory in OpenSSL: %d allocations, each failed once, %d read as bad\n", n - 1, silent);
}
#endif

static void test_no_memory(void)
{
#ifdef QU_TEST_NOMEM
    extern int qu_test_nomem;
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
    CHECK(n > (MLDSA ? 5 : 1));
    printf("no memory: %d allocations, each failed once\n", n - 1);
#endif
}

int main(void)
{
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
    test_signing();
    test_no_memory();
#ifdef QU_TEST_OPENSSL
    test_openssl();
#endif
    qu_key_close(A.open);
    qu_key_close(B.open);
    qu_key_close(C.open);
    return done();
}
