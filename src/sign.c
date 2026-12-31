/* sign.c - qupdate_sign.h, with mbedTLS and mldsa-native
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef _GNU_SOURCE /* O_CLOEXEC and others, also with -std=c11 */
#define _GNU_SOURCE
#endif
#include "qupdate_sign.h"

#include "blob.h"
#include "crypto.h"
#include "crypto_small.h"

#include <mbedtls/base64.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/gcm.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/sha512.h>
#ifndef QU_MBEDTLS_CONFIG_H
#error "MBEDTLS_CONFIG_FILE is somebody else's"
#endif
#include <stdio.h>

#ifdef _WIN32
#include <windows.h>
/* after windows.h */
#include <bcrypt.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/random.h>
#endif
#endif

#define ROUNDS 600000
#define ROUNDS_MAX 10000000
/* rounds, salt, nonce, length of the public part */
#define SECRET_HEAD (QU_HEAD + 4 + 16 + 12 + 4)
#define TAG 16
#define PARTS 2
#define PART 48 /* the longest secret */
#define SEED 32 /* ML-DSA */

static const unsigned KINDS[PARTS] = {QU_KIND_MLDSA65, QU_KIND_P384};
static const size_t SECRET_N[PARTS] = {SEED, PART};
static const char SECRET[] = "QUPDATE SECRET KEY", PUBLIC[] = "QUPDATE PUBLIC KEY";

struct qu_key {
    unsigned char pub[QU_KEYS_MAX]; /* trusted keys with this one key */
    size_t pub_n;
    unsigned char part[PARTS][PART];
};

#ifdef QU_TEST_NOMEM /* tests only: how often 32 bytes were wiped (an AES key), and all \
                        the secrets */
int qu_test_wiped[2];
#define wipe(p, n)                                                           \
    (qu_test_wiped[0] += (n) == 32, qu_test_wiped[1] += (n) == PARTS * PART, \
     mbedtls_platform_zeroize(p, n))
#else
#define wipe mbedtls_platform_zeroize
#endif

int qu_i_random(uint8_t *out, size_t n)
{
#ifdef _WIN32
    return BCryptGenRandom(NULL, out, (ULONG)n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) ? -1 : 0;
#else
    int fd;
#ifdef __linux__ /* waits until a machine that has just started has collected enough */
    while (n) {
        const ssize_t r = getrandom(out, n, 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break; /* a kernel before 3.17 */
        out += r;
        n -= (size_t)r;
    }
    if (!n)
        return 0;
#endif
    fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    while (n) {
        const ssize_t r = read(fd, out, n);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        out += r;
        n -= (size_t)r;
    }
    close(fd);
    return n ? -1 : 0;
#endif
}

static int rng(void *p, unsigned char *out, size_t n)
{
    const int r = qu_i_random(out, n);
    (void)p;
    if (r)
        qu_i_nomem = 1; /* wanting too: what was being checked isn't at fault */
    return r;
}

const char *qu_sign_error_text(int e)
{
    switch (e) {
    case 0:
        return "done";
    case QU_SIGN_FAILED:
        return "it failed (memory, random numbers or a self-check)";
    case QU_SIGN_FORMAT:
        return "not a file of this kind, or damaged";
    case QU_SIGN_PASS:
        return "wrong pass phrase, or a damaged file; or a new one that is too short or too plain";
    case QU_SIGN_ROOM:
        return "too large, or too little room for it";
    case QU_SIGN_TWICE:
        return "this key, or a part of it, is there already or has signed it already";
    case QU_SIGN_KIND:
        return "no such kind of signature, or the key has no such part";
    case QU_SIGN_UNFIT:
        return "the signature isn't this key's over this content";
    default:
        return "unknown error";
    }
}

const char *qu_kind_name(int i)
{
    return i >= 0 && i < PARTS ? qu_i_kind_of(KINDS[i])->name : NULL;
}

static int index_of(const char *name)
{
    int i;
    for (i = 0; i < PARTS; i++)
        if (name && !strcmp(name, qu_kind_name(i)))
            return i;
    return -1;
}

/* "p-384+ml-dsa-65" as bits, or all of them for NULL; 0 if one is unknown or there twice */
static unsigned parts_named(const char *names)
{
    unsigned all = 0;
    if (!names)
        return (1u << PARTS) - 1;
    for (;; names++) {
        const size_t n = strcspn(names, "+");
        int i = 0;
        while (i < PARTS && (strlen(qu_kind_name(i)) != n || memcmp(qu_kind_name(i), names, n)))
            i++;
        if (i == PARTS || all >> i & 1)
            return 0;
        all |= 1u << i;
        names += n;
        if (!*names)
            return all;
    }
}

/* ---- text files: -----BEGIN name-----, base64, -----END name----- ---- */

static int to_text(const char *name, const unsigned char *data, size_t n, char *out)
{
    size_t at, used;
    int r = snprintf(out, QU_KEY_FILE_MAX, "-----BEGIN %s-----\n", name);
    if (r < 0)
        return QU_SIGN_FAILED;
    at = (size_t)r;
    while (n) {
        const size_t line = n < 48 ? n : 48;
        if (QU_KEY_FILE_MAX - at < 160 ||
            mbedtls_base64_encode((unsigned char *)out + at, QU_KEY_FILE_MAX - at, &used, data,
                                  line))
            return QU_SIGN_ROOM;
        at += used;
        out[at++] = '\n';
        data += line;
        n -= line;
    }
    r = snprintf(out + at, QU_KEY_FILE_MAX - at, "-----END %s-----\n", name);
    return r < 0 ? QU_SIGN_FAILED : (size_t)r >= QU_KEY_FILE_MAX - at ? QU_SIGN_ROOM : 0;
}

/* Text before and after is passed over, and so is white space: files get pasted around */
static const char *seek(const char *s, const char *end, const char *what)
{
    const size_t n = strlen(what);
    for (; s && (size_t)(end - s) >= n; s++)
        if (!memcmp(s, what, n))
            return s;
    return NULL;
}

static int from_text(const char *name, const char *text, size_t n, unsigned char *out, size_t cap,
                     size_t *out_n)
{
    char mark[64], *b64;
    const char *from, *to;
    size_t k = 0;
    int r;
    if (!text || n > QU_KEY_FILE_MAX)
        return QU_SIGN_FORMAT;
    snprintf(mark, sizeof mark, "-----BEGIN %s-----", name);
    from = seek(text, text + n, mark);
    if (!from)
        return QU_SIGN_FORMAT;
    from += strlen(mark);
    snprintf(mark, sizeof mark, "-----END %s-----", name);
    to = seek(from, text + n, mark);
    if (!to)
        return QU_SIGN_FORMAT;
    b64 = qu_i_calloc(1, (size_t)(to - from) + 1);
    if (!b64)
        return QU_SIGN_FAILED;
    for (; from < to; from++)
        if (!*from || !strchr(" \t\r\n", *from)) /* (strchr finds a 0 too) */
            b64[k++] = *from;
    r = !k || mbedtls_base64_decode(out, cap, out_n, (const unsigned char *)b64, k);
    qu_i_free(b64);
    return r ? QU_SIGN_FORMAT : 0;
}

/* ---- public keys: trusted keys with one key in them ---- */

static const struct qu_record *part_of(const struct qu_records *key, unsigned kind)
{
    int i;
    for (i = 0; i < key->n; i++)
        if (key->r[i].kind == kind && key->r[i].data.n == qu_i_kind_of(kind)->pub)
            return &key->r[i];
    return NULL;
}

/* 0 if it is a point on the curve */
static int p384_is_public(const unsigned char *pub)
{
    mbedtls_ecp_group g;
    mbedtls_ecp_point q;
    int r;
    qu_i_nomem = 0;
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point_init(&q);
    r = mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP384R1) ? QU_SIGN_FAILED
        : mbedtls_ecp_point_read_binary(&g, &q, pub, QU_P384_PUB) ||
                mbedtls_ecp_check_pubkey(&g, &q)
            ? QU_SIGN_FORMAT
            : 0;
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&g);
    return r && qu_i_nomem ? QU_SIGN_FAILED : r;
}

static int one_key(const char *text, size_t n, unsigned char blob[QU_KEYS_MAX], size_t *blob_n,
                   struct qu_keys *k)
{
    const struct qu_record *part;
    int i;
    const int r = from_text(PUBLIC, text, n, blob, QU_KEYS_MAX, blob_n);
    if (r)
        return r;
    /* (zero bytes after it would be harmless here, but not in the middle of two keys) */
    if (qu_i_read_keys(blob, *blob_n, k) || k->n != 1 || qu_i_get(blob + 4, 4) != *blob_n)
        return QU_SIGN_FORMAT;
    for (i = 0; i < k->key[0].n; i++) {
        const struct qu_kind *kind = qu_i_kind_of(k->key[0].r[i].kind);
        if (kind && k->key[0].r[i].data.n != kind->pub)
            return QU_SIGN_FORMAT;
    }
    part = part_of(&k->key[0], QU_KIND_P384);
    return part ? p384_is_public(part->data.p) : 0;
}

/* Adds a part to a blob with one key, or starts one; parts come in the order of their kinds */
static int add_part(unsigned char blob[QU_KEYS_MAX], size_t *n, unsigned kind,
                    const unsigned char *data, size_t data_n)
{
    size_t at = *n ? *n : QU_HEAD + 4;
    if (at + QU_KEY_RECORD + data_n > QU_KEYS_MAX)
        return QU_SIGN_ROOM;
    qu_i_put(blob + at, kind, 2);
    qu_i_put(blob + at + 2, (uint32_t)data_n, 4);
    memcpy(blob + at + QU_KEY_RECORD, data, data_n);
    *n = at + QU_KEY_RECORD + data_n;
    memcpy(blob, "QUK1", 4);
    qu_i_put(blob + 4, (uint32_t)*n, 4);
    qu_i_put(blob + QU_HEAD, (uint32_t)(*n - QU_HEAD - 4), 4);
    return 0;
}

/* ---- the arithmetic ---- */

static int p384_public(const unsigned char secret[PART], unsigned char pub[QU_P384_PUB])
{
    mbedtls_ecp_group g;
    mbedtls_ecp_point q;
    mbedtls_mpi d;
    size_t n;
    int r;
    mbedtls_ecp_group_init(&g);
    mbedtls_ecp_point_init(&q);
    mbedtls_mpi_init(&d);
    r = mbedtls_ecp_group_load(&g, MBEDTLS_ECP_DP_SECP384R1) ||
        mbedtls_mpi_read_binary(&d, secret, PART) || mbedtls_ecp_check_privkey(&g, &d) ||
        mbedtls_ecp_mul(&g, &q, &d, &g.G, rng, NULL) ||
        mbedtls_ecp_point_write_binary(&g, &q, MBEDTLS_ECP_PF_UNCOMPRESSED, &n, pub, QU_P384_PUB);
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&q);
    mbedtls_ecp_group_free(&g);
    return r ? -1 : 0;
}

static int p384_sign(const unsigned char secret[PART], const void *content, size_t content_n,
                     unsigned char *sig, size_t *n)
{
    unsigned char sha384[48];
    mbedtls_ecdsa_context c;
    int r;
    mbedtls_ecdsa_init(&c);
    r = mbedtls_sha512(content, content_n, sha384, 1) ||
        mbedtls_ecp_group_load(&c.MBEDTLS_PRIVATE(grp), MBEDTLS_ECP_DP_SECP384R1) ||
        mbedtls_mpi_read_binary(&c.MBEDTLS_PRIVATE(d), secret, PART) ||
        mbedtls_ecdsa_write_signature(&c, MBEDTLS_MD_SHA384, sha384, sizeof sha384, sig,
                                      QU_P384_SIG_MAX, n, rng, NULL);
    mbedtls_ecdsa_free(&c);
    return r ? -1 : 0;
}

static int mldsa_public(const unsigned char seed[SEED], unsigned char *pub)
{
    unsigned char *sk = qu_mldsa_alloc(QU_MLDSA65_SECRET);
    int r = -1;
    if (sk) {
        r = qu_mldsa_keypair_internal(pub, sk, seed);
        wipe(sk, QU_MLDSA65_SECRET);
    }
    qu_mldsa_free(sk);
    return r ? -1 : 0;
}

static int mldsa_sign(const unsigned char seed[SEED], const void *content, size_t n,
                      unsigned char sig[QU_MLDSA65_SIG])
{
    unsigned char *sk = qu_mldsa_alloc(QU_MLDSA65_SECRET + QU_MLDSA65_PUB);
    int r = -1;
    if (sk) {
        r = qu_mldsa_keypair_internal(sk + QU_MLDSA65_SECRET, sk, seed) ||
            qu_mldsa_signature(sig, content, n, NULL, 0, sk);
        wipe(sk, QU_MLDSA65_SECRET);
    }
    qu_mldsa_free(sk);
    return r ? -1 : 0;
}

/* The public part from the secret one */
static int public_part(int i, const unsigned char secret[PART], unsigned char *pub)
{
    return i == 0 ? mldsa_public(secret, pub) : p384_public(secret, pub);
}

/* ---- secret keys ----
 * "QUP1", length, rounds, salt, nonce, length of the public part, the public part (trusted keys
 * with this one key), then the secret of each of its parts, and the tag. AES-256-GCM;
 * the key is PBKDF2-HMAC-SHA256 of the pass phrase; all that stands before the secrets is authentic
 * too.
 */
static int secret_cipher(int mode, const char *pass, size_t pass_n, const unsigned char *blob,
                         size_t head_n, const unsigned char *in, size_t n, unsigned char *out,
                         unsigned char tag[TAG])
{
    unsigned char key[32];
    mbedtls_gcm_context g;
    int r;
    mbedtls_gcm_init(&g);
    r = mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, (const unsigned char *)pass, pass_n,
                                      blob + 12, 16, qu_i_get(blob + 8, 4), 32, key) ||
        mbedtls_gcm_setkey(&g, MBEDTLS_CIPHER_ID_AES, key, 256);
    if (!r)
        r = mode == MBEDTLS_GCM_ENCRYPT
                ? mbedtls_gcm_crypt_and_tag(&g, mode, n, blob + 28, 12, blob, head_n, in, out, TAG,
                                            tag)
                : mbedtls_gcm_auth_decrypt(&g, n, blob + 28, 12, blob, head_n, tag, TAG, in, out);
    mbedtls_gcm_free(&g);
    wipe(key, sizeof key);
    return r;
}

int qu_key_new(const char *only, const char *pass, size_t pass_n, char secret[QU_KEY_FILE_MAX],
               char pub[QU_KEY_FILE_MAX])
{
    unsigned char seen[256] = {0};
    unsigned char blob[SECRET_HEAD + QU_KEYS_MAX], parts[PARTS * PART],
        *keys = blob + SECRET_HEAD, *part = qu_i_calloc(1, QU_MLDSA65_PUB);
    const unsigned wanted = parts_named(only);
    size_t n = 0, m = 0, total;
    size_t c;
    int i, differ = 0, r = QU_SIGN_FAILED;
    if (!part)
        return r;
    for (c = 0; c < pass_n; c++)
        seen[(unsigned char)pass[c]] = 1;
    for (c = 0; c < sizeof seen; c++)
        differ += seen[c];
    if (pass_n < QU_PASS_MIN || differ < QU_PASS_DIFFER || !wanted) {
        qu_i_free(part);
        return wanted ? QU_SIGN_PASS : QU_SIGN_KIND;
    }
    for (i = 0; i < PARTS; i++) {
        int tries = 0;
        if (!(wanted >> i & 1))
            continue;
        do /* a P-384 number out of range: 1 in 2^194 */
            if (qu_i_random(parts + m, SECRET_N[i]) || ++tries > 8)
                goto done;
        while (public_part(i, parts + m, part));
        if (add_part(keys, &n, KINDS[i], part, qu_i_kind_of(KINDS[i])->pub))
            goto done;
        m += SECRET_N[i];
    }
    if ((r = to_text(PUBLIC, keys, n, pub)))
        goto done;
    total = SECRET_HEAD + n + m + TAG;
    if (total > sizeof blob) {
        r = QU_SIGN_ROOM;
        goto done;
    }
    memcpy(blob, "QUP1", 4);
    qu_i_put(blob + 4, (uint32_t)total, 4);
    qu_i_put(blob + 8, ROUNDS, 4);
    qu_i_put(blob + 40, (uint32_t)n, 4);
    r = qu_i_random(blob + 12, 16 + 12) ||
                secret_cipher(MBEDTLS_GCM_ENCRYPT, pass, pass_n, blob, SECRET_HEAD + n, parts, m,
                              keys + n, keys + n + m)
            ? QU_SIGN_FAILED
            : to_text(SECRET, blob, total, secret);
done:
    wipe(parts, sizeof parts);
    qu_i_free(part);
    return r;
}

/* A secret key, all but the secret: 0 if everything that can be told without the pass phrase fits.
 * blob has room for SECRET_HEAD + QU_KEYS_MAX; keys points into it, to the public part. */
static int secret_read(const char *secret, size_t n, unsigned char *blob, size_t *blob_n,
                       struct qu_keys *keys)
{
    size_t pub_n, secrets = 0;
    uint32_t rounds;
    int i, parts = 0;
    const int r = from_text(SECRET, secret, n, blob, SECRET_HEAD + QU_KEYS_MAX, blob_n);
    if (r)
        return r;
    if (*blob_n < SECRET_HEAD + TAG || memcmp(blob, "QUP1", 4) || qu_i_get(blob + 4, 4) != *blob_n)
        return QU_SIGN_FORMAT;
    rounds = qu_i_get(blob + 8, 4);
    pub_n = qu_i_get(blob + 40, 4);
    if (!rounds || rounds > ROUNDS_MAX || pub_n > *blob_n - SECRET_HEAD - TAG ||
        qu_i_read_keys(blob + SECRET_HEAD, pub_n, keys) || keys->n != 1)
        return QU_SIGN_FORMAT;
    for (i = 0; i < keys->key[0].n; i++)
        if (!qu_i_kind_of(keys->key[0].r[i].kind))
            return QU_SIGN_KIND;
    for (i = 0; i < PARTS; i++)
        if (part_of(&keys->key[0], KINDS[i])) {
            parts++;
            secrets += SECRET_N[i];
        }
    return parts != keys->key[0].n || *blob_n - SECRET_HEAD - TAG - pub_n != secrets
               ? QU_SIGN_FORMAT
               : 0;
}

int qu_i_key_shape(const char *secret, size_t n)
{
    unsigned char *blob = qu_i_calloc(1, SECRET_HEAD + QU_KEYS_MAX);
    struct qu_keys keys;
    size_t blob_n;
    const int r = blob ? secret_read(secret, n, blob, &blob_n, &keys) : QU_SIGN_FAILED;
    qu_i_free(blob);
    return r;
}

int qu_key_open(const char *secret, size_t n, const char *pass, size_t pass_n, struct qu_key **key)
{
    unsigned char *blob = qu_i_calloc(1, SECRET_HEAD + QU_KEYS_MAX), *part = NULL,
                  parts[PARTS * PART];
    struct qu_key *k = qu_i_calloc(1, sizeof *k);
    struct qu_keys keys;
    size_t blob_n, pub_n, at = 0;
    int i, r = QU_SIGN_FAILED;
    *key = NULL;
    if (!blob || !k || !(part = qu_i_calloc(1, QU_MLDSA65_PUB)))
        goto done;
    if ((r = secret_read(secret, n, blob, &blob_n, &keys)))
        goto done;
    pub_n = qu_i_get(blob + 40, 4); /* (blob holds it and TAG: it fits into k->pub) */
    memcpy(k->pub, blob + SECRET_HEAD, pub_n);
    k->pub_n = pub_n;
    r = secret_cipher(MBEDTLS_GCM_DECRYPT, pass, pass_n, blob, SECRET_HEAD + pub_n,
                      blob + SECRET_HEAD + pub_n, blob_n - SECRET_HEAD - TAG - pub_n, parts,
                      blob + blob_n - TAG);
    if (r) {
        r = r == MBEDTLS_ERR_GCM_AUTH_FAILED ? QU_SIGN_PASS : QU_SIGN_FAILED;
        goto done;
    }
    r = QU_SIGN_FORMAT;
    for (i = 0; i < PARTS; i++) {
        const struct qu_record *p = part_of(&keys.key[0], KINDS[i]);
        if (!p)
            continue;
        qu_i_nomem = 0;
        if (public_part(i, parts + at, part) || memcmp(part, p->data.p, p->data.n)) {
            r = qu_i_nomem ? QU_SIGN_FAILED : r;
            goto done;
        }
        memcpy(k->part[i], parts + at, SECRET_N[i]);
        at += SECRET_N[i];
    }
    *key = k;
    k = NULL;
    r = 0;
done:
    wipe(parts, sizeof parts);
    qu_key_close(k);
    qu_i_free(part);
    qu_i_free(blob);
    return r;
}

void qu_key_close(struct qu_key *key)
{
    if (key)
        wipe(key, sizeof *key);
    qu_i_free(key);
}

int qu_key_public(const struct qu_key *key, char pub[QU_KEY_FILE_MAX])
{
    return to_text(PUBLIC, key->pub, key->pub_n, pub);
}

/* ---- signing ---- */

/* Checks the raw signature with the part and puts it behind what is in sig */
static int add_signature(const struct qu_record *part, const void *raw, size_t raw_n,
                         const void *content, size_t content_n, unsigned char sig[QU_SIGNATURE_MAX],
                         size_t *sig_n)
{
    const struct qu_kind *kind = qu_i_kind_of(part->kind);
    struct qu_records have;
    unsigned char id[QU_ID_BYTES];
    size_t at = *sig_n;
    int i, r;
    if (raw_n < kind->sig_min || raw_n > kind->sig_max)
        return QU_SIGN_UNFIT;
    r = kind->check(part->data.p, content, content_n, raw, raw_n);
    if (r != 1 || qu_i_part_id(part->kind, part->data, id))
        return r ? QU_SIGN_FAILED : QU_SIGN_UNFIT;
    if (at) {
        if (at > QU_SIGNATURE_MAX || qu_i_read_signature(sig, at, &have))
            return QU_SIGN_FORMAT;
        at = qu_i_get(sig + 4, 4); /* without the zero bytes after it */
        for (i = 0; i < have.n; i++)
            if (have.r[i].kind == part->kind && !memcmp(have.r[i].id, id, QU_ID_BYTES))
                return QU_SIGN_TWICE;
        if (have.n == QU_RECORDS_MAX)
            return QU_SIGN_ROOM;
    } else {
        at = QU_HEAD;
    }
    if (QU_SIGNATURE_MAX - at < QU_SIG_RECORD + raw_n)
        return QU_SIGN_ROOM;
    memcpy(sig, "QUS1", 4);
    qu_i_put(sig + at, part->kind, 2);
    memcpy(sig + at + 2, id, QU_ID_BYTES);
    qu_i_put(sig + at + 10, (uint32_t)raw_n, 4);
    memcpy(sig + at + QU_SIG_RECORD, raw, raw_n);
    *sig_n = at + QU_SIG_RECORD + raw_n;
    qu_i_put(sig + 4, (uint32_t)*sig_n, 4);
    return 0;
}

int qu_key_sign(const struct qu_key *key, const void *content, size_t content_n,
                unsigned char sig[QU_SIGNATURE_MAX], size_t *sig_n)
{
    unsigned char raw[QU_MLDSA65_SIG], *work;
    struct qu_keys k;
    size_t n = *sig_n;
    int i, r = QU_SIGN_FAILED;
    if (content_n > QU_CONTENT_MAX || n > QU_SIGNATURE_MAX)
        return QU_SIGN_ROOM;
    /* All parts or nothing */
    work = qu_i_calloc(1, QU_SIGNATURE_MAX);
    if (!work || qu_i_read_keys(key->pub, key->pub_n, &k))
        goto done;
    memcpy(work, sig, n);
    for (i = 0; i < PARTS; i++) {
        const struct qu_record *part = part_of(&k.key[0], KINDS[i]);
        size_t raw_n = QU_MLDSA65_SIG;
        if (!part)
            continue;
        if (i == 0 ? mldsa_sign(key->part[i], content, content_n, raw)
                   : p384_sign(key->part[i], content, content_n, raw, &raw_n)) {
            r = QU_SIGN_FAILED;
            goto done;
        }
        if ((r = add_signature(part, raw, raw_n, content, content_n, work, &n)))
            goto done;
    }
    if (!r) {
        memcpy(sig, work, n);
        *sig_n = n;
    }
done:
    qu_i_free(work);
    return r;
}

/* ---- signatures made elsewhere ---- */

static int public_part_of(const char *pub, size_t pub_n, const char *kind,
                          unsigned char blob[QU_KEYS_MAX], struct qu_keys *k,
                          const struct qu_record **part)
{
    const int i = index_of(kind);
    size_t n;
    int r;
    if (i < 0)
        return QU_SIGN_KIND;
    if ((r = one_key(pub, pub_n, blob, &n, k)))
        return r;
    *part = part_of(&k->key[0], KINDS[i]);
    return *part ? 0 : QU_SIGN_KIND;
}

int qu_to_sign(const char *pub, size_t pub_n, const char *kind, int digest, const void *content,
               size_t content_n, unsigned char *out, size_t *out_n)
{
    unsigned char blob[QU_KEYS_MAX];
    struct qu_keys k;
    const struct qu_record *part;
    size_t need;
    int r = public_part_of(pub, pub_n, kind, blob, &k, &part);
    if (r)
        return r;
    need = !digest ? content_n : part->kind == QU_KIND_P384 ? 48 : 64;
    if (content_n > QU_CONTENT_MAX || *out_n < need)
        return QU_SIGN_ROOM;
    *out_n = need;
    if (!digest) {
        if (content_n)
            memcpy(out, content, content_n);
        return 0;
    }
    r = part->kind == QU_KIND_P384 ? mbedtls_sha512(content, content_n, out, 1)
                                   : qu_mldsa_mu(out, part->data.p, content, content_n);
    return r ? QU_SIGN_FAILED : 0;
}

int qu_attach(const char *pub, size_t pub_n, const char *kind, const void *raw, size_t raw_n,
              const void *content, size_t content_n, unsigned char sig[QU_SIGNATURE_MAX],
              size_t *sig_n)
{
    unsigned char blob[QU_KEYS_MAX];
    struct qu_keys k;
    const struct qu_record *part;
    const int r = public_part_of(pub, pub_n, kind, blob, &k, &part);
    if (r)
        return r;
    if (content_n > QU_CONTENT_MAX)
        return QU_SIGN_ROOM;
    return add_signature(part, raw, raw_n, content, content_n, sig, sig_n);
}

int qu_public_add(char pub[QU_KEY_FILE_MAX], const char *kind, const void *spki, size_t spki_n)
{
    /* What stands before the key itself in DER, always the same */
    static const unsigned char P384[] = {0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86,
                                         0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
                                         0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00};
    static const unsigned char MLDSA65[] = {0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09,
                                            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
                                            0x12, 0x03, 0x82, 0x07, 0xa1, 0x00};
    const int i = index_of(kind);
    const unsigned char *head = i ? P384 : MLDSA65, *der = spki, *data;
    const size_t head_n = i ? sizeof P384 : sizeof MLDSA65;
    unsigned char blob[QU_KEYS_MAX] = {0}, old[QU_KEYS_MAX], raw[4096];
    struct qu_keys k;
    size_t n = 0, old_n = 0;
    int j, r;
    if (i < 0)
        return QU_SIGN_KIND;
    r = from_text("PUBLIC KEY", spki, spki_n, raw, sizeof raw, &n);
    if (r == QU_SIGN_FAILED)
        return r;
    if (!r) { /* (otherwise it is DER, or nothing we know) */
        der = raw;
        spki_n = n;
    }
    if (spki_n != head_n + qu_i_kind_of(KINDS[i])->pub || memcmp(der, head, head_n))
        return QU_SIGN_FORMAT;
    data = der + head_n;
    if (KINDS[i] == QU_KIND_P384 && (r = p384_is_public(data)))
        return r;
    n = 0;
    k.n = 0;
    if (*pub && (r = one_key(pub, strlen(pub), old, &old_n, &k)))
        return r;
    for (j = 0; k.n && j < k.key[0].n; j++)
        if (!qu_i_kind_of(k.key[0].r[j].kind)) /* of a later version: it would be lost */
            return QU_SIGN_KIND;
    for (j = 0; j < PARTS; j++) {
        const struct qu_record *part = k.n ? part_of(&k.key[0], KINDS[j]) : NULL;
        if (part && j == i)
            return QU_SIGN_TWICE;
        if (j == i)
            r = add_part(blob, &n, KINDS[i], data, qu_i_kind_of(KINDS[i])->pub);
        else
            r = part ? add_part(blob, &n, KINDS[j], part->data.p, part->data.n) : 0;
        if (r)
            return r;
    }
    return to_text(PUBLIC, blob, n, pub);
}

/* ---- trusted keys ---- */

static int keys_make(const char *use, size_t use_n, const char *next, size_t next_n,
                     unsigned char keys[QU_KEYS_MAX], size_t *keys_n)
{
    unsigned char second[QU_KEYS_MAX];
    struct qu_keys a, b;
    size_t n;
    int i, j, r = one_key(use, use_n, keys, keys_n, &a);
    if (r || !next)
        return r;
    if ((r = one_key(next, next_n, second, &n, &b)))
        return r;
    /* A part in both would make them one key, half of the time */
    for (i = 0; i < a.key[0].n; i++)
        for (j = 0; j < b.key[0].n; j++)
            if (a.key[0].r[i].data.n == b.key[0].r[j].data.n &&
                !memcmp(a.key[0].r[i].data.p, b.key[0].r[j].data.p, a.key[0].r[i].data.n))
                return QU_SIGN_TWICE;
    if (*keys_n + n - QU_HEAD > QU_KEYS_MAX)
        return QU_SIGN_ROOM;
    memcpy(keys + *keys_n, second + QU_HEAD, n - QU_HEAD);
    *keys_n += n - QU_HEAD;
    qu_i_put(keys + 4, (uint32_t)*keys_n, 4);
    return 0;
}

int qu_keys_make(const char *use, size_t use_n, const char *next, size_t next_n,
                 unsigned char keys[QU_KEYS_MAX], size_t *keys_n)
{
    const int r = keys_make(use, use_n, next, next_n, keys, keys_n);
    if (r) /* no list with half of what was asked for */
        *keys_n = 0;
    return r;
}

int qu_verify_all(const void *content, size_t content_n, const void *sig, size_t sig_n,
                  const void *keys, size_t keys_n, int *which)
{
    struct qu_keys k;
    int i, j, best = QU_CANNOT_CHECK, good = -1;
    if (which)
        *which = -1;
    if (qu_i_read_keys(keys, keys_n, &k))
        return best;
    for (j = 0; j < k.n; j++) {
        unsigned char one[QU_KEYS_MAX];
        unsigned required = 0;
        const size_t n = QU_HEAD + 4 + k.body[j].n;
        for (i = 0; i < k.key[j].n; i++) {
            const struct qu_kind *kind = qu_i_kind_of(k.key[j].r[i].kind);
            if (!kind)
                return QU_CANNOT_CHECK;
            required |= kind->bit;
        }
        memcpy(one, "QUK1", 4);
        qu_i_put(one + 4, (uint32_t)n, 4);
        qu_i_put(one + QU_HEAD, (uint32_t)k.body[j].n, 4);
        memcpy(one + QU_HEAD + 4, k.body[j].p, k.body[j].n);
        i = qu_i_check_kinds(required, content, content_n, sig, sig_n, one, n, NULL);
        if (i == QU_GOOD)
            good = j;
        if (!j || i == QU_BAD || best == QU_UNKNOWN_KEY)
            best = i;
    }
    if (good < 0)
        return best;
    if (which)
        *which = good;
    return QU_GOOD;
}
