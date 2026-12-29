/* crypto_openssl.c - crypto.h with OpenSSL: 3.5 or later, or 3.0 to check p-256 alone, without the
 * tool
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "crypto.h"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>

#include <stdlib.h>

#if defined QU_NEED_MLDSA65 && OPENSSL_VERSION_NUMBER < 0x30500000L
#error \
    "ML-DSA-65 needs OpenSSL 3.5 or later (or QU_CRYPTO=small, or both QU_REQUIRE=p-256 and QU_BUILD_TOOL=OFF)"
#endif

/* No error is left in OpenSSL's queue, where a caller's TLS code would trip over it, and those that
 * were there before stay */
int qu_i_sha256(const void *data, size_t n, unsigned char out[32])
{
    int r;
    ERR_set_mark();
    r = EVP_Digest(data, n, out, NULL, EVP_sha256(), NULL);
    ERR_pop_to_mark();
    return r == 1 ? 0 : -1;
}

/* Whether OpenSSL ran into trouble of its own since the mark: no memory, no such algorithm.
 * Some versions keep one such case to themselves, and before 3.3 only the last error can be seen:
 * then it reads as a bad signature, never as a good one. */
static int in_trouble(void)
{
    int fatal = 0;
#if OPENSSL_VERSION_NUMBER >= 0x30300000L
    for (; ERR_count_to_mark() > 0; ERR_pop())
#endif
        fatal |= ERR_FATAL_ERROR(ERR_peek_last_error()) != 0;
    return fatal;
}

static int verify(const char *type, const char *group, const unsigned char *pub, size_t pub_n,
                  const EVP_MD *md, const void *data, size_t n, const unsigned char *sig,
                  size_t sig_n)
{
    OSSL_PARAM p[3], *q = p;
    EVP_PKEY_CTX *kc = NULL;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *mc = NULL;
    EVP_PKEY_CTX *raw = NULL;
    int r = -1;
    ERR_set_mark();
    if (group)
        *q++ = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, (char *)group, 0);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)pub, pub_n);
    *q = OSSL_PARAM_construct_end();
    kc = EVP_PKEY_CTX_new_from_name(NULL, type, NULL);
    if (!kc || EVP_PKEY_fromdata_init(kc) != 1 ||
        EVP_PKEY_fromdata(kc, &key, EVP_PKEY_PUBLIC_KEY, p) != 1)
        goto done; /* a trusted key that is no key: it can't be checked */
    if (md) {      /* data is the hash */
        raw = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
        if (raw && EVP_PKEY_verify_init(raw) == 1 && EVP_PKEY_CTX_set_signature_md(raw, md) == 1)
            r = EVP_PKEY_verify(raw, sig, sig_n, data, n) == 1;
    } else {
        mc = EVP_MD_CTX_new();
        if (mc && EVP_DigestVerifyInit(mc, NULL, NULL, NULL, key) == 1)
            r = EVP_DigestVerify(mc, sig, sig_n, data, n) == 1;
    }
    if (!r && in_trouble())
        r = -1;
done:
    EVP_MD_CTX_free(mc);
    EVP_PKEY_CTX_free(raw);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(kc);
    ERR_pop_to_mark();
    return r;
}

int qu_i_p256(const unsigned char *pub, const unsigned char sha256[32], const unsigned char *sig,
              size_t sig_n)
{
    return verify("EC", "prime256v1", pub, QU_P256_PUB, EVP_sha256(), sha256, 32, sig, sig_n);
}

#ifdef QU_NEED_MLDSA65
int qu_i_mldsa65(const unsigned char *pub, const void *content, size_t n,
                 const unsigned char sig[QU_MLDSA65_SIG])
{
    return verify("ML-DSA-65", NULL, pub, QU_MLDSA65_PUB, NULL, content, n, sig, QU_MLDSA65_SIG);
}
#endif

struct qu_hash {
    EVP_MD_CTX *c;
    int failed; /* anywhere: then there is no hash at the end */
};

struct qu_hash *qu_hash_new(void)
{
    struct qu_hash *h = calloc(1, sizeof *h);
    if (!h)
        return NULL;
    ERR_set_mark();
    h->c = EVP_MD_CTX_new();
    h->failed = !h->c || EVP_DigestInit_ex(h->c, EVP_sha256(), NULL) != 1;
    ERR_pop_to_mark();
    return h;
}

void qu_hash_add(struct qu_hash *h, const void *data, size_t n)
{
    if (!h || h->failed)
        return;
    ERR_set_mark();
    h->failed = EVP_DigestUpdate(h->c, data, n) != 1;
    ERR_pop_to_mark();
}

int qu_hash_end(struct qu_hash *h, unsigned char sha256[32])
{
    int failed;
    if (!h)
        return -1;
    failed = h->failed;
    ERR_set_mark();
    if (!failed)
        failed = EVP_DigestFinal_ex(h->c, sha256, NULL) != 1;
    EVP_MD_CTX_free(h->c);
    free(h);
    ERR_pop_to_mark();
    return failed ? -1 : 0;
}
