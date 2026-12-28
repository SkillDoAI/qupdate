/* crypto_small.c - crypto.h with mbedTLS (SHA-256, P-256) and mldsa-native (ML-DSA-65)
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "crypto.h"
#include "crypto_small.h"

#include <mbedtls/ecdsa.h>
#include <mbedtls/sha256.h>

int qu_c_sha256(const void *data, size_t n, unsigned char out[32])
{
    return mbedtls_sha256(data, n, out, 0) ? -1 : 0;
}

int qu_c_p256(const unsigned char *pub, const unsigned char sha256[32], const unsigned char *sig,
              size_t sig_n)
{
    mbedtls_ecdsa_context c;
    int key, r = 0;
    qu_nomem = 0;
    mbedtls_ecdsa_init(&c);
    key = mbedtls_ecp_group_load(&c.MBEDTLS_PRIVATE(grp), MBEDTLS_ECP_DP_SECP256R1);
    if (!key)
        key = mbedtls_ecp_point_read_binary(&c.MBEDTLS_PRIVATE(grp), &c.MBEDTLS_PRIVATE(Q), pub,
                                            QU_P256_PUB);
    if (!key)
        key = mbedtls_ecp_check_pubkey(&c.MBEDTLS_PRIVATE(grp), &c.MBEDTLS_PRIVATE(Q));
    if (!key)
        r = !mbedtls_ecdsa_read_signature(&c, sha256, 32, sig, sig_n);
    mbedtls_ecdsa_free(&c);
    return key || qu_nomem ? -1 : r;
}

#ifdef QU_NEED_MLDSA65
int qu_c_mldsa65(const unsigned char *pub, const void *content, size_t n,
                 const unsigned char sig[QU_MLDSA65_SIG])
{
    int r;
    qu_nomem = 0;
    r = qu_mldsa_verify(sig, content, n, NULL, 0, pub);
    return qu_nomem ? -1 : r == 0;
}
#endif

struct qu_hash *qu_hash_new(void)
{
    mbedtls_sha256_context *c = qu_calloc(1, sizeof *c);
    if (!c)
        return NULL;
    mbedtls_sha256_init(c);
    if (mbedtls_sha256_starts(c, 0)) {
        qu_free(c);
        return NULL;
    }
    return (struct qu_hash *)c;
}

void qu_hash_add(struct qu_hash *h, const void *data, size_t n)
{
    (void)mbedtls_sha256_update((mbedtls_sha256_context *)h, data, n); /* only fails in hardware */
}

int qu_hash_end(struct qu_hash *h, unsigned char sha256[32])
{
    const int r = mbedtls_sha256_finish((mbedtls_sha256_context *)h, sha256);
    mbedtls_sha256_free((mbedtls_sha256_context *)h);
    qu_free(h);
    return r ? -1 : 0;
}
