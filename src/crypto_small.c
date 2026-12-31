/* crypto_small.c - crypto.h with mbedTLS (SHA-256, P-384) and mldsa-native (ML-DSA-65)
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "crypto.h"
#include "crypto_small.h"
#include "sha256_x86.h"

#include <mbedtls/ecdsa.h>
#include <mbedtls/sha256.h>
#include <mbedtls/sha512.h>
#ifndef QU_MBEDTLS_CONFIG_H
#error "MBEDTLS_CONFIG_FILE is somebody else's"
#endif

#ifdef MBEDTLS_SHA256_USE_ARMV8_A_CRYPTO_IF_PRESENT
/* mbedTLS asks the processor at its first hash, and keeps the answer where threads would race for
 * it: so before there are any */
__attribute__((constructor)) static void ask_processor(void)
{
    unsigned char h[32] = {0};
    (void)mbedtls_sha256(h, 0, h, 0);
}
#endif

/* mbedtls_sha256_update, and faster if fast */
static int add(mbedtls_sha256_context *c, const unsigned char *p, size_t n, int fast)
{
#ifdef QU_SHA256_X86
    uint32_t *total = c->MBEDTLS_PRIVATE(total);
    const size_t begun = total[0] % 64, first = begun ? 64 - begun : 0;
    if (fast && n >= first + 64) {
        const size_t blocks = (n - first) / 64;
        const uint64_t bytes = (uint64_t)blocks * 64;
        if (first && mbedtls_sha256_update(c, p, first)) /* to the end of the block begun */
            return -1;
        qu_x86_sha256(c->MBEDTLS_PRIVATE(state), p + first, blocks);
        total[0] += (uint32_t)bytes;
        total[1] += (uint32_t)(bytes >> 32) + (total[0] < (uint32_t)bytes);
        p += first + (size_t)bytes;
        n -= first + (size_t)bytes;
    }
#endif
    (void)fast;
    return mbedtls_sha256_update(c, p, n);
}

/* To ask takes time in a virtual machine: once for a hash, and not for a few bytes */
static int has_fast(void)
{
#ifdef QU_SHA256_X86
    return qu_x86_has_sha();
#else
    return 0;
#endif
}

int qu_i_sha256(const void *data, size_t n, unsigned char out[32])
{
    mbedtls_sha256_context c;
    int failed;
    mbedtls_sha256_init(&c);
    failed = mbedtls_sha256_starts(&c, 0) || add(&c, data, n, n >= 4096 && has_fast()) ||
             mbedtls_sha256_finish(&c, out);
    mbedtls_sha256_free(&c);
    return failed ? -1 : 0;
}

int qu_i_p384(const unsigned char *pub, const void *content, size_t n, const unsigned char *sig,
              size_t sig_n)
{
    unsigned char sha384[48];
    mbedtls_ecdsa_context c;
    int key, r = 0;
    qu_i_nomem = 0;
    mbedtls_ecdsa_init(&c);
    key = mbedtls_ecp_group_load(&c.MBEDTLS_PRIVATE(grp), MBEDTLS_ECP_DP_SECP384R1);
    if (!key)
        key = mbedtls_ecp_point_read_binary(&c.MBEDTLS_PRIVATE(grp), &c.MBEDTLS_PRIVATE(Q), pub,
                                            QU_P384_PUB);
    if (!key)
        key = mbedtls_ecp_check_pubkey(&c.MBEDTLS_PRIVATE(grp), &c.MBEDTLS_PRIVATE(Q));
    if (!key)
        key = mbedtls_sha512(content, n, sha384, 1);
    if (!key)
        r = !mbedtls_ecdsa_read_signature(&c, sha384, sizeof sha384, sig, sig_n);
    mbedtls_ecdsa_free(&c);
    return key || qu_i_nomem ? -1 : r;
}

#ifdef QU_NEED_MLDSA65
int qu_i_mldsa65(const unsigned char *pub, const void *content, size_t n,
                 const unsigned char sig[QU_MLDSA65_SIG])
{
    int r;
    qu_i_nomem = 0;
    r = qu_mldsa_verify(sig, content, n, NULL, 0, pub);
    return qu_i_nomem ? -1 : r == 0;
}
#endif

struct qu_hash {
    mbedtls_sha256_context c;
    int fast;
    int failed; /* anywhere: then there is no hash at the end */
};

struct qu_hash *qu_hash_new(void)
{
    struct qu_hash *h = qu_i_calloc(1, sizeof *h);
    if (!h)
        return NULL;
    mbedtls_sha256_init(&h->c);
    h->fast = has_fast();
    h->failed = mbedtls_sha256_starts(&h->c, 0);
    return h;
}

void qu_hash_add(struct qu_hash *h, const void *data, size_t n)
{
    if (h && !h->failed)
        h->failed = add(&h->c, data, n, h->fast);
}

int qu_hash_end(struct qu_hash *h, unsigned char sha256[32])
{
    int failed;
    if (!h)
        return -1;
    failed = h->failed || mbedtls_sha256_finish(&h->c, sha256);
    mbedtls_sha256_free(&h->c);
    qu_i_free(h);
    return failed ? -1 : 0;
}
