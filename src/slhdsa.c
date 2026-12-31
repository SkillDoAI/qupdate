/* slhdsa.c - slhdsa-c in one piece, for SLH-DSA-SHA2-128s only
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "crypto_small.h"

#include <string.h>
#ifdef QU_WITH_SIGN
#include <mbedtls/platform_util.h>
#endif

/* Its names, so that a program can have another copy */
#define sha2_224 qu_slhdsa_sha224
#define sha2_224_init qu_slhdsa_sha224_init
#define sha2_256 qu_slhdsa_sha256
#define sha2_256_compress qu_slhdsa_sha256_compress
#define sha2_256_copy qu_slhdsa_sha256_copy
#define sha2_256_final_len qu_slhdsa_sha256_final_len
#define sha2_256_final_pad qu_slhdsa_sha256_final_pad
#define sha2_256_init qu_slhdsa_sha256_init
#define sha2_256_update qu_slhdsa_sha256_update
#define sha2_384 qu_slhdsa_sha384
#define sha2_384_init qu_slhdsa_sha384_init
#define sha2_512 qu_slhdsa_sha512
#define sha2_512_224 qu_slhdsa_sha512_224
#define sha2_512_224_init qu_slhdsa_sha512_224_init
#define sha2_512_256 qu_slhdsa_sha512_256
#define sha2_512_256_init qu_slhdsa_sha512_256_init
#define sha2_512_compress qu_slhdsa_sha512_compress
#define sha2_512_copy qu_slhdsa_sha512_copy
#define sha2_512_final_len qu_slhdsa_sha512_final_len
#define sha2_512_final_pad qu_slhdsa_sha512_final_pad
#define sha2_512_init qu_slhdsa_sha512_init
#define sha2_512_update qu_slhdsa_sha512_update
#define slh_alg_id qu_slhdsa_alg_id
#define slh_dsa_sha2_128f qu_slhdsa_128f
#define slh_dsa_sha2_128s qu_slhdsa_128s
#define slh_dsa_sha2_192f qu_slhdsa_192f
#define slh_dsa_sha2_192s qu_slhdsa_192s
#define slh_dsa_sha2_256f qu_slhdsa_256f
#define slh_dsa_sha2_256s qu_slhdsa_256s
#define slh_keygen qu_slhdsa_keygen
#define slh_keygen_internal qu_slhdsa_keygen_internal
#define slh_pk_sz qu_slhdsa_pk_sz
#define slh_sig_sz qu_slhdsa_sig_sz
#define slh_sign qu_slhdsa_sign_ctx
#define slh_sign_internal qu_slhdsa_sign_internal
#define slh_sk_sz qu_slhdsa_sk_sz
#define slh_verify qu_slhdsa_verify_ctx
#define slh_verify_internal qu_slhdsa_verify_internal
#define slh_zeroize qu_slhdsa_zeroize
#define SLH_CONFIG_CUSTOM_ZEROIZE

/* (SHA-512 is for its other parameter sets, which name it) */
#include "sha2_256.c"
#include "sha2_512.c"
#include "slh_dsa.c"
#include "slh_sha2.c"

void slh_zeroize(void *p, size_t n)
{
#ifdef QU_WITH_SIGN
    mbedtls_platform_zeroize(p, n);
#else
    memset(p, 0, n); /* checking holds no secret */
#endif
}

int qu_slhdsa_verify(const uint8_t *sig, size_t sig_n, const uint8_t *m, size_t n,
                     const uint8_t *ctx, size_t ctx_n, const uint8_t *pub)
{
    return slh_verify(m, n, sig, sig_n, ctx, ctx_n, pub, &slh_dsa_sha2_128s) == 1 ? 0 : -1;
}

#ifdef QU_WITH_SIGN
void qu_slhdsa_public(uint8_t pub[32], const uint8_t secret[48])
{
    uint8_t sk[64];
    (void)slh_keygen_internal(sk, pub, secret, secret + 16, secret + 32, &slh_dsa_sha2_128s);
    slh_zeroize(sk, sizeof sk);
}

int qu_slhdsa_sign(uint8_t *sig, const uint8_t *m, size_t n, const uint8_t secret[48],
                   const uint8_t pub[32], const uint8_t random[16])
{
    uint8_t sk[64];
    size_t sig_n;
    memcpy(sk, secret, 48);
    memcpy(sk + 48, pub + 16, 16);
    sig_n = slh_sign(sig, m, n, NULL, 0, sk, random, &slh_dsa_sha2_128s);
    slh_zeroize(sk, sizeof sk);
    return sig_n == 7856 ? 0 : -1;
}
#endif
