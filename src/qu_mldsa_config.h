/* qu_mldsa_config.h - mldsa-native as this library uses it: ML-DSA-65 in portable C. Signing and
 * keys only with the signing part.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_MLDSA_CONFIG_H
#define QU_MLDSA_CONFIG_H

#include "crypto_small.h"

#define MLD_CONFIG_PARAMETER_SET 65
#define MLD_CONFIG_NAMESPACE_PREFIX qu_mldsa
#define MLD_CONFIG_NO_ASM
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

#define MLD_CONFIG_CUSTOM_ALLOC_FREE
#define MLD_CUSTOM_ALLOC(v, T, N) T *(v) = (T *)qu_mldsa_alloc(sizeof(T) * (N))
#define MLD_CUSTOM_FREE(v, T, N) qu_mldsa_free(v)

#define MLD_CONFIG_CUSTOM_ZEROIZE
#ifdef QU_WITH_SIGN
#include <mbedtls/platform_util.h>
static inline void mld_zeroize(void *p, size_t n)
{
    mbedtls_platform_zeroize(p, n);
}
#define MLD_CONFIG_CUSTOM_RANDOMBYTES
static inline int mld_randombytes(uint8_t *p, size_t n)
{
    return qu_i_random(p, n);
}
#else
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API
#include <string.h>
static inline void mld_zeroize(void *p, size_t n) /* checking holds no secret */
{
    memset(p, 0, n);
}
#endif

#endif
