/* mldsa.c - mldsa-native in one piece, and one function that needs its SHAKE256
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "mldsa_native.c"
#ifndef QU_MLDSA_CONFIG_H
#error "MLD_CONFIG_FILE is somebody else's"
#endif

#ifdef QU_WITH_SIGN
int qu_mldsa_mu(uint8_t mu[64], const uint8_t *pub, const uint8_t *content, size_t n)
{
    /* SHAKE256(pub), then 0 and 0: pure ML-DSA, no context */
    uint8_t *m = n > SIZE_MAX - 66 ? NULL : qu_i_calloc(1, 66 + n);
    if (!m)
        return -1;
    qu_mldsa_shake256(m, 64, pub, 2592);
    if (n)
        memcpy(m + 66, content, n);
    qu_mldsa_shake256(mu, 64, m, 66 + n);
    qu_i_free(m);
    return 0;
}
#endif
