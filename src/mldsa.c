/* mldsa.c - mldsa-native in one piece, and one function that needs its SHAKE256
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "mldsa_native.c"

#ifdef QU_WITH_SIGN
int qu_mldsa_mu(uint8_t mu[64], const uint8_t *pub, const uint8_t *content, size_t n)
{
    uint8_t *m = qu_calloc(1, 66 + n); /* SHAKE256(pub), then 0 and 0: pure ML-DSA, no context */
    if (!m)
        return -1;
    qu_mldsa_shake256(m, 64, pub, 1952);
    memcpy(m + 66, content, n);
    qu_mldsa_shake256(mu, 64, m, 66 + n);
    qu_free(m);
    return 0;
}
#endif
