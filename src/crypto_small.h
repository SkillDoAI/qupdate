/* crypto_small.h - between crypto_small.c, sign.c, mldsa.c and slhdsa.c
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_CRYPTO_SMALL_H
#define QU_CRYPTO_SMALL_H

#include <stddef.h>
#include <stdint.h>

#ifdef _MSC_VER
#define QU_THREAD_LOCAL __declspec(thread)
#else
#define QU_THREAD_LOCAL _Thread_local
#endif

#define QU_MLDSA87_SECRET 4896

/* memory.c. qu_i_nomem is set when there was none. */
extern QU_THREAD_LOCAL int qu_i_nomem;
void *qu_i_calloc(size_t n, size_t size);
void qu_i_free(void *p);
void *qu_mldsa_alloc(size_t n);
void qu_mldsa_free(void *p);

/* mldsa-native, by the names qu_mldsa_config.h gives it. 0 is success. */
int qu_mldsa_verify(const uint8_t *sig, const uint8_t *m, size_t n, const uint8_t *ctx,
                    size_t ctx_n, const uint8_t *pub);
int qu_mldsa_keypair_internal(uint8_t *pub, uint8_t *secret, const uint8_t seed[32]);
int qu_mldsa_signature(uint8_t *sig, const uint8_t *m, size_t n, const uint8_t *ctx, size_t ctx_n,
                       const uint8_t *secret);

/* mldsa.c: the "external mu" of a content, FIPS 204 algorithms 2 and 7; 0, or -1 */
int qu_mldsa_mu(uint8_t mu[64], const uint8_t *pub, const uint8_t *content, size_t n);

/* slhdsa.c: slhdsa-c with SLH-DSA-SHA2-128s, "pure". 0 is success. The secret is SK.seed, SK.prf
 * and PK.seed, 16 bytes each. Signing: no context */
int qu_slhdsa_verify(const uint8_t *sig, size_t sig_n, const uint8_t *m, size_t n,
                     const uint8_t *ctx, size_t ctx_n, const uint8_t *pub);
void qu_slhdsa_public(uint8_t pub[32], const uint8_t secret[48]);
int qu_slhdsa_sign(uint8_t *sig, const uint8_t *m, size_t n, const uint8_t secret[48],
                   const uint8_t pub[32], const uint8_t random[16]);

/* sign.c: random numbers from the operating system; 0, or -1 */
int qu_i_random(uint8_t *out, size_t n);

#endif
