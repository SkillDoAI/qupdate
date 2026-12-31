/* crypto.h - what the library needs from a crypto library. crypto_openssl.c and crypto_small.c
 * (mbedTLS, mldsa-native and slhdsa-c) each do all of it.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_CRYPTO_H
#define QU_CRYPTO_H

#include "qupdate.h"

#if !defined QU_REQUIRE_SLHDSA_ONLY || defined QU_ALL_KINDS
#define QU_NEED_MLDSA87
#endif
#if !defined QU_REQUIRE_MLDSA87_ONLY || defined QU_ALL_KINDS
#define QU_NEED_SLHDSA
#endif

#define QU_MLDSA87_PUB 2592
#define QU_MLDSA87_SIG 4627
#define QU_SLHDSA_PUB 32 /* SLH-DSA-SHA2-128s */
#define QU_SLHDSA_SIG 7856

/* 0, or -1 */
int qu_i_sha256(const void *data, size_t n, unsigned char out[32]);

/* 1 good, 0 not good, -1 couldn't be done. "Out of memory" must never read as "not good". */
int qu_i_mldsa87(const unsigned char *pub, const void *content, size_t n,
                 const unsigned char sig[QU_MLDSA87_SIG]);
int qu_i_slhdsa(const unsigned char *pub, const void *content, size_t n,
                const unsigned char sig[QU_SLHDSA_SIG]);

#endif
