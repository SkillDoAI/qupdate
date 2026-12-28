/* crypto.h - what the library needs from a crypto library. crypto_openssl.c and crypto_small.c
 * (mbedTLS and mldsa-native) each do all of it.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_CRYPTO_H
#define QU_CRYPTO_H

#include "qupdate.h"

#if !defined QU_REQUIRE_P256_ONLY || defined QU_ALL_KINDS
#define QU_NEED_MLDSA65
#endif

#define QU_P256_PUB 65      /* 04 X Y */
#define QU_P256_SIG_MAX 72  /* DER */
#define QU_MLDSA65_PUB 1952
#define QU_MLDSA65_SIG 3309

/* 0, or -1 */
int qu_c_sha256(const void *data, size_t n, unsigned char out[32]);

/* 1 good, 0 not good, -1 couldn't be done. "Out of memory" must never read as "not good". */
int qu_c_p256(const unsigned char *pub, const unsigned char sha256[32], const unsigned char *sig,
              size_t sig_n);
int qu_c_mldsa65(const unsigned char *pub, const void *content, size_t n,
                 const unsigned char sig[QU_MLDSA65_SIG]);

#endif
