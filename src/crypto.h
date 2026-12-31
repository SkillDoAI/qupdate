/* crypto.h - what the library needs from a crypto library. crypto_openssl.c and crypto_small.c
 * (mbedTLS and mldsa-native) each do all of it.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_CRYPTO_H
#define QU_CRYPTO_H

#include "qupdate.h"

#if !defined QU_REQUIRE_P384_ONLY || defined QU_ALL_KINDS
#define QU_NEED_MLDSA65
#endif

#define QU_P384_PUB 97      /* 04 X Y */
#define QU_P384_SIG_MAX 104 /* DER */
#define QU_MLDSA65_PUB 1952
#define QU_MLDSA65_SIG 3309

/* 0, or -1 */
int qu_i_sha256(const void *data, size_t n, unsigned char out[32]);

/* 1 good, 0 not good, -1 couldn't be done. "Out of memory" must never read as "not good". */
int qu_i_p384(const unsigned char *pub, const void *content, size_t n, const unsigned char *sig,
              size_t sig_n);
int qu_i_mldsa65(const unsigned char *pub, const void *content, size_t n,
                 const unsigned char sig[QU_MLDSA65_SIG]);

#endif
