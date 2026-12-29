/* sha256_x86.h - SHA-256 with the x86 processor's own instructions, which mbedTLS 3.6 doesn't use.
 * Whole blocks only: mbedTLS does the beginning, the end, and all of it on a processor without
 * them.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_SHA256_X86_H
#define QU_SHA256_X86_H

#if defined __x86_64__ || defined __i386__ || defined _M_X64 || defined _M_IX86
#define QU_SHA256_X86
#include <immintrin.h>
#include <stddef.h>
#include <stdint.h>
#ifdef _MSC_VER
#include <intrin.h>
#define QU_X86_TARGET
#else
#include <cpuid.h>
#define QU_X86_TARGET __attribute__((target("sha,sse4.1")))
#endif

/* Has it SSSE3, SSE4.1 and SHA? */
static int qu_x86_has_sha(void)
{
#ifdef _MSC_VER
    int a[4], b[4];
    __cpuid(a, 0);
    if (a[0] < 7)
        return 0;
    __cpuid(a, 1);
    __cpuidex(b, 7, 0);
    return a[2] >> 9 & a[2] >> 19 & b[1] >> 29 & 1;
#else
    unsigned a, b, c, d, b7;
    if (__get_cpuid_max(0, NULL) < 7)
        return 0;
    __cpuid_count(7, 0, a, b7, c, d);
    __cpuid(1, a, b, c, d);
    return (int)(c >> 9 & c >> 19 & b7 >> 29 & 1);
#endif
}

/* FIPS 180-4, 4.2.2 */
static const uint32_t qu_sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

/* The state after these blocks of 64 bytes */
QU_X86_TARGET static void qu_x86_sha256(uint32_t state[8], const unsigned char *p, size_t blocks)
{
    const __m128i swap = _mm_set_epi8(12, 13, 14, 15, 8, 9, 10, 11, 4, 5, 6, 7, 0, 1, 2, 3);
    /* the instructions want a b e f in one register and c d g h in the other */
    __m128i dcba = _mm_loadu_si128((const __m128i *)state);
    __m128i hgfe = _mm_loadu_si128((const __m128i *)(state + 4));
    __m128i cdab = _mm_shuffle_epi32(dcba, 0xb1), efgh = _mm_shuffle_epi32(hgfe, 0x1b);
    __m128i abef = _mm_alignr_epi8(cdab, efgh, 8), cdgh = _mm_blend_epi16(efgh, cdab, 0xf0);
    for (; blocks; blocks--, p += 64) {
        const __m128i abef0 = abef, cdgh0 = cdgh;
        __m128i w[4];
        for (int i = 0; i < 16; i++) { /* four rounds each */
            __m128i now, wk;
            if (i < 4)
                now = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(p + 16 * i)), swap);
            else /* w[i % 4] is the oldest */
                now = _mm_sha256msg2_epu32(
                    _mm_add_epi32(_mm_sha256msg1_epu32(w[i % 4], w[(i + 1) % 4]),
                                  _mm_alignr_epi8(w[(i + 3) % 4], w[(i + 2) % 4], 4)),
                    w[(i + 3) % 4]);
            w[i % 4] = now;
            wk = _mm_add_epi32(now, _mm_loadu_si128((const __m128i *)(qu_sha256_k + 4 * i)));
            cdgh = _mm_sha256rnds2_epu32(cdgh, abef, wk);
            abef = _mm_sha256rnds2_epu32(abef, cdgh, _mm_shuffle_epi32(wk, 0x0e));
        }
        abef = _mm_add_epi32(abef, abef0);
        cdgh = _mm_add_epi32(cdgh, cdgh0);
    }
    /* and back */
    cdab = _mm_shuffle_epi32(abef, 0x1b); /* f e b a -> a b e f, lowest first */
    efgh = _mm_shuffle_epi32(cdgh, 0xb1);
    _mm_storeu_si128((__m128i *)state, _mm_blend_epi16(cdab, efgh, 0xf0));
    _mm_storeu_si128((__m128i *)(state + 4), _mm_alignr_epi8(efgh, cdab, 8));
}
#endif
#endif
