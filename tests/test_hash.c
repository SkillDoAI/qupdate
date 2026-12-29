/* test_hash.c - SHA-256 as the library does it, with and without the x86 processor's instructions,
 * against mbedTLS alone. test_hash speed: how fast?
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "../src/crypto_small.c" /* its inner functions too */

#include "qupdate.h"
#include "test.h"

#include <time.h>

static unsigned char data[1 << 20];
static unsigned long long seed = 1;
static size_t any(size_t below)
{
    seed = seed * 6364136223846793005u + 1442695040888963407u;
    return (size_t)(seed >> 33) % below;
}

/* n bytes from p in pieces of up to most; before: as if so many had come already */
static void pieces(const unsigned char *p, size_t n, size_t most, uint64_t before, int fast,
                   unsigned char out[32])
{
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    EQ(mbedtls_sha256_starts(&c, 0), 0);
    c.MBEDTLS_PRIVATE(total)[0] = (uint32_t)before;
    c.MBEDTLS_PRIVATE(total)[1] = (uint32_t)(before >> 32);
    while (n) {
        const size_t k = most < n ? 1 + any(most) : n;
        EQ(add(&c, p, k, fast), 0);
        p += k;
        n -= k;
    }
    EQ(mbedtls_sha256_finish(&c, out), 0);
    mbedtls_sha256_free(&c);
}

static void same(const unsigned char *p, size_t n, int fast)
{
    unsigned char want[32], got[32];
    struct qu_hash *h = qu_hash_new();
    EQ(mbedtls_sha256(p, n, want, 0), 0);
    EQ(qu_i_sha256(p, n, got), 0);
    CHECK(!memcmp(want, got, 32));
    qu_hash_add(h, p, n);
    EQ(qu_hash_end(h, got), 0);
    CHECK(!memcmp(want, got, 32));
    pieces(p, n, 200, 0, fast, got);
    CHECK(!memcmp(want, got, 32));
}

static int speed(void)
{
    for (int fast = 0; fast <= has_fast(); fast++) {
        unsigned char out[32];
        const clock_t begin = clock();
        clock_t end;
        for (int i = 0; i < 1024; i++)
            pieces(data, sizeof data, sizeof data, 0, fast, out);
        end = clock();
        if (begin == (clock_t)-1 || end == (clock_t)-1 || end <= begin) {
            printf("no clock to measure with\n");
            return 1;
        }
        printf("%s: %.0f MB/s\n", fast ? "with the processor's instructions" : "mbedTLS",
               (double)sizeof data * 1024 / 1e6 * CLOCKS_PER_SEC / (double)(end - begin));
    }
    return fails != 0;
}

int main(int argc, char **argv)
{
    const int fast = has_fast();
    static const uint64_t before[] = {0, (1ull << 32) - 64, (1ull << 32) - 4096, (7ull << 32) - 64};
    size_t i;
    for (i = 0; i < sizeof data; i++)
        data[i] = (unsigned char)any(256);
    if (argc > 1 && !strcmp(argv[1], "speed"))
        return speed();
    for (i = 0; i <= 600; i++) { /* every length, at another address each */
        unsigned char *p = exact(data + i, i);
        same(p, i, fast);
        free(p);
    }
    for (i = 0; i < 2000; i++) {
        const size_t n = any(i % 20 ? 10000 : sizeof data / 2);
        same(data + any(sizeof data / 2), n, fast);
    }
    for (i = 0; i < 400; i++) { /* where the count of bytes passes 32 bits */
        const uint64_t b = before[i % 4];
        const size_t n = any(10000);
        unsigned char want[32], got[32];
        pieces(data, n, n, b, 0, want);
        pieces(data, n, i % 2 ? n : 500, b, fast, got);
        CHECK(!memcmp(want, got, 32));
    }
    printf("x86 instructions for SHA-256: %s\n", fast ? "used" : "none here");
    return done();
}
