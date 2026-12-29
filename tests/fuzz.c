/* fuzz.c - damaged signatures, trusted keys, release files and key files by the thousand. Run it
 * under the memory checkers. Whatever comes in: "good" only for the very content that was signed.
 * fuzz [ROUNDS [SEED]]
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "../src/blob.h"
#include "qupdate_sign.h"
#include "test.h"

#define PASS "a pass phrase for tests"
#define CAP 80000

static uint64_t state = 0x9E3779B97F4A7C15u;
static uint32_t rnd(void)
{
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return (uint32_t)(state >> 16);
}

static size_t damage(unsigned char *b, size_t n)
{
    int times = 1 + (int)(rnd() % 4);
    while (times--) {
        const size_t at = n ? rnd() % n : 0, len = 1 + rnd() % 64;
        /* most of a signature is numbers: aim at the lengths and kinds more often */
        const size_t head = n > 40 ? rnd() % 40 : at;
        switch (rnd() % 8) {
        case 0:
            if (n)
                b[at] = (unsigned char)rnd();
            break;
        case 1:
            if (n)
                b[head] ^= (unsigned char)(1u << rnd() % 8);
            break;
        case 2:
            if (n)
                b[head] = (unsigned char)(rnd() % 3 ? 0xff : 0);
            break;
        case 3:
            n = n ? rnd() % n : 0;
            break;
        case 4:
            if (n > len + at) {
                memmove(b + at, b + at + len, n - at - len);
                n -= len;
            }
            break;
        case 5:
            if (n + len < CAP && at + len < n) {
                memmove(b + at + len, b + at, n - at);
                n += len;
            }
            break;
        case 6:
            if (n > 8)
                qu_i_put(b + 4, (uint32_t)n, 4);
            break;
        default:
            if (n > at + 4)
                qu_i_put(b + at, rnd() % 4000, 4);
        }
    }
    return n;
}

int main(int argc, char **argv)
{
    static char secret[QU_KEY_FILE_MAX], pub[2][QU_KEY_FILE_MAX], text[QU_RELEASE_TEXT_MAX];
    static unsigned char sig[QU_SIGNATURE_MAX], keys[QU_KEYS_MAX], file[CAP], b[CAP];
    const long rounds = argc > 1 ? atol(argv[1]) : 20000;
    struct qu_release r = {"app", "1.0", "linux", 5, {7}};
    struct qu_key *k;
    size_t sig_n = 0, keys_n = 0, file_n, i;
    long round, good = 0;
    int text_n;
    if (argc > 2)
        state ^= strtoull(argv[2], NULL, 10) * 0x2545F4914F6CDD1Du;
    text_n = qu_release_text(&r, text, sizeof text);
    for (i = 0; i < 2; i++) {
        CHECK(!qu_key_new(NULL, PASS, strlen(PASS), secret, pub[i]));
        CHECK(!qu_key_open(secret, strlen(secret), PASS, strlen(PASS), &k));
        CHECK(!qu_key_sign(k, text, (size_t)text_n, sig, &sig_n));
        qu_key_close(k);
    }
    CHECK(!qu_keys_make(pub[0], strlen(pub[0]), pub[1], strlen(pub[1]), keys, &keys_n));
    memcpy(file, text, (size_t)text_n);
    memcpy(file + text_n, sig, sig_n);
    file_n = (size_t)text_n + sig_n;
    EQ(qu_release_check(file, file_n, keys, keys_n, &r, NULL), QU_GOOD);
    for (round = 0; round < rounds && !fails; round++) {
        const int what = (int)(rnd() % 4);
        size_t n;
        unsigned char *e;
        int w = 5;
        if (what == 0) {
            memcpy(b, file, file_n);
            n = damage(b, file_n);
            e = exact(b, n);
            r = (struct qu_release){"app", "1.0", "linux", 0, {0}};
            if (qu_release_check(e, n, keys, keys_n, &r, &w) == QU_GOOD) {
                good++;
                CHECK(n > (size_t)text_n && !memcmp(e, text, (size_t)text_n) && r.size == 5);
            }
        } else if (what == 1) {
            memcpy(b, sig, sig_n);
            n = damage(b, sig_n);
            e = exact(b, n);
            good += qu_check(text, (size_t)text_n, e, n, keys, keys_n, &w) == QU_GOOD;
            CHECK(qu_check("another", 7, e, n, keys, keys_n, &w) != QU_GOOD && w == -1);
        } else if (what == 2) {
            unsigned char ids[2][QU_KEY_ID_BYTES];
            memcpy(b, keys, keys_n);
            n = damage(b, keys_n);
            e = exact(b, n);
            good += qu_check(text, (size_t)text_n, sig, sig_n, e, n, &w) == QU_GOOD;
            CHECK(qu_check("another", 7, sig, sig_n, e, n, &w) != QU_GOOD);
            if (qu_keys_ids(e, n, ids)) {
            }
        } else {
            size_t out;
            static unsigned char made[QU_KEYS_MAX];
            n = strlen(pub[0]);
            memcpy(b, pub[0], n);
            n = damage(b, n);
            e = exact(b, n);
            CHECK(qu_keys_make((char *)e, n, pub[1], strlen(pub[1]), made, &out) ||
                  out <= sizeof made);
            out = sizeof made;
            CHECK(qu_to_sign((char *)e, n, "ml-dsa-65", 1, text, (size_t)text_n, made, &out) ||
                  out == 64);
        }
        free(e);
    }
    printf("%ld rounds, %ld still good (the damage hit nothing that is required)\n", round, good);
    return done();
}
