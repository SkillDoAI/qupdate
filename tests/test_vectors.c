/* test_vectors.c - ML-DSA-87 and SLH-DSA-SHA2-128s against NIST's ACVP cases, signatures by
 * OpenSSL, and one whose z is too large by one. Lines: NAME WANT CONTEXT CONTENT KEY SIGNATURE. In
 * a file of keys: NAME 1 - - SECRET PUBLIC
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "../src/crypto.h"
#include "../src/crypto_small.h"
#include "test.h"

static unsigned char *unhex(const char *s, size_t *n)
{
    static const char digits[] = "0123456789abcdef";
    unsigned char *p = malloc(strlen(s) / 2 + 1), *q;
    if (!p)
        exit(2);
    *n = 0;
    if (!strcmp(s, "-"))
        s++;
    else if (!*s)
        exit(2);
    for (; *s; s += 2) {
        const char *a = strchr(digits, s[0]), *b = s[1] ? strchr(digits, s[1]) : NULL;
        if (!a || !b)
            exit(2);
        p[(*n)++] = (unsigned char)((a - digits) << 4 | (b - digits));
    }
    q = exact(p, *n);
    free(p);
    return q;
}

static void mldsa(const char *name, int want, unsigned char *const b[4], const size_t n[4])
{
    if (n[2] != QU_MLDSA87_PUB || n[3] != QU_MLDSA87_SIG) {
        printf("FAIL %s: a key or signature of the wrong length\n", name);
        exit(2);
    }
    if ((qu_mldsa_verify(b[3], b[1], n[1], b[0], n[0], b[2]) == 0) != want)
        fails++, printf("FAIL %s: mldsa-native\n", name);
    if (!n[0] && qu_i_mldsa87(b[2], b[1], n[1], b[3]) != want)
        fails++, printf("FAIL %s: qu_i_mldsa87\n", name);
}

static void slhdsa(const char *name, int want, unsigned char *const b[4], const size_t n[4])
{
    if (n[2] != QU_SLHDSA_PUB) { /* (some signatures are too long or too short on purpose) */
        printf("FAIL %s: a key of the wrong length\n", name);
        exit(2);
    }
    if ((qu_slhdsa_verify(b[3], n[3], b[1], n[1], b[0], n[0], b[2]) == 0) != want)
        fails++, printf("FAIL %s: slhdsa-c\n", name);
    if (!n[0] && n[3] == QU_SLHDSA_SIG && qu_i_slhdsa(b[2], b[1], n[1], b[3]) != want)
        fails++, printf("FAIL %s: qu_i_slhdsa\n", name);
}

static void slhdsa_key(const char *name, int want, unsigned char *const b[4], const size_t n[4])
{
    unsigned char pub[QU_SLHDSA_PUB];
    if (!want || n[2] != 48 || n[3] != sizeof pub)
        exit(2);
    qu_slhdsa_public(pub, b[2]);
    if (memcmp(pub, b[3], sizeof pub))
        fails++, printf("FAIL %s: another public key\n", name);
}

int main(int argc, char **argv)
{
    static char line[200000];
    int i;
    if (argc < 4 || argc % 3 != 1)
        return 2;
    for (i = 1; i < argc; i += 3) { /* what is in it, FILE, and how many cases it has */
        int cases = 0;
        FILE *f = fopen(argv[i + 1], "r");
        if (!f)
            return 2;
        while (fgets(line, sizeof line, f)) {
            char *w[6], *s = line;
            unsigned char *b[4];
            size_t n[4];
            int j, want;
            if (*line == '#' || *line == '\n')
                continue;
            /* six fields, one space between them, nothing after */
            for (j = 0; j < 6; j++) {
                w[j] = s;
                s = strchr(s, j < 5 ? ' ' : '\n');
                if (!s || s == w[j])
                    return 2;
                *s++ = 0;
            }
            for (j = 0; j < 4; j++)
                b[j] = unhex(w[j + 2], &n[j]);
            want = !strcmp(w[1], "1");
            if (!want && strcmp(w[1], "0"))
                return 2;
            cases++;
            if (!strcmp(argv[i], "mldsa"))
                mldsa(w[0], want, b, n);
            else if (!strcmp(argv[i], "slhdsa"))
                slhdsa(w[0], want, b, n);
            else if (!strcmp(argv[i], "slhdsa-key"))
                slhdsa_key(w[0], want, b, n);
            else
                return 2;
            for (j = 0; j < 4; j++)
                free(b[j]);
        }
        if (ferror(f))
            return 2;
        fclose(f);
        printf("%s: %d cases\n", argv[i + 1], cases);
        EQ(cases, strtol(argv[i + 2], NULL, 10));
    }
    return done();
}
