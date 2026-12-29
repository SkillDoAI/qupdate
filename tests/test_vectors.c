/* test_vectors.c - ML-DSA-65 against NIST's ACVP cases, signatures by OpenSSL, and one whose z is
 * too large by one. Lines: NAME WANT CONTEXT CONTENT KEY SIGNATURE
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

int main(int argc, char **argv)
{
    static char line[200000];
    int i;
    if (argc < 3 || argc % 2 == 0)
        return 2;
    for (i = 1; i < argc; i += 2) { /* FILE and how many cases it has */
        int cases = 0;
        FILE *f = fopen(argv[i], "r");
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
            if (n[2] != QU_MLDSA65_PUB || n[3] != QU_MLDSA65_SIG) {
                printf("FAIL %s: a key or signature of the wrong length\n", w[0]);
                return 2;
            }
            cases++;
            if ((qu_mldsa_verify(b[3], b[1], n[1], b[0], n[0], b[2]) == 0) != want)
                fails++, printf("FAIL %s: mldsa-native\n", w[0]);
            if (!n[0] && qu_i_mldsa65(b[2], b[1], n[1], b[3]) != want)
                fails++, printf("FAIL %s: qu_i_mldsa65\n", w[0]);
            for (j = 0; j < 4; j++)
                free(b[j]);
        }
        if (ferror(f))
            return 2;
        fclose(f);
        printf("%s: %d cases\n", argv[i], cases);
        EQ(cases, strtol(argv[i + 1], NULL, 10));
    }
    return done();
}
