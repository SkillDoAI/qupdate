/* test_vectors.c - ML-DSA-65 against NIST's ACVP cases, signatures by OpenSSL, and one whose z is too
 * large by one. Lines: NAME WANT CONTEXT CONTENT KEY SIGNATURE
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "../src/crypto.h"
#include "../src/crypto_small.h"
#include "test.h"

static unsigned char *unhex(const char *s, size_t *n)
{
    unsigned char *p = malloc(strlen(s) / 2 + 1), *q;
    unsigned v;
    if (!p)
        exit(2);
    for (*n = 0; *s != '-' && *s; s += 2) {
        if (sscanf(s, "%2x", &v) != 1)
            exit(2);
        p[(*n)++] = (unsigned char)v;
    }
    q = exact(p, *n);
    free(p);
    return q;
}

int main(int argc, char **argv)
{
    static char line[200000];
    int i, cases = 0;
    for (i = 1; i < argc; i++) {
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
            for (j = 0; j < 6; j++, s = NULL)
                if (!(w[j] = strtok(s, " \n")))
                    return 2;
            for (j = 0; j < 4; j++)
                b[j] = unhex(w[j + 2], &n[j]);
            want = atoi(w[1]);
            if (n[2] != QU_MLDSA65_PUB)
                return 2;
            if (n[3] == QU_MLDSA65_SIG) {
                cases++;
                if ((qu_mldsa_verify(b[3], b[1], n[1], b[0], n[0], b[2]) == 0) != want)
                    fails++, printf("FAIL %s: mldsa-native\n", w[0]);
                if (!n[0] && qu_c_mldsa65(b[2], b[1], n[1], b[3]) != want)
                    fails++, printf("FAIL %s: qu_c_mldsa65\n", w[0]);
            }
            for (j = 0; j < 4; j++)
                free(b[j]);
        }
        fclose(f);
    }
    CHECK(cases > 20);
    printf("%d cases\n", cases);
    return done();
}
