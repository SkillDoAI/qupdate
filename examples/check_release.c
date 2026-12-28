/* check_release.c - what a program does before it installs an update.
 * check_release PRODUCT VERSION PLATFORM ARCHIVE ARCHIVE.sig TRUSTED-KEYS
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include <qupdate.h>

#include <stdio.h>
#include <stdlib.h>

/* The whole file, or NULL if it can't be read or is over max bytes */
static unsigned char *read_file(const char *name, uint64_t max, size_t *n)
{
    FILE *f = fopen(name, "rb");
    unsigned char *b = max < SIZE_MAX ? malloc((size_t)max + 1) : NULL;
    if (f && b) {
        *n = fread(b, 1, (size_t)max + 1, f);
        if (!ferror(f) && *n <= max) {
            fclose(f);
            return b;
        }
    }
    if (f)
        fclose(f);
    free(b);
    return NULL;
}

int main(int argc, char **argv)
{
    struct qu_release r = {0};
    unsigned char *sig, *keys, *archive;
    size_t sig_n, keys_n, archive_n;
    int result;
    if (argc != 7)
        return 2;
    /* What you want, from your own program: never from the file you got */
    r.product = argv[1];
    r.version = argv[2];
    r.platform = argv[3];

    /* In a real program the keys are built in: `qupdate keys FILE.h --c NAME ...` */
    sig = read_file(argv[5], QU_RELEASE_MAX, &sig_n);
    keys = read_file(argv[6], QU_KEYS_MAX, &keys_n);
    if (!sig || !keys) {
        fprintf(stderr, "refused: no signature or no keys\n");
        return 1;
    }
    result = qu_release_check(sig, sig_n, keys, keys_n, &r, NULL);
    if (result != QU_GOOD) {
        fprintf(stderr, "refused: %s\n", qu_result_text(result));
        return 1;
    }

    /* Now r.size and r.sha256 can be trusted. A real program downloads the archive only here. */
    archive = read_file(argv[4], r.size, &archive_n);
    if (!archive || !qu_release_matches(&r, archive, archive_n)) {
        fprintf(stderr, "refused: not the archive that was signed\n");
        return 1;
    }
    /* Install from `archive`, these very bytes. The file may have changed since it was read. */
    printf("good: %s %s for %s, %zu bytes\n", r.product, r.version, r.platform, archive_n);
    free(archive);
    free(keys);
    free(sig);
    return 0;
}
