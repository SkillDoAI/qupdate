/* check_release.c - what a program does before it installs an update that it has as a file.
 * check_release PRODUCT VERSION PLATFORM ARCHIVE ARCHIVE.sig TRUSTED-KEYS
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "trusted_keys.h"

#include <qupdate.h>

#define ARCHIVE_MAX ((uint64_t)8 << 30) /* your own limit: what this machine has room for */

int main(int argc, char **argv)
{
    static unsigned char keys[QU_KEYS_MAX + 1];
    struct qu_release r = {0};
    size_t keys_n;
    FILE *f;
    int result;
    if (argc != 7)
        return 2;

    if (!(keys_n = read_keys(argv[6], keys))) /* (built in, in a real program) */
        return 2;

    /* What you want, from your own program: never from the file you got */
    r.product = argv[1];
    r.version = argv[2];
    r.platform = argv[3];
    result = qu_release_open(argv[4], argv[5], keys, keys_n, ARCHIVE_MAX, &r, &f);
    if (result != QU_GOOD) {
        fprintf(stderr, "refused: %s\n", qu_result_text(result));
        return 1;
    }
    printf("good: %s %s for %s, %llu bytes\n", r.product, r.version, r.platform,
           (unsigned long long)r.size);
    /* install from f here */
    fclose(f);
    return 0;
}
