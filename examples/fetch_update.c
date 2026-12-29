/* fetch_update.c - gets an update and its signature, and checks both.
 * fetch_update PRODUCT VERSION PLATFORM URL TRUSTED-KEYS
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "trusted_keys.h"

#include <qupdate_fetch.h>

int main(int argc, char **argv)
{
    static unsigned char keys[QU_KEYS_MAX + 1];
    /* A new file, not the installed program, and your own limit for it */
    struct qu_fetch_options o = {.file = "update.new", .max_bytes = (uint64_t)100 << 20};
    struct qu_release r = {0};
    size_t keys_n;
    FILE *f;
    int result;
    if (argc != 6)
        return 2;

    if (!(keys_n = read_keys(argv[5], keys))) /* (built in, in a real program) */
        return 2;

    r.product = argv[1];
    r.version = argv[2];
    r.platform = argv[3];
    result = qu_fetch_release(&o, (const char *const *)&argv[4], 1, keys, keys_n, &r, &f);
    if (result != QU_FETCH_WHOLE) {
        fprintf(stderr, "no update: %s\n", qu_fetch_result_text(result));
        return 1;
    }
    printf("good: %s %s for %s, %llu bytes\n", r.product, r.version, r.platform,
           (unsigned long long)r.size);
    /* install from f here */
    fclose(f);
    return 0;
}
