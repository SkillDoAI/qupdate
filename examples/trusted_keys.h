/* trusted_keys.h - for the examples: the trusted keys from a file that `qupdate keys trusted.bin
 * USE.pub NEXT.pub` made. A real program has them built in: `qupdate keys FILE.h --c-array NAME
 * ...`
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include <qupdate.h>
#include <string.h>

/* How long they are; 0, and a word about it, if they can't be used */
static size_t read_keys(const char *name, unsigned char keys[QU_KEYS_MAX + 1])
{
    static const unsigned char none[QU_KEY_ID_BYTES];
    unsigned char ids[2][QU_KEY_ID_BYTES];
    FILE *f = fopen(name, "rb");
    size_t n;
    if (!f) {
        fprintf(stderr, "the trusted keys, %s, can't be opened\n", name);
        return 0;
    }
    n = fread(keys, 1, QU_KEYS_MAX + 1, f);
    /* (A key that lacks a part has an id too. Whether it will do is for the check to say) */
    if (ferror(f) || n > QU_KEYS_MAX ||
        (qu_keys_ids(keys, n, ids) < 0 && !memcmp(ids[0], none, sizeof none))) {
        fprintf(stderr,
                "%s holds no trusted keys, or is damaged.\n"
                "This makes such a file: qupdate keys trusted.bin USE.pub NEXT.pub\n",
                name);
        n = 0;
    }
    fclose(f);
    return n;
}
