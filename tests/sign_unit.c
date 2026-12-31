/* sign_unit.c - the parts of sign.c that check for room: with today's kinds of keys there always
 * is.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "../src/sign.c"
#include "test.h"

int main(void)
{
    static unsigned char blob[QU_KEYS_MAX], data[QU_KEYS_MAX];
    static char text[QU_KEY_FILE_MAX + 1], name[QU_KEY_FILE_MAX];
    size_t n = 0, most = QU_KEYS_MAX - QU_HEAD - 4 - QU_KEY_RECORD, i;
    /* a part that fits exactly, and one byte more */
    EQ(add_part(blob, &n, QU_KIND_MLDSA87, data, most + 1), QU_SIGN_ROOM);
    EQ(n, 0);
    EQ(add_part(blob, &n, QU_KIND_MLDSA87, data, most), 0);
    EQ(n, sizeof blob);
    EQ(add_part(blob, &n, QU_KIND_SLHDSA, data, 0), QU_SIGN_ROOM);
    /* a text: whatever its length, it fits with its last line and the 0 behind it, or is refused */
    text[QU_KEY_FILE_MAX] = 'x';
    for (i = 0; i < sizeof data; i++) {
        const int r = to_text(PUBLIC, data, i, text);
        CHECK(r == QU_SIGN_ROOM || (!r && memchr(text, 0, QU_KEY_FILE_MAX)));
    }
    EQ(to_text(PUBLIC, data, 1, text), 0);
    memset(name, 'n', sizeof name - 1); /* no room for even the first line */
    name[QU_KEY_FILE_MAX - 200] = 0;
    EQ(to_text(name, data, 1, text), QU_SIGN_ROOM);
    CHECK(text[QU_KEY_FILE_MAX] == 'x');
    return done();
}
