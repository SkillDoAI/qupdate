/* main.c - verify GOLDEN REQUIRED: a library that can only check, and requires this. Is it as
 * strict?
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "../test.h"
#include "blob.h"

enum { SLHDSA = 1, MLDSA = 2 };
struct file {
    unsigned char b[QU_RELEASE_MAX];
    size_t n;
};

static struct file load(const char *dir, const char *name)
{
    struct file f;
    char path[1000];
    FILE *in;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    in = fopen(path, "rb");
    if (!in) {
        printf("no %s\n", path);
        exit(2);
    }
    f.n = fread(f.b, 1, sizeof f.b, in);
    if (ferror(in)) {
        printf("can't read %s\n", path);
        exit(2);
    }
    fclose(in);
    return f;
}

/* The signature with only these of its parts */
static struct file only(const struct file *sig, int parts)
{
    struct qu_records r;
    struct file f;
    int i;
    if (qu_i_read_signature(sig->b, sig->n, &r)) {
        printf("no signature in the file\n");
        exit(2);
    }
    memcpy(f.b, "QUS1", 4);
    f.n = QU_HEAD;
    for (i = 0; i < r.n; i++)
        if (parts & (r.r[i].kind == QU_KIND_SLHDSA ? SLHDSA : MLDSA)) {
            const size_t n = QU_SIG_RECORD + r.r[i].data.n;
            memcpy(f.b + f.n, r.r[i].data.p - QU_SIG_RECORD, n);
            f.n += n;
        }
    qu_i_put(f.b + 4, (uint32_t)f.n, 4);
    return f;
}

static int check(const struct file *text, const struct file *sig, const struct file *keys)
{
    void *t = exact(text->b, text->n), *s = exact(sig->b, sig->n), *k = exact(keys->b, keys->n);
    int which = 5;
    const int r = qu_check(t, text->n, s, sig->n, k, keys->n, &which);
    EQ(which == -1, r != QU_GOOD);
    free(t);
    free(s);
    free(k);
    return r;
}

int main(int argc, char **argv)
{
    static struct file text, sig, keys, app, lines;
    struct qu_release r = {"app", "1.0", "any", 0, {0}};
    int need, parts;
    size_t i;
    if (argc != 3)
        return 2;
    need = (strstr(argv[2], "slh-dsa-sha2-128s") ? SLHDSA : 0) |
           (strstr(argv[2], "ml-dsa-87") ? MLDSA : 0);
    CHECK(need && !strcmp(qu_required(), argv[2]));
    text = load(argv[1], "message.txt");
    sig = load(argv[1], "message.txt.sig");
    keys = load(argv[1], "trusted.bin");
    for (parts = 1; parts <= 3; parts++) {
        struct file s = only(&sig, parts);
        EQ(check(&text, &s, &keys) == QU_GOOD, (parts & need) == need);
    }
    sig = only(&sig, need); /* nothing in it now that isn't looked at */
    EQ(check(&text, &sig, &keys), QU_GOOD);
    for (i = 0; i < sig.n; i += i < 120 ? 1 : 97) {
        sig.b[i] ^= 1;
        CHECK(check(&text, &sig, &keys) != QU_GOOD);
        sig.b[i] ^= 1;
    }
    for (i = 0; i < text.n; i++) {
        text.b[i] ^= 1;
        EQ(check(&text, &sig, &keys), QU_BAD);
        text.b[i] ^= 1;
    }
    /* a release */
    app = load(argv[1], "app.txt");
    lines = load(argv[1], "app.txt.sig");
    EQ(qu_release_check_data(lines.b, lines.n, keys.b, keys.n, &r, app.b, app.n, NULL), QU_GOOD);
    app.b[0] ^= 1;
    EQ(qu_release_check_data(lines.b, lines.n, keys.b, keys.n, &r, app.b, app.n, NULL), QU_BAD);
    r.version = "9";
    EQ(qu_release_check(lines.b, lines.n, keys.b, keys.n, &r, NULL), QU_OTHER_RELEASE);
    return done();
}
