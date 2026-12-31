/* guided.c - libFuzzer: input that finds its own way into the code by what it reaches. `make fuzz`.
 * The first byte says what the rest is. GUIDED_DIR holds files made by guided.sh.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "../src/blob.h"
#include "../src/fetch_http.h"
#include "qupdate_sign.h"

#include <stdio.h>
#include <stdlib.h>

int LLVMFuzzerInitialize(int *argc, char ***argv);
int LLVMFuzzerTestOneInput(const uint8_t *in, size_t n);

#define MUST(x)                                  \
    do {                                         \
        if (!(x)) {                              \
            fprintf(stderr, "FAILED: %s\n", #x); \
            abort();                             \
        }                                        \
    } while (0)

struct file {
    unsigned char b[70000];
    size_t n;
};
static struct file keys, sig, pub, content;
static char text[QU_RELEASE_TEXT_MAX];
static int text_n;
static struct qu_release want = {"app", "1.0", "linux", 0, {0}};

static void load(const char *name, struct file *f)
{
    char path[1000];
    FILE *h;
    snprintf(path, sizeof path, "%s/%s", getenv("GUIDED_DIR") ? getenv("GUIDED_DIR") : ".", name);
    h = fopen(path, "rb");
    MUST(h);
    f->n = fread(f->b, 1, sizeof f->b - 1, h);
    MUST(!ferror(h));
    fclose(h);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    struct qu_release r = want;
    (void)argc, (void)argv;
    load("keys", &keys);
    load("app.sig", &sig);
    load("a.pub", &pub);
    load("app", &content);
    MUST(qu_release_check(sig.b, sig.n, keys.b, keys.n, &r, NULL) == QU_GOOD);
    MUST(qu_release_matches(&r, content.b, content.n));
    text_n = qu_release_text(&r, text, sizeof text);
    return 0;
}

static void head(const uint8_t *in, size_t n)
{
    static struct fetch_head h;
    size_t used = 0;
    fetch_head_init(&h);
    if (fetch_head_feed(&h, in, n, &used) == 1) {
        MUST(used <= n && h.status >= 100 && h.status <= 599);
        MUST(strnlen(h.loc, sizeof h.loc) < sizeof h.loc);
        MUST(h.range != 1 || h.from <= h.to);
    }
}

static void chunk(const uint8_t *in, size_t n)
{
    struct fetch_chunk c;
    size_t at = 0;
    int r = 0;
    fetch_chunk_init(&c);
    while (at < n && !r) {
        size_t used = 0;
        r = fetch_chunk_feed(&c, in + at, n - at, &used);
        MUST(r < 0 || (used <= n - at && c.dlen <= used && (used || r)));
        at += used;
    }
}

/* An address a name leads to: what may be connected to is never this machine's or a private one */
static void address(const uint8_t *in, size_t n)
{
    struct sockaddr_storage ss = {0};
    struct sockaddr_in v4 = {.sin_family = AF_INET};
    struct sockaddr_in6 v6 = {.sin6_family = AF_INET6};
    uint32_t inner;
    if (n == 4) {
        memcpy(&v4.sin_addr, in, 4);
        memcpy(&ss, &v4, sizeof v4);
        if (fetch_addr_ok((struct sockaddr *)&ss))
            MUST(in[0] && in[0] != 10 && in[0] != 127 && in[0] < 224 &&
                 (in[0] != 192 || in[1] != 168) && (in[0] != 172 || in[1] >> 4 != 1));
    } else if (n == 16) {
        memcpy(&v6.sin6_addr, in, 16);
        memcpy(&ss, &v6, sizeof v6);
        if (fetch_addr_ok((struct sockaddr *)&ss))
            MUST((in[0] >> 5 == 1 || fetch_v6_inner(in, &inner)) &&
                 (!fetch_v6_inner(in, &inner) || fetch_v4_ok(inner)));
    }
}

static void url(const uint8_t *in, size_t n)
{
    static struct fetch_url base, u;
    char *s = malloc(n + 1);
    if (!s)
        return;
    memcpy(s, in, n);
    s[n] = 0;
    if (!fetch_url_parse(s, &u))
        MUST(u.path[0] == '/' && !strpbrk(u.path, " \r\n\x1b") && !strpbrk(u.host, " \r\n\x1b/@"));
    MUST(!fetch_url_parse("https://a.test:8443/b/c/d;p?q", &base));
    if (!fetch_url_join(&base, s, &u))
        MUST(u.path[0] == '/' && !strpbrk(u.path, " \r\n\x1b") && !strpbrk(u.host, " \r\n\x1b/@"));
    free(s);
}

int LLVMFuzzerTestOneInput(const uint8_t *in, size_t n)
{
    static unsigned char made[QU_CONTENT_MAX];
    static char pub_text[QU_KEY_FILE_MAX];
    struct qu_release r = want;
    unsigned char ids[2][QU_KEY_ID_BYTES];
    size_t out = sizeof made;
    int w = 7;
    if (!n)
        return 0;
    n--;
    switch (*in++) {
    case 'r': /* a release file: good only if its lines are the ones that were signed */
        if (qu_release_check(in, n, keys.b, keys.n, &r, &w) == QU_GOOD)
            MUST(n > (size_t)text_n && !memcmp(in, text, (size_t)text_n) && w >= 0);
        break;
    case 's': /* a signature: may be good for the lines, never for anything else */
        if (qu_check(text, (size_t)text_n, in, n, keys.b, keys.n, &w)) {
        }
        MUST(qu_check("else", 4, in, n, keys.b, keys.n, &w) != QU_GOOD && w == -1);
        break;
    case 'k': /* trusted keys */
        if (qu_keys_ids(in, n, ids)) {
        }
        MUST(qu_check("else", 4, sig.b + text_n, sig.n - (size_t)text_n, in, n, &w) != QU_GOOD);
        break;
    case 'p': /* a public key file */
        MUST(qu_keys_make((const char *)in, n, (char *)pub.b, pub.n, made, &out) ||
             out <= sizeof made);
        out = sizeof made;
        MUST(qu_to_sign((const char *)in, n, "ml-dsa-87", 1, text, (size_t)text_n, made, &out) ||
             out == 64);
        break;
    case 'a': /* a public key of a key service */
        *pub_text = 0;
        MUST(qu_public_add(pub_text, "slh-dsa-sha2-128s", in, n) ||
             strlen(pub_text) < sizeof pub_text);
        *pub_text = 0;
        MUST(qu_public_add(pub_text, "ml-dsa-87", in, n) || strlen(pub_text) < sizeof pub_text);
        break;
    case 'd': /* an SLH-DSA signature of a key service */
        out = 0;
        MUST(qu_attach((char *)pub.b, pub.n, "slh-dsa-sha2-128s", in, n, "else", 4, made, &out));
        break;
    case 'x': /* a secret key file; its rounds are limited, but slow: format only, mostly */
        if (n < 400) {
            struct qu_key *k = NULL;
            MUST(qu_key_open((const char *)in, n, "wrong", 5, &k) && !k);
        }
        break;
    case 'h':
        head(in, n);
        break;
    case 'c':
        chunk(in, n);
        break;
    case 'i':
        address(in, n);
        break;
    case 'u':
        url(in, n);
        break;
    default:
        break;
    }
    return 0;
}
