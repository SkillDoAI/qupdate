/* qupdate - make keys, sign, verify. docs/SIGNING.md explains when to use what.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "../src/blob.h"
#include "../src/crypto.h"
#include "qupdate_sign.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <conio.h>
#include <io.h>
#include <windows.h>
#define open _open
#define write _write
#define close _close
#define fsync _commit
#else
#include <termios.h>
#include <unistd.h>
#define O_BINARY 0
#endif

static const char USAGE[] =
    "usage:\n"
    "  qupdate newkey NAME [--only KIND] [PASS]\n"
    "      makes NAME.key (secret, encrypted with the pass phrase) and NAME.pub\n"
    "  qupdate checkkey NAME.key [NAME.pub] [PASS]\n"
    "      opens the key and tries it: is this copy whole?\n"
    "  qupdate sign --key NAME.key [PASS] [--key OTHER.key [PASS]] [--add]\n"
    "                     [--trusted-keys] FILE... | --release PRODUCT VERSION PLATFORM FILE\n"
    "      writes FILE.sig. --add: puts the signatures behind those already in it; without --release\n"
    "      it needs --pub FIRST.pub, to see that those are for the same content.\n"
    "      --trusted-keys: FILE is a list of trusted keys, and programs may believe it from now on\n"
    "  qupdate verify --pub NAME.pub [--pub NEXT.pub] | --keys KEYS\n"
    "                     FILE... | --release PRODUCT VERSION PLATFORM FILE\n"
    "  qupdate keys OUT [--c NAME] USE.pub [NEXT.pub]\n"
    "      the trusted keys a program checks with; --c: as a C array of that name\n"
    "  qupdate show FILE\n"
    "      what a signature, key, or trusted keys file holds\n"
    "with a key in a key service:\n"
    "  qupdate makepub OUT.pub KIND=PUBLICKEY...\n"
    "  qupdate tosign --pub NAME.pub [--release ...] FILE\n"
    "      writes FILE.KIND.digest and FILE.KIND.message: sign one or the other\n"
    "  qupdate attach --pub NAME.pub [--add [--pub FIRST.pub]] [--release ...] FILE KIND=SIGNATURE...\n"
    "\n"
    "PASS: --pass-file FILE or --pass-env VARIABLE, for the key before it. Otherwise the variable\n"
    "QU_PASSPHRASE is used if it is set, or the terminal asks. KIND: p-256 or ml-dsa-65.\n"
    "--release: signs a few lines that name FILE's product, version, platform, size and SHA-256.\n"
    "Without it FILE itself is what is signed, up to 64 KB.\n";

#define KEYS 2
static struct {
    const char *key[KEYS], *pass_file[KEYS], *pass_env[KEYS], *pub[KEYS];
    int key_n, pub_n, add, trusted_keys, signing, many;
    const char *keys, *only, *c_name;
    const char *release[3];
    const char **rest;
    int rest_n;
} o;

static _Noreturn void die(const char *fmt, ...)
{
    va_list ap;
    fputs("qupdate: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

static void must(int error, const char *what)
{
    if (error)
        die("%s: %s", what, qu_sign_error_text(error));
}

/* A small file, with a NUL after it; NULL if it isn't there */
static unsigned char *slurp_if(const char *name, size_t max, size_t *n)
{
    FILE *f = fopen(name, "rb");
    unsigned char *b;
    if (!f) {
        if (errno == ENOENT)
            return NULL;
        die("%s: %s", name, strerror(errno));
    }
    setvbuf(f, NULL, _IONBF, 0); /* no second copy: it may be a pass phrase */
    b = malloc(max + 2);
    if (!b)
        die("out of memory");
    *n = fread(b, 1, max + 1, f);
    if (ferror(f))
        die("%s can't be read", name);
    fclose(f);
    if (*n > max)
        die("%s is too large", name);
    b[*n] = 0;
    return b;
}

static unsigned char *slurp(const char *name, size_t max, size_t *n)
{
    unsigned char *b = slurp_if(name, max, n);
    if (!b)
        die("no %s", name);
    return b;
}

static char *join(const char *a, const char *b)
{
    const size_t n = strlen(a) + strlen(b) + 1;
    char *s = malloc(n);
    if (!s)
        die("out of memory");
    snprintf(s, n, "%s%s", a, b);
    return s;
}

static int put_all(int fd, const unsigned char *p, size_t n)
{
    while (n) {
        const int w = (int)write(fd, p, (unsigned)n);
        if (w <= 0)
            return -1;
        p += w;
        n -= (size_t)w;
    }
    return fsync(fd);
}

/* A new file, never over another one */
static void create(const char *name, const void *data, size_t n, int mode)
{
    const int fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_BINARY, mode);
    if (fd < 0)
        die("%s: %s", name, errno == EEXIST ? "is there already" : strerror(errno));
    if (put_all(fd, data, n) | close(fd)) {
        remove(name);
        die("%s can't be written", name);
    }
}

/* The whole new file or the old one, also if we are stopped halfway */
static void replace(const char *name, const void *data, size_t n)
{
    char *tmp = join(name, ".qupdate-new");
    remove(tmp);
    create(tmp, data, n, 0644);
#ifdef _WIN32
    if (!MoveFileExA(tmp, name, MOVEFILE_REPLACE_EXISTING))
#else
    if (rename(tmp, name))
#endif
        die("%s can't be written", name);
    free(tmp);
}

/* ---- pass phrases ---- */

static void wipe(void *p, size_t n)
{
    volatile unsigned char *v = p;
    while (n--)
        *v++ = 0;
}

static size_t ask(const char *prompt, char *out, size_t cap)
{
    size_t n = 0;
#ifdef _WIN32
    int c;
    if (!_isatty(_fileno(stdin)))
        die("a pass phrase is needed and there is no terminal: --pass-file, --pass-env");
    _cputs(prompt);
    while ((c = _getch()) != '\r' && c != '\n') {
        if (c == 3)
            exit(1);
        if (c == '\b')
            n -= n > 0;
        else if (n < cap)
            out[n++] = (char)c;
    }
    _cputs("\r\n");
#else
    struct termios old, quiet;
    char c;
    const int fd = open("/dev/tty", O_RDWR | O_NOCTTY);
    if (fd < 0 || tcgetattr(fd, &old))
        die("a pass phrase is needed and there is no terminal: --pass-file, --pass-env");
    quiet = old;
    /* Ctrl-C is a letter that ends the line: no way to leave with typing still hidden */
    quiet.c_lflag &= ~(tcflag_t)(ECHO | ISIG);
    quiet.c_lflag |= ICANON;
    quiet.c_cc[VEOL] = 3;
    if (tcsetattr(fd, TCSAFLUSH, &quiet) || write(fd, prompt, strlen(prompt)) < 0)
        die("the terminal can't be used");
    while (read(fd, &c, 1) == 1 && c != '\n') {
        if (c == 3) {
            tcsetattr(fd, TCSAFLUSH, &old);
            exit(1);
        }
        if (n < cap)
            out[n++] = c;
    }
    tcsetattr(fd, TCSAFLUSH, &old);
    if (write(fd, "\n", 1) < 0) {}
    close(fd);
#endif
    return n;
}

static size_t passphrase(int i, int is_new, char *out, size_t cap)
{
    const char *env = o.pass_env[i] ? o.pass_env[i] : "QU_PASSPHRASE", *v;
    size_t n;
    if (o.pass_file[i]) {
        unsigned char *b = slurp(o.pass_file[i], cap, &n);
        while (n && (b[n - 1] == '\n' || b[n - 1] == '\r')) /* editors add a line end */
            n--;
        memcpy(out, b, n);
        wipe(b, cap);
        free(b);
        return n;
    }
    v = getenv(env);
    if (o.pass_env[i] && !v)
        die("the variable %s isn't set", env);
    if (v && *v) {
        n = strlen(v);
        if (n > cap)
            die("the pass phrase is too long");
        memcpy(out, v, n);
        return n;
    }
    if (!is_new) {
        char *prompt = join("Pass phrase for ", o.key[i]), *p2 = join(prompt, ": ");
        n = ask(p2, out, cap);
        free(prompt);
        free(p2);
    } else {
        char again[1024];
        n = ask("Pass phrase for the new key, 20 characters or more: ", out, cap);
        if (n < QU_PASS_MIN)
            die("that is too short; nothing was made");
        if (ask("Once more: ", again, sizeof again) != n || memcmp(again, out, n))
            die("the two weren't the same; nothing was made");
        wipe(again, sizeof again);
    }
    return n;
}

static struct qu_key *open_key(int i)
{
    char pass[1024];
    size_t n;
    unsigned char *text = slurp(o.key[i], QU_KEY_FILE_MAX, &n);
    const size_t pass_n = passphrase(i, 0, pass, sizeof pass);
    struct qu_key *k;
    const int r = qu_key_open((char *)text, n, pass, pass_n, &k);
    wipe(pass, sizeof pass);
    must(r, o.key[i]);
    free(text);
    return k;
}

/* ---- what is signed ---- */

struct content {
    unsigned char *data;
    size_t n;
};

static void show_id(const unsigned char *id, int n)
{
    int i;
    for (i = 0; i < n; i++)
        printf("%02x", id[i]);
}

/* A program that reads its trusted keys from a signed file believes such a list, whatever its name */
static void trusted_keys(const char *file, const struct content *c)
{
    unsigned char ids[2][QU_KEY_ID_BYTES];
    int i, n;
    if (!o.signing)
        return;
    if (c->n < 4 || memcmp(c->data, "QUK1", 4)) {
        if (o.trusted_keys)
            die("%s holds no trusted keys", file);
        return;
    }
    if (!o.trusted_keys)
        die("%s is a list of trusted keys: whoever is in it may sign from then on. If that is what you"
            " mean, look at it with \"show\" and use --trusted-keys", file);
    n = qu_keys_ids(c->data, c->n, ids);
    if (n < 0)
        die("%s is damaged, or lacks a required part: no program could go on from it", file);
    for (i = 0; i < n; i++) {
        printf("%s: trusts ", file);
        show_id(ids[i], QU_KEY_ID_BYTES);
        printf("%s\n", i ? ", next" : ", in use");
    }
}

static struct content content_of(const char *file)
{
    struct content c;
    struct qu_release r;
    struct qu_hash *h;
    unsigned char buf[65536];
    size_t n;
    FILE *f;
    int len;
    if (o.release[0] && o.rest_n > 1 && !o.many)
        die("--release: one FILE. Signed as the same release, one could stand in for the other");
    if (!o.release[0]) {
        c.data = slurp(file, QU_CONTENT_MAX, &c.n);
        /* It would be as good as a real one, for a download nobody looked at */
        if (c.n >= 15 && !memcmp(c.data, "signed-release ", 15))
            die("%s looks like the lines of a release: use --release on the download itself", file);
        trusted_keys(file, &c);
        return c;
    }
    r.product = o.release[0];
    r.version = o.release[1];
    r.platform = o.release[2];
    r.size = 0;
    f = fopen(file, "rb");
    if (!f)
        die("%s: %s", file, strerror(errno));
    h = qu_hash_new();
    if (!h)
        die("out of memory");
    while ((n = fread(buf, 1, sizeof buf, f))) {
        qu_hash_add(h, buf, n);
        r.size += n;
    }
    if (ferror(f) || qu_hash_end(h, r.sha256))
        die("%s can't be read", file);
    fclose(f);
    c.data = malloc(QU_RELEASE_TEXT_MAX);
    if (!c.data)
        die("out of memory");
    len = qu_release_text(&r, (char *)c.data, QU_RELEASE_TEXT_MAX);
    if (len < 0)
        die("%s is empty, or product, version or platform can't be used", file);
    c.n = (size_t)len;
    return c;
}

/* FILE.sig: with --release the lines come first. Returns the length of the signature in sig. */
static size_t read_sig(const char *name, const struct content *c, unsigned char *sig, int needed)
{
    const size_t skip = o.release[0] ? c->n : 0;
    size_t n;
    unsigned char *b = needed ? slurp(name, QU_RELEASE_MAX, &n) : slurp_if(name, QU_RELEASE_MAX, &n);
    if (!b)
        return 0;
    if (!needed && !o.add)
        die("%s is there already: --add puts another signature into it", name);
    if (n < skip || memcmp(b, c->data, skip))
        die("%s is for something else than this file and release", name);
    n -= skip;
    if (n > QU_SIGNATURE_MAX)
        die("%s is too large", name);
    memcpy(sig, b + skip, n);
    free(b);
    if (!n)
        die("%s holds no signature", name);
    return n;
}

static void write_sig(const char *name, const struct content *c, const unsigned char *sig, size_t n)
{
    unsigned char *b = malloc(QU_RELEASE_MAX);
    const size_t skip = o.release[0] ? c->n : 0;
    if (!b)
        die("out of memory");
    memcpy(b, c->data, skip);
    memcpy(b + skip, sig, n);
    replace(name, b, skip + n);
    free(b);
}

static size_t key_of(const char *pub, unsigned char blob[QU_KEYS_MAX])
{
    size_t n, blob_n;
    unsigned char *text = slurp(pub, QU_KEY_FILE_MAX, &n);
    must(qu_keys_make((char *)text, n, NULL, 0, blob, &blob_n), pub);
    free(text);
    return blob_n;
}

/* Before anything goes behind it: is the signature that is there over this content? The lines of a
 * release say so themselves (read_sig); otherwise a key that made part of it has to. */
static void check_first(const char *name, const struct content *c, const unsigned char *sig,
                        size_t n)
{
    unsigned char blob[QU_KEYS_MAX], sha256[32], id[QU_ID_BYTES];
    struct qu_keys k;
    struct qu_records r;
    int p, i, j, good = 0;
    if (!n || o.release[0])
        return;
    if (qu_c_sha256(c->data, c->n, sha256) || qu_read_signature(sig, n, &r))
        die("%s is damaged", name);
    for (p = 0; p < o.pub_n; p++) {
        if (qu_read_keys(blob, key_of(o.pub[p], blob), &k))
            die("%s is damaged", o.pub[p]);
        for (i = 0; i < k.key[0].n; i++)
            for (j = 0; j < r.n; j++) {
                const struct qu_record *part = &k.key[0].r[i], *s = &r.r[j];
                const struct qu_kind *kind = qu_kind_of(part->kind);
                if (!kind || s->kind != part->kind || qu_part_id(part->kind, part->data, id)
                    || memcmp(id, s->id, sizeof id))
                    continue;
                if (part->data.n != kind->pub || s->data.n < kind->sig_min
                    || s->data.n > kind->sig_max
                    || kind->check(part->data.p, c->data, c->n, sha256, s->data.p, s->data.n) != 1)
                    die("%s doesn't fit this file: it was signed before the file changed", name);
                good++;
            }
    }
    if (!good)
        die("--add: --pub FIRST.pub is needed, the key %s was signed with", name);
}

/* ---- commands ---- */

static void newkey(void)
{
    static char secret[QU_KEY_FILE_MAX], pub[QU_KEY_FILE_MAX];
    char pass[1024], *a, *b;
    size_t n;
    int r;
    struct qu_key *k;
    if (o.rest_n != 1)
        die("newkey: one NAME");
    a = join(o.rest[0], ".key");
    b = join(o.rest[0], ".pub");
    if (fopen(a, "rb") || fopen(b, "rb"))
        die("%s or %s is there already", a, b);
    n = passphrase(0, 1, pass, sizeof pass);
    r = qu_key_new(o.only, pass, n, secret, pub);
    /* The finished text has to open before it counts */
    if (!r) {
        r = qu_key_open(secret, strlen(secret), pass, n, &k);
        if (!r)
            qu_key_close(k);
    }
    wipe(pass, sizeof pass);
    must(r, "newkey");
    create(a, secret, strlen(secret), 0600);
    create(b, pub, strlen(pub), 0644);
    printf("%s  secret: keep it and its pass phrase apart, and more than one copy\n%s  public\n", a,
           b);
}

static void checkkey(void)
{
    static char pub[QU_KEY_FILE_MAX];
    unsigned char sig[QU_SIGNATURE_MAX], a[QU_KEYS_MAX], b[QU_KEYS_MAX];
    size_t n = 0, an, bn, fn;
    unsigned char *file;
    struct qu_key *k;
    if (o.rest_n < 1 || o.rest_n > 2)
        die("checkkey: NAME.key [NAME.pub]");
    o.key[0] = o.rest[0];
    k = open_key(0);
    must(qu_key_sign(k, "a test", 6, sig, &n), o.key[0]);
    must(qu_key_public(k, pub), o.key[0]);
    qu_key_close(k);
    must(qu_keys_make(pub, strlen(pub), NULL, 0, a, &an), o.key[0]);
    if (qu_verify_all("a test", 6, sig, n, a, an, NULL) != QU_GOOD)
        die("%s doesn't sign", o.key[0]);
    if (o.rest_n == 2) {
        file = slurp(o.rest[1], QU_KEY_FILE_MAX, &fn);
        must(qu_keys_make((char *)file, fn, NULL, 0, b, &bn), o.rest[1]);
        if (an != bn || memcmp(a, b, an))
            die("%s is whole, but %s belongs to another key", o.key[0], o.rest[1]);
    }
    printf("%s: good\n", o.key[0]);
}

static void sign(void)
{
    struct qu_key *k[KEYS];
    unsigned char sig[QU_SIGNATURE_MAX];
    int i, j;
    if (!o.key_n || !o.rest_n)
        die("sign: --key NAME.key FILE...");
    for (i = 0; i < o.key_n; i++)
        k[i] = open_key(i);
    for (j = 0; j < o.rest_n; j++) {
        const struct content c = content_of(o.rest[j]);
        char *name = join(o.rest[j], ".sig");
        size_t n = read_sig(name, &c, sig, 0);
        check_first(name, &c, sig, n);
        for (i = 0; i < o.key_n; i++)
            must(qu_key_sign(k[i], c.data, c.n, sig, &n), o.rest[j]);
        write_sig(name, &c, sig, n);
        printf("%s\n", name);
        free(name);
        free(c.data);
    }
    for (i = 0; i < o.key_n; i++)
        qu_key_close(k[i]);
}

static size_t trusted(unsigned char keys[QU_KEYS_MAX])
{
    unsigned char *a, *b = NULL;
    size_t an, bn = 0, n;
    if (o.keys && o.pub_n)
        die("--pub or --keys, not both");
    if (o.keys) {
        a = slurp(o.keys, QU_KEYS_MAX, &n);
        memcpy(keys, a, n);
    } else {
        if (!o.pub_n)
            die("--pub NAME.pub or --keys KEYS is needed");
        a = slurp(o.pub[0], QU_KEY_FILE_MAX, &an);
        if (o.pub_n == 2)
            b = slurp(o.pub[1], QU_KEY_FILE_MAX, &bn);
        must(qu_keys_make((char *)a, an, (char *)b, bn, keys, &n), "the public keys");
        free(b);
    }
    free(a);
    return n;
}

static int verify(void)
{
    unsigned char keys[QU_KEYS_MAX], sig[QU_SIGNATURE_MAX];
    const size_t keys_n = trusted(keys);
    int j, bad = 0;
    if (!o.rest_n)
        die("verify: which FILE?");
    for (j = 0; j < o.rest_n; j++) {
        const struct content c = content_of(o.rest[j]);
        char *name = join(o.rest[j], ".sig");
        const size_t n = read_sig(name, &c, sig, 1);
        int which;
        const int r = qu_verify_all(c.data, c.n, sig, n, keys, keys_n, &which);
        printf("%s: %s%s\n", o.rest[j], qu_result_text(r),
               r ? "" : which ? ", by the next key" : o.pub_n == 1 ? "" : ", by the key in use");
        bad |= r != QU_GOOD;
        free(name);
        free(c.data);
    }
    return bad;
}

/* An OUT that was forgotten would be a key file */
static void may_replace(const char *name)
{
    static const char ours[] = "/* Trusted keys, made by";
    char b[sizeof ours] = {0};
    FILE *f = fopen(name, "rb");
    size_t n;
    if (!f && errno == ENOENT)
        return;
    if (!f)
        die("%s: %s", name, strerror(errno));
    n = fread(b, 1, sizeof b - 1, f);
    fclose(f);
    if (n && memcmp(b, "QUK1", 4) && strcmp(b, ours))
        die("%s is there and holds no trusted keys: not overwritten", name);
}

static const char *name_of(unsigned kind)
{
    const struct qu_kind *k = qu_kind_of(kind);
    return k ? k->name : "";
}

static void warn_kinds(const unsigned char *b, size_t n)
{
    struct qu_keys k;
    int i, j;
    if (qu_read_keys(b, n, &k))
        die("the public keys are damaged");
    for (j = 0; j < k.n; j++)
        for (i = 0; qu_kind_name(i); i++) {
            int have = 0, p;
            for (p = 0; p < k.key[j].n; p++)
                have |= !strcmp(name_of(k.key[j].r[p].kind), qu_kind_name(i));
            if (!have)
                fprintf(stderr, "qupdate: note: %s has no %s part: only for programs built not to"
                                " require it (QU_REQUIRE)\n", o.pub[j], qu_kind_name(i));
        }
}

static void keys(void)
{
    unsigned char b[QU_KEYS_MAX];
    size_t n, i, cap;
    char *text;
    int at;
    if (o.rest_n < 2 || o.rest_n > 3)
        die("keys: OUT USE.pub [NEXT.pub]");
    o.pub[0] = o.rest[1];
    o.pub[1] = o.rest_n == 3 ? o.rest[2] : NULL;
    o.pub_n = o.rest_n - 1;
    n = trusted(b);
    may_replace(o.rest[0]);
    warn_kinds(b, n);
    if (!o.c_name) {
        replace(o.rest[0], b, n);
        return;
    }
    for (i = 0; o.c_name[i]; i++)
        if (!strchr("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789", o.c_name[i]))
            die("%s is no name for a C array", o.c_name);
    cap = 8 * n + 1024 + i;
    text = malloc(cap);
    if (!text)
        die("out of memory");
    at = snprintf(text, cap, "/* Trusted keys, made by \"qupdate keys\". Not secret. */\n"
                       "static const unsigned char %s[] = {", o.c_name);
    for (i = 0; i < n; i++)
        at += snprintf(text + at, cap - (size_t)at, "%s0x%02x,", i % 16 ? " " : "\n    ", b[i]);
    at += snprintf(text + at, cap - (size_t)at, "\n};\n");
    replace(o.rest[0], text, (size_t)at);
    free(text);
}

static void show_kind(unsigned kind)
{
    const struct qu_kind *k = qu_kind_of(kind);
    if (k)
        printf("%s", k->name);
    else
        printf("kind %u, not known here", kind);
}

static void show_keys(const unsigned char *b, size_t n)
{
    struct qu_keys k;
    unsigned char ids[2][QU_KEY_ID_BYTES];
    int i, j;
    if (qu_read_keys(b, n, &k))
        die("damaged");
    if (qu_keys_ids(b, n, ids)) {}
    for (j = 0; j < k.n; j++) {
        printf("key ");
        show_id(ids[j], QU_KEY_ID_BYTES);
        printf("%s\n", k.n == 2 ? j ? ", next" : ", in use" : "");
        for (i = 0; i < k.key[j].n; i++) {
            unsigned char id[QU_ID_BYTES];
            printf("  part ");
            if (qu_part_id(k.key[j].r[i].kind, k.key[j].r[i].data, id))
                memset(id, 0, sizeof id);
            show_id(id, sizeof id);
            printf("  ");
            show_kind(k.key[j].r[i].kind);
            printf("\n");
        }
    }
}

static void show(void)
{
    static const char head[] = "signed-release 1\n";
    size_t n, at = 0, keys_n;
    unsigned char *b, k[QU_KEYS_MAX];
    struct qu_records r;
    int i;
    if (o.rest_n != 1)
        die("show: one FILE");
    b = slurp(o.rest[0], QU_KEY_FILE_MAX, &n);
    if (n > sizeof head && !memcmp(b, head, sizeof head - 1)) {
        for (i = 0; at < n && i < 6; at++) {
            putchar((b[at] >= 0x20 && b[at] != 0x7f) || b[at] == '\n' ? b[at] : '?');
            i += b[at] == '\n';
        }
    }
    if (!qu_read_signature(b + at, n - at, &r)) {
        for (i = 0; i < r.n; i++) {
            printf("signature by part ");
            show_id(r.r[i].id, QU_ID_BYTES);
            printf("  ");
            show_kind(r.r[i].kind);
            printf(", %u bytes\n", (unsigned)r.r[i].data.n);
        }
        printf("(shown, not checked: verify does that)\n");
    } else if (n > 4 && !memcmp(b, "QUK1", 4)) {
        show_keys(b, n);
    } else if (!qu_keys_make((char *)b, n, NULL, 0, k, &keys_n)) {
        printf("public key\n");
        show_keys(k, keys_n);
    } else if (strstr((char *)b, "QUPDATE SECRET KEY")) {
        printf("secret key, encrypted: checkkey opens it\n");
    } else {
        die("%s is none of our files, or damaged", o.rest[0]);
    }
}

/* KIND=FILE */
static char *kind_and_file(const char *arg, const char **file)
{
    const char *eq = strchr(arg, '=');
    char *kind;
    int i;
    if (!eq)
        die("%s: KIND=FILE is needed", arg);
    kind = join(arg, "");
    kind[eq - arg] = 0;
    for (i = 0; qu_kind_name(i); i++)
        if (!strcmp(kind, qu_kind_name(i))) {
            *file = eq + 1;
            return kind;
        }
    die("no kind %s; there are p-256 and ml-dsa-65", kind);
}

static void makepub(void)
{
    static char pub[QU_KEY_FILE_MAX];
    int i;
    if (o.rest_n < 2)
        die("makepub: OUT.pub KIND=PUBLICKEY...");
    for (i = 1; i < o.rest_n; i++) {
        const char *file;
        size_t n;
        char *kind = kind_and_file(o.rest[i], &file);
        unsigned char *b = slurp(file, QU_KEY_FILE_MAX, &n);
        must(qu_public_add(pub, kind, b, n), file);
        free(b);
        free(kind);
    }
    create(o.rest[0], pub, strlen(pub), 0644);
    printf("%s\n", o.rest[0]);
}

static void tosign(void)
{
    unsigned char out[QU_TO_SIGN_MAX];
    unsigned char *pub;
    struct content c;
    size_t pub_n;
    int i, d;
    if (o.pub_n != 1 || o.rest_n != 1)
        die("tosign: --pub NAME.pub FILE");
    pub = slurp(o.pub[0], QU_KEY_FILE_MAX, &pub_n);
    c = content_of(o.rest[0]);
    for (i = 0; qu_kind_name(i); i++)
        for (d = 0; d < 2; d++) {
            size_t n = sizeof out;
            char *a = join(o.rest[0], "."), *b = join(a, qu_kind_name(i)),
                 *name = join(b, d ? ".digest" : ".message");
            const int r = qu_to_sign((char *)pub, pub_n, qu_kind_name(i), d, c.data, c.n, out, &n);
            if (r != QU_SIGN_KIND) {
                must(r, o.pub[0]);
                replace(name, out, n);
                printf("%s\n", name);
            }
            free(a);
            free(b);
            free(name);
        }
}

static void attach(void)
{
    unsigned char sig[QU_SIGNATURE_MAX];
    unsigned char *pub;
    struct content c;
    size_t pub_n, n;
    char *name;
    int i;
    if (o.pub_n < 1 || o.rest_n < 2)
        die("attach: --pub NAME.pub FILE KIND=SIGNATURE...");
    pub = slurp(o.pub[0], QU_KEY_FILE_MAX, &pub_n);
    c = content_of(o.rest[0]);
    name = join(o.rest[0], ".sig");
    n = read_sig(name, &c, sig, 0);
    check_first(name, &c, sig, n);
    for (i = 1; i < o.rest_n; i++) {
        const char *file;
        size_t raw_n;
        char *kind = kind_and_file(o.rest[i], &file);
        unsigned char *raw = slurp(file, QU_RAW_SIGNATURE_MAX, &raw_n);
        must(qu_attach((char *)pub, pub_n, kind, raw, raw_n, c.data, c.n, sig, &n), file);
        free(raw);
        free(kind);
    }
    write_sig(name, &c, sig, n);
    printf("%s\n", name);
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        void (*run)(void);
    } COMMANDS[] = {{"newkey", newkey}, {"checkkey", checkkey}, {"sign", sign}, {"keys", keys},
                    {"show", show}, {"makepub", makepub}, {"tosign", tosign}, {"attach", attach}};
    size_t c;
    int i, options = 1;
    if (argc < 3) {
        fputs(USAGE, stderr);
        return 2;
    }
    o.rest = calloc((size_t)argc, sizeof *o.rest);
    if (!o.rest)
        die("out of memory");
    for (i = 2; i < argc; i++) {
        const char *a = argv[i];
        const int left = argc - i - 1, k = o.key_n ? o.key_n - 1 : 0;
        if (!options || a[0] != '-') {
            o.rest[o.rest_n++] = a;
        } else if (!strcmp(a, "--")) {
            options = 0;
        } else if (!strcmp(a, "--add")) {
            o.add = 1;
        } else if (!strcmp(a, "--trusted-keys")) {
            o.trusted_keys = 1;
        } else if (!strcmp(a, "--release") && left >= 3) {
            o.release[0] = argv[++i];
            o.release[1] = argv[++i];
            o.release[2] = argv[++i];
        } else if (left < 1) {
            die("%s: something is missing after it, or there is no such option", a);
        } else if (!strcmp(a, "--key") && o.key_n < KEYS) {
            o.key[o.key_n++] = argv[++i];
        } else if (!strcmp(a, "--pub") && o.pub_n < KEYS) {
            o.pub[o.pub_n++] = argv[++i];
        } else if (!strcmp(a, "--pass-file")) {
            o.pass_file[k] = argv[++i];
        } else if (!strcmp(a, "--pass-env")) {
            o.pass_env[k] = argv[++i];
        } else if (!strcmp(a, "--keys")) {
            o.keys = argv[++i];
        } else if (!strcmp(a, "--only")) {
            o.only = argv[++i];
        } else if (!strcmp(a, "--c")) {
            o.c_name = argv[++i];
        } else {
            die("no option %s, or too many of it", a);
        }
    }
    o.signing = !strcmp(argv[1], "sign") || !strcmp(argv[1], "tosign") || !strcmp(argv[1], "attach");
    o.many = !strcmp(argv[1], "attach"); /* FILE and its signatures */
    if (!strcmp(argv[1], "verify"))
        return verify();
    for (c = 0; c < sizeof COMMANDS / sizeof *COMMANDS; c++)
        if (!strcmp(argv[1], COMMANDS[c].name)) {
            COMMANDS[c].run();
            return 0;
        }
    fputs(USAGE, stderr);
    return 2;
}
