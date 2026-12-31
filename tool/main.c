/* qupdate - make keys, sign, verify. docs/SIGNING.md explains when to use what.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef _GNU_SOURCE /* O_CLOEXEC and others, also with -std=c11 */
#define _GNU_SOURCE
#endif
#define _FILE_OFFSET_BITS 64 /* files of 2 GB and more on 32-bit Linux */
#include "../src/blob.h"
#include "../src/crypto.h"
#include "qupdate_sign.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <conio.h>
#include <io.h>
#include <process.h>
#include <windows.h>
#define open _open
#define write _write
#define close _close
#define fsync _commit
#define getpid _getpid
#define unlink _unlink
#else
#include <sys/file.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#define O_BINARY 0
_Static_assert(sizeof(off_t) >= 8, "files of 2 GB: _FILE_OFFSET_BITS came too late");
#endif

static const char USAGE[] =
    "usage:\n"
    "  qupdate newkey NAME [--only KIND[+KIND]] [PASS]\n"
    "      makes NAME.key (secret, encrypted with the pass phrase) and NAME.pub\n"
    "  qupdate checkkey NAME.key [NAME.pub] [PASS]\n"
    "      opens the key and tries it: is this copy whole?\n"
    "  qupdate sign --key NAME.key [PASS] [--key OTHER.key [PASS]] [--add]\n"
    "                     [--trusted-keys] FILE... | --release PRODUCT VERSION PLATFORM FILE\n"
    "      writes FILE.sig. --add: puts the signatures behind those already in it; without "
    "--release\n"
    "      it needs --pub FIRST.pub, to see that those are for the same content.\n"
    "      --trusted-keys: FILE is a list of trusted keys, and programs may believe it from now "
    "on\n"
    "  qupdate verify --pub NAME.pub [--pub NEXT.pub] | --keys KEYS\n"
    "                     FILE... | --release PRODUCT VERSION PLATFORM FILE\n"
    "  qupdate keys OUT [--c-array NAME] USE.pub [NEXT.pub]\n"
    "      the trusted keys a program checks with; --c-array: as a C array of that name\n"
    "  qupdate show FILE\n"
    "      what a signature, key, or trusted keys file holds\n"
    "with a key in a key service:\n"
    "  qupdate makepub OUT.pub KIND=PUBLICKEY...\n"
    "  qupdate tosign --pub NAME.pub [--release ...] FILE\n"
    "      writes FILE.KIND.message, and for ml-dsa-87 a .digest: sign one or the other\n"
    "  qupdate attach --pub NAME.pub [--add [--pub FIRST.pub]] [--release ...] FILE "
    "KIND=SIGNATURE...\n"
    "\n"
    "PASS: --pass-file FILE or --pass-env VARIABLE, for the key before it. Otherwise the variable\n"
    "QU_PASSPHRASE is used if it is set, or the terminal asks. KIND: ml-dsa-87 or "
    "slh-dsa-sha2-128s.\n"
    "--release: signs a few lines that name FILE's product, version, platform, size and SHA-256.\n"
    "Without it FILE itself is what is signed, up to 64 KB.\n";

/* The options, for what each command takes */
enum {
    KEY = 1,
    PASS = 2,
    PUB = 4,
    ADD = 8,
    RELEASE = 16,
    TRUSTED = 32,
    IN_FORCE = 64,
    ONLY = 128,
    C_NAME = 256
};

#define KEYS 2
static struct {
    const char *key[KEYS], *pass_file[KEYS], *pass_env[KEYS], *pub[KEYS];
    int key_n, pub_n, add, trusted_keys, signing, many, bad;
    const char *keys, *only, *c_name;
    const char *release[3];
    const char **rest;
    int rest_n;
} o;

/* New files of ours that don't count yet: die() takes them away again */
static const char *unfinished[2 * QU_RECORDS_MAX + 2];
static int unfinished_n;

#ifdef __GNUC__
__attribute__((format(printf, 1, 2)))
#endif
static _Noreturn void die(const char *fmt, ...)
{
    va_list ap;
    while (unfinished_n) /* first: writing to a closed pipe can end us */
        (void)unlink(unfinished[--unfinished_n]);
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
    if (setvbuf(f, NULL, _IONBF, 0)) /* no second copy: it may be a pass phrase */
        die("%s can't be read", name);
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
#ifdef F_FULLFSYNC /* macOS: fsync leaves it in the disk's own memory */
    if (!fcntl(fd, F_FULLFSYNC))
        return 0;
#endif
    return fsync(fd);
}

/* Into a new file that is open and nobody else's. It goes away again if we die() */
static void fill(int fd, const char *name, const void *data, size_t n)
{
    int failed;
    if (unfinished_n == sizeof unfinished / sizeof *unfinished) {
        close(fd);
        unlink(name);
        die("too many files");
    }
    unfinished[unfinished_n++] = name;
    failed = put_all(fd, data, n);
    if (close(fd) || failed)
        die("%s can't be written", name);
}

/* Never over another one */
static void create(const char *name, const void *data, size_t n, int mode)
{
    const int fd = open(name, O_WRONLY | O_CREAT | O_EXCL | O_BINARY, mode);
    if (fd < 0)
        die("%s: %s", name, errno == EEXIST ? "is there already" : strerror(errno));
    fill(fd, name, data, n);
}

/* What NAME will be, under a name beside it that nobody has. Free it when it is moved */
static char *stage(const char *name, const void *data, size_t n)
{
    int i;
    for (i = 0; i < 1000; i++) {
        char mine[60], *tmp;
        int fd;
        snprintf(mine, sizeof mine, ".qupdate-new-%ld-%d", (long)getpid(), i);
        tmp = join(name, mine);
        fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_BINARY, 0644);
        if (fd >= 0) {
            fill(fd, tmp, data, n);
            return tmp;
        }
        if (errno != EEXIST)
            die("%s: %s", name, strerror(errno));
        free(tmp);
    }
    die("%s: too many files of runs that were stopped are beside it", name);
}

static void move(const char *tmp, const char *name)
{
#ifdef _WIN32
    if (!MoveFileExA(tmp, name, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
#else
    if (rename(tmp, name))
#endif
        die("%s can't be written", name);
}

/* All new files have their names. On the disk too, so that a power cut doesn't take them back; a
 * filesystem that can't promise it is no error */
static void finished(const char *name)
{
    unfinished_n = 0;
#ifndef _WIN32
    char *dir = join(name, ""), *slash = strrchr(dir, '/');
    int fd;
    if (slash)
        slash[1] = 0;
    fd = open(slash ? dir : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd >= 0) {
        if (fsync(fd) && errno == EIO)
            fprintf(stderr, "qupdate: note: the disk failed: look whether %s is still there\n",
                    name);
        close(fd);
    }
    free(dir);
#else
    (void)name;
#endif
}

/* The whole new file or the old one, also if we are stopped halfway */
static void replace(const char *name, const void *data, size_t n)
{
    char *tmp = stage(name, data, n);
    move(tmp, name);
    finished(name);
    free(tmp);
}

/* A pipe, a folder: to open one can wait for ever, or take it from who reads it next */
static int no_file(const char *name)
{
    struct stat st;
    return !stat(name, &st) && (st.st_mode & S_IFMT) != S_IFREG;
}

/* From reading FILE to writing FILE.sig, one of us at a time: or two that add to it would lose
 * one's signature. The lock is on FILE, which stays, and goes with the program. -1: none to be had
 * (a pipe, a filesystem without locks). That is enough for a new FILE.sig, but not if it is needed:
 * for
 * --add, and for the files of tosign, which belong together */
static int lock(const char *file, int needed)
{
    int tries, note = 1; /* (none for a pipe: nobody else gets the same content) */
#ifdef _WIN32
    const int fd = open(file, O_RDONLY | O_BINARY);
#else
    const int pipe = no_file(file), fd = pipe ? -1 : open(file, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (pipe || (fd < 0 && errno == ENOENT && !needed)) /* (who reads it will say so) */
        note = 0;
#endif
    for (tries = 0; fd >= 0; tries++) {
#ifdef _WIN32
        OVERLAPPED past = {0}; /* a byte that no file has: others may go on reading this one */
        past.OffsetHigh = 0x40000000;
        if (LockFileEx((HANDLE)_get_osfhandle(fd),
                       LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &past))
            return fd;
        if (GetLastError() != ERROR_LOCK_VIOLATION && GetLastError() != ERROR_IO_PENDING)
            break;
        Sleep(100);
#else
        const struct timespec moment = {0, 100000000};
        if (!flock(fd, LOCK_EX | LOCK_NB))
            return fd;
        if (errno != EWOULDBLOCK && errno != EINTR)
            break;
        nanosleep(&moment, NULL);
#endif
        if (tries == 300)
            die("%s is being signed by another run", file);
    }
    if (needed && fd < 0 && note)
        die("%s: %s", file, strerror(errno));
    if (needed)
        die("%s can't be locked, and another run could get in between. Do it on a copy of all "
            "files,"
            " on a disk with locks",
            file);
    if (note)
        fprintf(stderr, "qupdate: note: %s can't be locked: sign it with one run at a time\n",
                file);
    if (fd >= 0)
        close(fd);
    return -1;
}

static void unlock(int fd)
{
    if (fd >= 0)
        close(fd);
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
    int whole = 1;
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
        else
            whole = 0;
    }
    _cputs("\r\n");
#else
    struct termios old, quiet;
    ssize_t r;
    int stop = 0, back;
    char c;
    const int fd = open("/dev/tty", O_RDWR | O_NOCTTY);
    if (fd < 0 || tcgetattr(fd, &old))
        die("a pass phrase is needed and there is no terminal: --pass-file, --pass-env");
    quiet = old;
    /* Ctrl-C is a letter that ends the line: no way to leave with typing still hidden */
    quiet.c_lflag &= ~(tcflag_t)(ECHO | ISIG);
    quiet.c_lflag |= ICANON;
    quiet.c_cc[VEOL] = 3;
    /* From here to `back` there is no other way out */
    r = tcsetattr(fd, TCSAFLUSH, &quiet) ? -1 : write(fd, prompt, strlen(prompt));
    while (r >= 0 && (r = read(fd, &c, 1)) == 1 && c != '\n') {
        stop = c == 3;
        if (stop)
            break;
        if (n < cap)
            out[n++] = c;
        else
            whole = 0;
    }
    back = tcsetattr(fd, TCSAFLUSH, &old);
    if (back)
        fputs("qupdate: the terminal may still hide what you type: stty echo\n", stderr);
    if (stop)
        exit(1);
    if (r < 0 || write(fd, "\n", 1) < 0)
        die("the terminal can't be used");
    close(fd);
#endif
    if (!whole)
        die("the pass phrase is too long");
    return n;
}

/* Editors, and whoever puts a file into a variable, add a line end */
static size_t without_line_end(const char *b, size_t n)
{
    while (n && (b[n - 1] == '\n' || b[n - 1] == '\r'))
        n--;
    return n;
}

static size_t passphrase(int i, int is_new, char *out, size_t cap)
{
    const char *env = o.pass_env[i] ? o.pass_env[i] : "QU_PASSPHRASE", *v;
    size_t n;
    if (o.pass_file[i]) {
        unsigned char *b = slurp(o.pass_file[i], cap + 2, &n); /* 2: a line end */
        n = without_line_end((char *)b, n);
        if (n > cap)
            die("the pass phrase is too long");
        memcpy(out, b, n);
        wipe(b, cap + 2);
        free(b);
        return n;
    }
    v = getenv(env);
    if (o.pass_env[i] && !v)
        die("the variable %s isn't set", env);
    if (v && *v) {
        n = without_line_end(v, strlen(v));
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
        n = ask("Pass phrase for the new key, 20 bytes or more (a plain letter is one): ", out,
                cap);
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

/* A program that reads its trusted keys from a signed file believes such a list, whatever its name
 */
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
        die("%s is a list of trusted keys: whoever is in it may sign from then on. If that is what "
            "you"
            " mean, look at it with \"show\" and use --trusted-keys",
            file);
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
    int len, failed;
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
    while ((n = fread(buf, 1, sizeof buf, f)) && n <= UINT64_MAX - r.size) {
        qu_hash_add(h, buf, n);
        r.size += n;
    }
    failed = n || ferror(f);
    fclose(f);
    if (qu_hash_end(h, r.sha256))
        die("out of memory");
    if (failed)
        die("%s can't be read", file);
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
    unsigned char *b = needed ? slurp(name, QU_RELEASE_MAX, &n)
                              : slurp_if(name, QU_RELEASE_MAX, &n);
    if (!b)
        return 0;
    if (!needed && !o.add)
        die("%s is there already: --add puts another signature into it", name);
    if (n < skip || memcmp(b, c->data, skip))
        die("%s is for something else than this file and release", name);
    n -= skip;
    while (n > QU_SIGNATURE_MAX && !b[skip + n - 1]) /* zero bytes behind it don't count */
        n--;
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
    unsigned char blob[QU_KEYS_MAX], id[QU_ID_BYTES];
    struct qu_keys k;
    struct qu_records r;
    int p, i, j, good = 0;
    if (!n || o.release[0])
        return;
    if (qu_i_read_signature(sig, n, &r))
        die("%s is damaged", name);
    for (j = 0; j < r.n && !qu_i_kind_of(r.r[j].kind); j++)
        ;
    if (r.n && j == r.n)
        die("--add: %s holds signatures only of kinds not known here, so they can't be checked",
            name);
    for (p = 0; p < o.pub_n; p++) {
        if (qu_i_read_keys(blob, key_of(o.pub[p], blob), &k))
            die("%s is damaged", o.pub[p]);
        for (i = 0; i < k.key[0].n; i++)
            for (j = 0; j < r.n; j++) {
                const struct qu_record *part = &k.key[0].r[i], *s = &r.r[j];
                const struct qu_kind *kind = qu_i_kind_of(part->kind);
                int fits = 0;
                if (!kind || s->kind != part->kind)
                    continue;
                if (qu_i_part_id(part->kind, part->data, id))
                    must(QU_SIGN_FAILED, name);
                if (memcmp(id, s->id, sizeof id))
                    continue;
                if (s->data.n < kind->sig_min || s->data.n > kind->sig_max)
                    die("%s is damaged", name);
                if (part->data.n == kind->pub)
                    fits = kind->check(part->data.p, c->data, c->n, s->data.p, s->data.n);
                if (fits < 0) /* that couldn't be found out */
                    must(QU_SIGN_FAILED, name);
                if (!fits)
                    die("%s doesn't fit this file: it was signed before the file changed", name);
                good++;
            }
    }
    if (!good)
        die("--add: --pub FIRST.pub is needed, the key %s was signed with", name);
}

/* ---- commands ---- */

static int is_there(const char *name)
{
    FILE *f = no_file(name) ? NULL : fopen(name, "rb");
    if (!f)
        return no_file(name);
    fclose(f);
    return 1;
}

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
    if (is_there(a) || is_there(b))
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
    if (r == QU_SIGN_PASS)
        die("a new pass phrase needs %d bytes or more, %d of them different; nothing was made",
            QU_PASS_MIN, QU_PASS_DIFFER);
    must(r, "newkey");
    create(a, secret, strlen(secret), 0600);
    create(b, pub, strlen(pub), 0644);
    finished(a);
    printf("%s  secret: keep it and its pass phrase apart, and more than one copy\n%s  public\n", a,
           b);
    free(a);
    free(b);
}

static void checkkey(void)
{
    static char pub[QU_KEY_FILE_MAX];
    unsigned char sig[QU_SIGNATURE_MAX], a[QU_KEYS_MAX], b[QU_KEYS_MAX];
    size_t n = 0, an, bn, fn;
    unsigned char *file;
    int r;
    struct qu_key *k;
    if (o.rest_n < 1 || o.rest_n > 2)
        die("checkkey: NAME.key [NAME.pub]");
    o.key[0] = o.rest[0];
    k = open_key(0);
    must(qu_key_sign(k, "a test", 6, sig, &n), o.key[0]);
    must(qu_key_public(k, pub), o.key[0]);
    qu_key_close(k);
    must(qu_keys_make(pub, strlen(pub), NULL, 0, a, &an), o.key[0]);
    r = qu_verify_all("a test", 6, sig, n, a, an, NULL);
    must(r == QU_CANNOT_CHECK ? QU_SIGN_FAILED : 0, o.key[0]);
    if (r != QU_GOOD)
        die("%s doesn't sign", o.key[0]);
    if (o.rest_n == 2) {
        file = slurp(o.rest[1], QU_KEY_FILE_MAX, &fn);
        must(qu_keys_make((char *)file, fn, NULL, 0, b, &bn), o.rest[1]);
        if (an != bn || memcmp(a, b, an))
            die("%s is whole, but %s belongs to another key", o.key[0], o.rest[1]);
        free(file);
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
    if (o.pub_n && (!o.add || o.release[0]))
        die("sign: --pub is for --add without --release");
    for (i = 0; i < o.key_n; i++)
        k[i] = open_key(i);
    for (j = 0; j < o.rest_n; j++) {
        const int locked = lock(o.rest[j], o.add);
        const struct content c = content_of(o.rest[j]);
        char *name = join(o.rest[j], ".sig");
        size_t n = read_sig(name, &c, sig, 0);
        check_first(name, &c, sig, n);
        for (i = 0; i < o.key_n; i++)
            must(qu_key_sign(k[i], c.data, c.n, sig, &n), o.rest[j]);
        write_sig(name, &c, sig, n);
        unlock(locked);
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
    int r;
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
        r = qu_keys_make((char *)a, an, (char *)b, bn, keys, &n);
        if (r == QU_SIGN_TWICE)
            die("%s and %s are the same key, or have a part in common", o.pub[0], o.pub[1]);
        must(r, "the public keys");
        free(b);
    }
    free(a);
    return n;
}

static const char *name_of(unsigned kind)
{
    const struct qu_kind *k = qu_i_kind_of(kind);
    return k ? k->name : "";
}

/* What the public keys lack, that a program requires unless it was built not to */
static void warn_kinds(const unsigned char *keys, size_t n)
{
    struct qu_keys k;
    int i, j, p;
    if (qu_i_read_keys(keys, n, &k))
        die("the public keys are damaged");
    for (j = 0; j < k.n; j++) {
        const char *file = o.keys ? o.keys : o.pub[j];
        const char *in = !o.keys ? "" : j ? "the next key in " : "the key in use in ";
        for (p = 0; p < k.key[j].n && qu_i_kind_of(k.key[j].r[p].kind); p++)
            ;
        if (p < k.key[j].n) {
            fprintf(stderr,
                    "qupdate: note: %s%s has a part of a kind not known here: verify can only"
                    " answer for another key, given alone\n",
                    in, file);
            continue;
        }
        for (i = 0; qu_kind_name(i); i++) {
            int have = 0;
            for (p = 0; p < k.key[j].n; p++)
                have |= !strcmp(name_of(k.key[j].r[p].kind), qu_kind_name(i));
            if (!have)
                fprintf(stderr,
                        "qupdate: note: %s%s has no %s part: only for programs built not to"
                        " require it (QU_REQUIRE)\n",
                        in, file, qu_kind_name(i));
        }
    }
}

static void verify(void)
{
    unsigned char keys[QU_KEYS_MAX], sig[QU_SIGNATURE_MAX];
    const size_t keys_n = trusted(keys);
    int j;
    if (!o.rest_n)
        die("verify: which FILE?");
    warn_kinds(keys, keys_n);
    for (j = 0; j < o.rest_n; j++) {
        const struct content c = content_of(o.rest[j]);
        char *name = join(o.rest[j], ".sig");
        const size_t n = read_sig(name, &c, sig, 1);
        int which;
        const int r = qu_verify_all(c.data, c.n, sig, n, keys, keys_n, &which);
        printf("%s: %s%s\n", o.rest[j], qu_result_text(r),
               r              ? ""
               : which        ? ", by the next key"
               : o.pub_n == 1 ? ""
                              : ", by the key in use");
        o.bad |= r != QU_GOOD;
        free(name);
        free(c.data);
    }
}

/* An OUT that was forgotten would be a key file */
static void may_replace(const char *name)
{
    static const char ours[] = "/* Trusted keys, made by";
    char b[sizeof ours] = {0};
    FILE *f;
    size_t n;
    if (no_file(name))
        die("%s is no file and can't be read as one: not overwritten", name);
    f = fopen(name, "rb");
    if (!f && errno == ENOENT)
        return;
    if (!f)
        die("%s: %s", name, strerror(errno));
    n = fread(b, 1, sizeof b - 1, f);
    if (ferror(f))
        die("%s can't be read: not overwritten", name);
    fclose(f);
    if (n && memcmp(b, "QUK1", 4) && strcmp(b, ours))
        die("%s is there and holds no trusted keys: not overwritten", name);
}

static const char RESERVED[] =
    " alignas alignof and and_eq asm auto bitand bitor bool break case catch char char8_t char16_t "
    "char32_t class compl "
    "concept"
    " const const_cast consteval constexpr constinit continue co_await co_return co_yield decltype"
    " default delete do double dynamic_cast else enum explicit export extern false float for friend"
    " goto if inline int long mutable namespace new noexcept not not_eq nullptr operator or or_eq"
    " private protected public register reinterpret_cast requires restrict return short signed "
    "sizeof"
    " static static_assert static_cast struct switch template this thread_local throw true try "
    "typedef"
    " typeid typename typeof typeof_unqual union unsigned using virtual void volatile wchar_t while"
    " xor xor_eq ";

static void keys(void)
{
    char *word, *spaced;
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
    if (!*o.c_name || (*o.c_name >= '0' && *o.c_name <= '9'))
        die("\"%s\" is no name for a C array", o.c_name);
    for (i = 0; o.c_name[i]; i++)
        if (!strchr("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789", o.c_name[i]))
            die("%s is no name for a C array", o.c_name);
    word = join(" ", o.c_name);
    spaced = join(word, " ");
    if (*o.c_name == '_' || strstr(RESERVED, spaced))
        die("%s is a word of C or C++", o.c_name);
    free(word);
    free(spaced);
    cap = 8 * n + 1024 + 4 * i;
    text = malloc(cap);
    if (!text)
        die("out of memory");
    at = snprintf(text, cap,
                  "/* Trusted keys, made by \"qupdate keys\". Not secret. */\n"
                  "#ifndef QUPDATE_ARRAY_%s_H\n#define QUPDATE_ARRAY_%s_H\n"
                  "static const unsigned char %s[] = {",
                  o.c_name, o.c_name, o.c_name);
    for (i = 0; at > 0 && i <= n; i++) {
        const int more = i < n ? snprintf(text + at, cap - (size_t)at, "%s0x%02x,",
                                          i % 16 ? " " : "\n    ", b[i])
                               : snprintf(text + at, cap - (size_t)at, "\n};\n#endif\n");
        at = more < 0 || (size_t)more >= cap - (size_t)at ? -1 : at + more;
    }
    if (at <= 0)
        die("the C array can't be written");
    replace(o.rest[0], text, (size_t)at);
    free(text);
}

static void show_kind(unsigned kind)
{
    const struct qu_kind *k = qu_i_kind_of(kind);
    if (k)
        printf("%s", k->name);
    else
        printf("kind %u, not known here", kind);
}

static void show_keys(const unsigned char *b, size_t n)
{
    struct qu_keys k;
    unsigned char ids[2][QU_KEY_ID_BYTES];
    static const unsigned char none[QU_KEY_ID_BYTES];
    int i, j;
    if (qu_i_read_keys(b, n, &k))
        die("damaged");
    i = qu_keys_ids(b, n, ids);
    (void)i; /* -1 is also a key that lacks a part, and then the ids are there all the same */
    for (j = 0; j < k.n; j++) {
        must(memcmp(ids[j], none, sizeof none) ? 0 : QU_SIGN_FAILED, "show");
        printf("key ");
        show_id(ids[j], QU_KEY_ID_BYTES);
        printf("%s\n", k.n == 2 ? j ? ", next" : ", in use" : "");
        for (i = 0; i < k.key[j].n; i++) {
            unsigned char id[QU_ID_BYTES];
            const struct qu_kind *kind = qu_i_kind_of(k.key[j].r[i].kind);
            const int failed = qu_i_part_id(k.key[j].r[i].kind, k.key[j].r[i].data, id);
            must(failed && kind && k.key[j].r[i].data.n == kind->pub ? QU_SIGN_FAILED : 0, "show");
            printf("  part ");
            if (failed)
                printf("without an id   ");
            else
                show_id(id, sizeof id);
            printf("  ");
            show_kind(k.key[j].r[i].kind);
            printf("\n");
        }
    }
}

/* From a file nobody has checked: letters beyond ASCII can turn a terminal's text around, or worse
 */
static void put_plain(unsigned char b)
{
    if ((b >= 0x20 && b < 0x7f) || b == '\n')
        putchar(b);
    else
        printf("\\x%02x", b);
}

static void show(void)
{
    static const char head[] = "signed-release 1\n";
    size_t n, at = 0, keys_n;
    unsigned char *b, k[QU_KEYS_MAX];
    struct qu_records r;
    int i, bad = 0, secret = 0;
    if (o.rest_n != 1)
        die("show: one FILE");
    b = slurp(o.rest[0], QU_RELEASE_MAX, &n); /* the longest of our files */
    if (n > sizeof head && !memcmp(b, head, sizeof head - 1)) {
        for (i = 0; at < n && i < 6; at++) {
            put_plain(b[at]);
            i += b[at] == '\n';
        }
    }
    if (!qu_i_read_signature(b + at, n - at, &r)) {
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
    } else if (!(bad = qu_keys_make((char *)b, n, NULL, 0, k, &keys_n))) {
        printf("public key\n");
        show_keys(k, keys_n);
    } else if (!(secret = qu_i_key_shape((char *)b, n))) {
        printf("secret key, encrypted: checkkey opens it\n");
    } else if (secret == QU_SIGN_KIND) {
        printf("secret key, with a kind not known here: another version of qupdate opens it\n");
    } else {
        must(bad == QU_SIGN_FAILED || secret == QU_SIGN_FAILED ? QU_SIGN_FAILED : 0, o.rest[0]);
        die("%s is none of our files, or damaged", o.rest[0]);
    }
    free(b);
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
    die("no kind %s; there are ml-dsa-87 and slh-dsa-sha2-128s", kind);
}

static void makepub(void)
{
    static char pub[QU_KEY_FILE_MAX];
    int i, r;
    if (o.rest_n < 2)
        die("makepub: OUT.pub KIND=PUBLICKEY...");
    for (i = 1; i < o.rest_n; i++) {
        const char *file;
        size_t n;
        char *kind = kind_and_file(o.rest[i], &file);
        unsigned char *b = slurp(file, QU_KEY_FILE_MAX, &n);
        r = qu_public_add(pub, kind, b, n);
        if (r == QU_SIGN_TWICE)
            die("%s: a second %s key. One of each kind makes one key", file, kind);
        must(r, file);
        free(b);
        free(kind);
    }
    create(o.rest[0], pub, strlen(pub), 0644);
    finished(o.rest[0]);
    printf("%s\n", o.rest[0]);
}

/* All of its files, for the kinds this key has, are of one run: first the new ones are written,
 * then the old ones go, then the new ones get the names. Stopped anywhere, some may be missing, but
 * never are old and new side by side */
static void tosign(void)
{
    static struct {
        char *name, *tmp;
    } file[2 * QU_RECORDS_MAX];
    unsigned char out[QU_TO_SIGN_MAX];
    unsigned char *pub;
    struct content c;
    size_t pub_n;
    int i, d, locked, files = 0;
    if (o.pub_n != 1 || o.rest_n != 1)
        die("tosign: --pub NAME.pub FILE");
    pub = slurp(o.pub[0], QU_KEY_FILE_MAX, &pub_n);
    locked = lock(o.rest[0], 1);
    c = content_of(o.rest[0]);
    for (i = 0; i < QU_RECORDS_MAX && qu_kind_name(i); i++)
        for (d = 0; d < 2; d++) {
            size_t n = sizeof out;
            char *a, *b;
            const int r = qu_to_sign((char *)pub, pub_n, qu_kind_name(i), d, c.data, c.n, out, &n);
            if (r == QU_SIGN_KIND)
                continue;
            must(r, o.pub[0]);
            a = join(o.rest[0], ".");
            b = join(a, qu_kind_name(i));
            file[files].name = join(b, d ? ".digest" : ".message");
            file[files].tmp = stage(file[files].name, out, n);
            files++;
            free(a);
            free(b);
        }
    if (!files)
        die("%s has no part of a kind known here: nothing to sign", o.pub[0]);
    for (i = 0; i < files; i++)
        if (unlink(file[i].name) && errno != ENOENT)
            die("%s can't be replaced: %s", file[i].name, strerror(errno));
    for (i = 0; i < files; i++)
        move(file[i].tmp, file[i].name);
    finished(file[0].name);
    unlock(locked);
    for (i = 0; i < files; i++) {
        printf("%s\n", file[i].name);
        free(file[i].name);
        free(file[i].tmp);
    }
    free(pub);
    free(c.data);
}

/* Parts of the key that sig has nothing from yet: programs that require them would refuse it */
static void warn_missing(const char *name, const unsigned char *sig, size_t n)
{
    unsigned char blob[QU_KEYS_MAX], id[QU_ID_BYTES];
    struct qu_keys k;
    struct qu_records r;
    int i, j;
    if (qu_i_read_keys(blob, key_of(o.pub[0], blob), &k) || qu_i_read_signature(sig, n, &r))
        die("%s is damaged", name);
    for (i = 0; i < k.key[0].n; i++) {
        const struct qu_record *part = &k.key[0].r[i];
        int have = 0;
        if (!qu_i_kind_of(part->kind))
            continue;
        if (qu_i_part_id(part->kind, part->data, id))
            must(QU_SIGN_FAILED, name);
        for (j = 0; j < r.n; j++)
            have |= r.r[j].kind == part->kind && !memcmp(r.r[j].id, id, sizeof id);
        if (!have)
            fprintf(stderr, "qupdate: note: %s still lacks the %s signature of %s: attach --add\n",
                    name, qu_i_kind_of(part->kind)->name, o.pub[0]);
    }
}

static void attach(void)
{
    unsigned char sig[QU_SIGNATURE_MAX];
    unsigned char *pub;
    struct content c;
    size_t pub_n, n;
    char *name;
    int i, locked;
    if (o.pub_n < 1 || o.rest_n < 2)
        die("attach: --pub NAME.pub FILE KIND=SIGNATURE...");
    if (o.pub_n > 1 && (!o.add || o.release[0]))
        die("attach: a second --pub is for --add without --release");
    pub = slurp(o.pub[0], QU_KEY_FILE_MAX, &pub_n);
    locked = lock(o.rest[0], o.add);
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
    warn_missing(name, sig, n);
    write_sig(name, &c, sig, n);
    unlock(locked);
    printf("%s\n", name);
    free(name);
    free(pub);
    free(c.data);
}

/* What was printed did arrive, on a full disk too */
static int finish(int result)
{
    if (fflush(stdout) || ferror(stdout))
        die("the output can't be written");
    return result;
}

static void once(int given, int option, const char *name)
{
    if (given & option)
        die("%s: only once", name);
}

static void one_pass(int k)
{
    if (o.pass_file[k] || o.pass_env[k])
        die("two pass phrases for one key: each --key is followed by its own");
}

int main(int argc, char **argv)
{
    static const struct {
        const char *name;
        void (*run)(void);
        int options; /* that it takes: one that would do nothing is refused */
    } COMMANDS[] = {{"newkey", newkey, PASS | ONLY},
                    {"checkkey", checkkey, PASS},
                    {"sign", sign, KEY | PASS | PUB | ADD | RELEASE | TRUSTED},
                    {"verify", verify, PUB | IN_FORCE | RELEASE},
                    {"keys", keys, C_NAME},
                    {"show", show, 0},
                    {"makepub", makepub, 0},
                    {"tosign", tosign, PUB | RELEASE | TRUSTED},
                    {"attach", attach, PUB | ADD | RELEASE | TRUSTED}};
    size_t c;
    int i, options = 1, given = 0;
#ifndef _WIN32
    signal(SIGXFSZ, SIG_IGN); /* over the shell's limit for files: an error like a full disk */
    /* Started with 0, 1 or 2 closed: no file of ours may become stdout or stderr */
    while ((i = open("/dev/null", O_RDWR | O_CLOEXEC)) >= 0 && i < 3) {
    }
    if (i >= 0)
        close(i);
    else if (fcntl(0, F_GETFD) < 0 || fcntl(1, F_GETFD) < 0 || fcntl(2, F_GETFD) < 0)
        die("stdin, stdout and stderr have to be open");
#endif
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
            given |= ADD;
            o.add = 1;
        } else if (!strcmp(a, "--trusted-keys")) {
            given |= TRUSTED;
            o.trusted_keys = 1;
        } else if (!strcmp(a, "--release")) {
            once(given, RELEASE, a);
            if (left < 3)
                die("--release PRODUCT VERSION PLATFORM");
            given |= RELEASE;
            o.release[0] = argv[++i];
            o.release[1] = argv[++i];
            o.release[2] = argv[++i];
        } else if (left < 1) {
            die("%s: something is missing after it, or there is no such option", a);
        } else if (!strcmp(a, "--key") && o.key_n < KEYS) {
            given |= KEY;
            o.key[o.key_n++] = argv[++i];
        } else if (!strcmp(a, "--pub") && o.pub_n < KEYS) {
            given |= PUB;
            o.pub[o.pub_n++] = argv[++i];
        } else if (!strcmp(a, "--pass-file")) {
            one_pass(k);
            given |= PASS;
            o.pass_file[k] = argv[++i];
        } else if (!strcmp(a, "--pass-env")) {
            one_pass(k);
            given |= PASS;
            o.pass_env[k] = argv[++i];
        } else if (!strcmp(a, "--keys")) {
            once(given, IN_FORCE, a);
            given |= IN_FORCE;
            o.keys = argv[++i];
        } else if (!strcmp(a, "--only")) {
            once(given, ONLY, a);
            given |= ONLY;
            o.only = argv[++i];
        } else if (!strcmp(a, "--c-array")) {
            once(given, C_NAME, a);
            given |= C_NAME;
            o.c_name = argv[++i];
        } else {
            die("no option %s, or too many of it", a);
        }
    }
    o.signing = !strcmp(argv[1], "sign") || !strcmp(argv[1], "tosign") ||
                !strcmp(argv[1], "attach");
    o.many = !strcmp(argv[1], "attach"); /* FILE and its signatures */
    for (c = 0; c < sizeof COMMANDS / sizeof *COMMANDS; c++)
        if (!strcmp(argv[1], COMMANDS[c].name)) {
            if (given & ~COMMANDS[c].options)
                die("%s: there is an option that isn't for this command", argv[1]);
            if (o.trusted_keys && o.release[0])
                die("--trusted-keys or --release, not both");
            COMMANDS[c].run();
            return finish(o.bad);
        }
    fputs(USAGE, stderr);
    return 2;
}
