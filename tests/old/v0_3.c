/* v0_3.c GOLDEN - a program written for version 0.3, with everything that its headers have. It has
 * to compile and work with every later version that promises so (docs/COMPATIBILITY.md).
 *
 * Don't edit it once 0.3.0 is released. If it no longer compiles or passes, a program out there
 * doesn't either. A MAJOR version that breaks it on purpose retires it. What is new gets a file of
 * its own, with the next version.
 *
 * 0.3.0 has ML-DSA-87 and SLH-DSA instead of P-256 and ML-DSA-65: programs written for 0.1 and 0.2
 * that name those no longer work.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include <qupdate.h>
#include <qupdate_sign.h>
#ifdef WITH_FETCH
#include <qupdate_fetch.h>
#endif

#include <stdio.h>
#include <string.h>

#define PASS "a pass phrase of an old program"
#define SAME(name, value) _Static_assert((name) == (value), #name)

/* Numbers that are in programs, exit codes and files */
SAME(QU_CONTENT_MAX, 65536);
SAME(QU_SIGNATURE_MAX, 65536);
SAME(QU_KEYS_MAX, 16384);
SAME(QU_KEY_ID_BYTES, 32);
SAME(QU_FIELD_MAX, 128);
SAME(QU_RELEASE_TEXT_MAX, 1024);
SAME(QU_RELEASE_MAX, 1024 + 65536);
SAME(QU_KEY_FILE_MAX, 32768);
SAME(QU_PASS_MIN, 20);
SAME(QU_PASS_DIFFER, 6);
SAME(QU_TO_SIGN_MAX, 65536);
SAME(QU_RAW_SIGNATURE_MAX, 65536);
SAME(QU_GOOD, 0);
SAME(QU_BAD, 1);
SAME(QU_UNKNOWN_KEY, 2);
SAME(QU_CANNOT_CHECK, 3);
SAME(QU_OTHER_RELEASE, 4);
SAME(QU_CANNOT_READ, 5);
SAME(QU_TOO_LARGE, 6);
SAME(QU_SIGN_FAILED, 1);
SAME(QU_SIGN_FORMAT, 2);
SAME(QU_SIGN_PASS, 3);
SAME(QU_SIGN_ROOM, 4);
SAME(QU_SIGN_TWICE, 5);
SAME(QU_SIGN_KIND, 6);
SAME(QU_SIGN_UNFIT, 7);
#if QU_VERSION_NUMBER < 1000 || !defined QU_VERSION_MAJOR || !defined QU_VERSION_MINOR || \
    !defined QU_VERSION_PATCH
#error "the version"
#endif

/* Every function with the parameters it had */
static const char *(*const version)(void) = qu_version;
static const char *(*const result_text)(int) = qu_result_text;
static const char *(*const required)(void) = qu_required;
static int (*const check)(const void *, size_t, const void *, size_t, const void *, size_t,
                          int *) = qu_check;
static int (*const keys_ids)(const void *, size_t, unsigned char (*)[32]) = qu_keys_ids;
static int (*const rotation_ok)(const unsigned char (*)[32], int,
                                const unsigned char (*)[32]) = qu_rotation_ok;
static int (*const release_text)(const struct qu_release *, char *, size_t) = qu_release_text;
static int (*const release_check)(const void *, size_t, const void *, size_t, struct qu_release *,
                                  int *) = qu_release_check;
static int (*const release_matches)(const struct qu_release *, const void *,
                                    size_t) = qu_release_matches;
static int (*const release_check_data)(const void *, size_t, const void *, size_t,
                                       struct qu_release *, const void *, size_t,
                                       int *) = qu_release_check_data;
static int (*const release_open)(const char *, const char *, const void *, size_t, uint64_t,
                                 struct qu_release *, FILE **) = qu_release_open;
static struct qu_hash *(*const hash_new)(void) = qu_hash_new;
static void (*const hash_add)(struct qu_hash *, const void *, size_t) = qu_hash_add;
static int (*const hash_end)(struct qu_hash *, unsigned char *) = qu_hash_end;
static const char *(*const sign_error_text)(int) = qu_sign_error_text;
static const char *(*const kind_name)(int) = qu_kind_name;
static int (*const key_new)(const char *, const char *, size_t, char *, char *) = qu_key_new;
static int (*const key_open)(const char *, size_t, const char *, size_t,
                             struct qu_key **) = qu_key_open;
static void (*const key_close)(struct qu_key *) = qu_key_close;
static int (*const key_public)(const struct qu_key *, char *) = qu_key_public;
static int (*const key_sign)(const struct qu_key *, const void *, size_t, unsigned char *,
                             size_t *) = qu_key_sign;
static int (*const to_sign)(const char *, size_t, const char *, int, const void *, size_t,
                            unsigned char *, size_t *) = qu_to_sign;
static int (*const attach)(const char *, size_t, const char *, const void *, size_t, const void *,
                           size_t, unsigned char *, size_t *) = qu_attach;
static int (*const public_add)(char *, const char *, const void *, size_t) = qu_public_add;
static int (*const keys_make)(const char *, size_t, const char *, size_t, unsigned char *,
                              size_t *) = qu_keys_make;
static int (*const verify_all)(const void *, size_t, const void *, size_t, const void *, size_t,
                               int *) = qu_verify_all;

static int fails;
#define OK(x) ((x) ? (void)0 : (void)(fails++, printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #x)))

static size_t load(const char *dir, const char *name, unsigned char *b, size_t cap)
{
    char path[1000];
    size_t n = 0;
    FILE *f;
    snprintf(path, sizeof path, "%s/%s", dir, name);
    f = fopen(path, "rb");
    OK(f != NULL);
    if (f) {
        n = fread(b, 1, cap, f);
        fclose(f);
    }
    return n;
}

/* What version 0.3 wrote: signed files, trusted keys, key files */
static void files(const char *dir)
{
    static unsigned char content[1000], sig[QU_RELEASE_MAX], keys[QU_KEYS_MAX];
    static char key_file[QU_KEY_FILE_MAX], pub[QU_KEY_FILE_MAX], again[QU_KEY_FILE_MAX];
    static const char pass[] = "this key is public, for tests";
    const size_t keys_n = load(dir, "trusted.bin", keys, sizeof keys);
    size_t n = load(dir, "message.txt", content, sizeof content);
    size_t sig_n = load(dir, "message.txt.sig", sig, sizeof sig), m;
    unsigned char ids[2][QU_KEY_ID_BYTES];
    struct qu_release r = {.product = "app", .version = "1.0", .platform = "any"};
    struct qu_key *key;
    int which = 5;
    OK(check(content, n, sig, sig_n, keys, keys_n, &which) == QU_GOOD && which >= 0 && which <= 1);
    OK(verify_all(content, n, sig, sig_n, keys, keys_n, NULL) == QU_GOOD);
    content[0] ^= 1;
    OK(check(content, n, sig, sig_n, keys, keys_n, &which) == QU_BAD && which == -1);
    OK(keys_ids(keys, keys_n, ids) == 2 &&
       rotation_ok((const unsigned char (*)[32])ids, 0, (const unsigned char (*)[32])ids) == 1);

    n = load(dir, "app.txt", content, sizeof content);
    sig_n = load(dir, "app.txt.sig", sig, sizeof sig);
    OK(release_check_data(sig, sig_n, keys, keys_n, &r, content, n, &which) == QU_GOOD);
    OK(r.size == n && release_matches(&r, content, n) == 1);
    OK(release_matches(&r, content, n - 1) == 0);
    {
        char file[1000], sig_file[1000];
        FILE *f;
        snprintf(file, sizeof file, "%s/app.txt", dir);
        snprintf(sig_file, sizeof sig_file, "%s/app.txt.sig", dir);
        OK(release_open(file, sig_file, keys, keys_n, 1000, &r, &f) == QU_GOOD && f);
        if (f) {
            OK(fread(sig, 1, sizeof content, f) == n && !memcmp(sig, content, n));
            fclose(f);
        }
        OK(release_open(file, sig_file, keys, keys_n, 1, &r, &f) == QU_TOO_LARGE && !f);
        sig_n = load(dir, "app.txt.sig", sig, sizeof sig);
    }
    r.version = "1.1";
    OK(release_check(sig, sig_n, keys, keys_n, &r, NULL) == QU_OTHER_RELEASE && !r.size);

    n = load(dir, "test-1.key", (unsigned char *)key_file, sizeof key_file);
    m = load(dir, "test-1.pub", (unsigned char *)pub, sizeof pub);
    OK(key_open(key_file, n, pass, strlen(pass) - 1, &key) == QU_SIGN_PASS && !key);
    OK(key_open(key_file, n, pass, strlen(pass), &key) == 0);
    OK(key_public(key, again) == 0 && strlen(again) == m && !memcmp(again, pub, m));
    key_close(key);
}

/* A release tool and the program it is for, both of them old */
static void new_ones(void)
{
    static const char data[] = "a download";
    static char secret[QU_KEY_FILE_MAX], pub[QU_KEY_FILE_MAX], copy[QU_KEY_FILE_MAX];
    static unsigned char keys[QU_KEYS_MAX], file[QU_RELEASE_MAX], out[QU_TO_SIGN_MAX];
    static const unsigned char spki_head[] = {0x30, 0x30, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48,
                                              0x01, 0x65, 0x03, 0x04, 0x03, 0x14, 0x03, 0x21, 0x00};
    unsigned char spki[sizeof spki_head + 32];
    struct qu_release r = {.product = "teapot", .version = "1.4", .platform = "any"};
    struct qu_key *key = NULL;
    struct qu_hash *h = hash_new();
    size_t keys_n, sig_n = 0, out_n = sizeof out;
    int i, n, kinds = 0;
    hash_add(h, data, 4);
    hash_add(h, data + 4, sizeof data - 4);
    OK(hash_end(h, r.sha256) == 0);
    r.size = sizeof data;
    OK(key_new(NULL, PASS, strlen(PASS), secret, pub) == 0);
    OK(key_open(secret, strlen(secret), PASS, strlen(PASS), &key) == 0);
    OK(keys_make(pub, strlen(pub), NULL, 0, keys, &keys_n) == 0);
    n = release_text(&r, (char *)file, sizeof file);
    OK(n > 0 && !memcmp(file, "signed-release 1\nproduct teapot\nversion 1.4\n", 44));
    if (n < 0)
        return;
    OK(key_sign(key, file, (size_t)n, file + n, &sig_n) == 0);
    memset(r.sha256, 0, sizeof r.sha256);
    r.size = 0;
    OK(release_check(file, (size_t)n + sig_n, keys, keys_n, &r, NULL) == QU_GOOD);
    OK(r.size == sizeof data && release_matches(&r, data, sizeof data) == 1);
    /* the kinds there were, by name */
    for (i = 0; kind_name(i); i++)
        kinds += !strcmp(kind_name(i), "slh-dsa-sha2-128s") || !strcmp(kind_name(i), "ml-dsa-87");
    OK(kinds == 2);
    OK(to_sign(pub, strlen(pub), "slh-dsa-sha2-128s", 0, data, sizeof data, out, &out_n) == 0 &&
       out_n == sizeof data);
    out_n = sizeof out;
    OK(to_sign(pub, strlen(pub), "ml-dsa-87", 1, data, sizeof data, out, &out_n) == 0);
    OK(out_n == 64);
    /* a key service's: the public part as SubjectPublicKeyInfo, and a plain signature. Where both
     * are in the library's own files: docs/FORMAT.md */
    memcpy(spki, spki_head, sizeof spki_head);
    memcpy(spki + sizeof spki_head, keys + 2616, 32);
    OK(public_add(copy, "slh-dsa-sha2-128s", spki, sizeof spki) == 0);
    sig_n = 0;
    OK(key_sign(key, data, sizeof data, file, &sig_n) == 0);
    memcpy(out, file + 4663, 7856);
    sig_n = 0;
    OK(attach(copy, strlen(copy), "slh-dsa-sha2-128s", out, 7856, data, sizeof data, file,
              &sig_n) == 0);
    OK(key_new("ml-dsa-87+slh-dsa-sha2-128s", PASS, strlen(PASS), secret, pub) == 0);
    sig_n = 0;
    OK(attach(pub, strlen(pub), "ml-dsa-87", out, 64, data, sizeof data, file, &sig_n) != 0);
    OK(public_add(copy, "no such kind", out, 64) == QU_SIGN_KIND);
    key_close(key);
}

#ifdef WITH_FETCH
SAME(QU_FETCH_SECONDS_MAX, 1000000);
SAME(QU_FETCH_WHOLE, 0);
SAME(QU_FETCH_USAGE, 1);
SAME(QU_FETCH_CONNECT, 2);
SAME(QU_FETCH_TLS, 3);
SAME(QU_FETCH_ANSWER, 4);
SAME(QU_FETCH_GONE, 5);
SAME(QU_FETCH_TOO_LARGE, 6);
SAME(QU_FETCH_TIME, 7);
SAME(QU_FETCH_FILE, 8);
SAME(QU_FETCH_CUT, 9);
SAME(QU_FETCH_REFUSED, 100);
static int (*const fetch)(const struct qu_fetch_options *, const char *const *, int) = qu_fetch;
static int (*const fetch_release)(const struct qu_fetch_options *, const char *const *, int,
                                  const void *, size_t, struct qu_release *,
                                  FILE **) = qu_fetch_release;
static const char *(*const fetch_result_text)(int) = qu_fetch_result_text;

static void download(void)
{
    const char *url = "http://localhost/not-https";
    struct qu_fetch_options o = {.file = "old_v0_3.out",
                                 .max_bytes = 1,
                                 .resume = 0,
                                 .seconds = 1,
                                 .idle_seconds = 1,
                                 .ip = 4,
                                 .ca_file = NULL,
                                 .any_address = 0,
                                 .name = "old program",
                                 .any_certificate = 0};
    struct qu_release r = {.product = "app", .version = "1.0", .platform = "any"};
    FILE *f;
    OK(fetch(&o, &url, 1) == QU_FETCH_USAGE);
    OK(fetch_release(&o, &url, 1, "", 0, &r, &f) == QU_FETCH_USAGE && !f);
    OK(!strcmp(fetch_result_text(QU_FETCH_REFUSED + QU_BAD), result_text(QU_BAD)));
}
#endif

int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    OK(strlen(version()) >= 5 && strlen(QU_VERSION) >= 5);
    OK(!strcmp(result_text(QU_GOOD), "good") && *sign_error_text(QU_SIGN_PASS));
    OK(strstr(required(), "slh-dsa-sha2-128s") || strstr(required(), "ml-dsa-87"));
    files(argv[1]);
    new_ones();
#ifdef WITH_FETCH
    download();
#endif
    printf("%d failed\n", fails);
    return fails != 0;
}
