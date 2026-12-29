/* test_threads.c - every function of qupdate.h from several threads at once: `make threads` runs it
 * under the thread checker
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include <qupdate.h>
#include <qupdate_sign.h>

#include "test.h"

#ifdef _WIN32
#include <process.h>
#include <windows.h>
#else
#include <pthread.h>
#endif

#define THREADS 8
#define ROUNDS 20
#define PASS "a pass phrase for the tests"

static char secret[QU_KEY_FILE_MAX], pub[QU_KEY_FILE_MAX], text[QU_RELEASE_TEXT_MAX];
static unsigned char keys[QU_KEYS_MAX], sig[QU_SIGNATURE_MAX], file[QU_RELEASE_MAX];
static size_t keys_n, sig_n, file_n, text_n;
static const char data[] = "the download";
static int wrong[THREADS];

static int hash(unsigned char out[32])
{
    struct qu_hash *h = qu_hash_new();
    if (!h)
        return -1;
    qu_hash_add(h, data, 4);
    qu_hash_add(h, data + 4, sizeof data - 4);
    return qu_hash_end(h, out);
}

/* Good ones and bad ones side by side: neither may get the other's answer */
static int once(int bad)
{
    struct qu_release r = {"app", bad ? "1.3" : "1.2", "linux", 0, {0}};
    unsigned char ids[2][QU_KEY_ID_BYTES], h[32];
    char t[QU_RELEASE_TEXT_MAX];
    int which, failed = 0;
    failed |= qu_check(text, text_n - (size_t)bad, sig, sig_n, keys, keys_n, &which) !=
              (bad ? QU_BAD : QU_GOOD);
    failed |= qu_release_check(file, file_n, keys, keys_n, &r, &which) !=
              (bad ? QU_OTHER_RELEASE : QU_GOOD);
    failed |= qu_release_matches(&r, data, sizeof data) == bad;
    failed |= qu_release_check_data(file, file_n, keys, keys_n, &r, data, sizeof data, NULL) !=
              (bad ? QU_OTHER_RELEASE : QU_GOOD);
    failed |= hash(h) || (!bad && memcmp(h, r.sha256, 32));
    failed |= !bad && qu_release_text(&r, t, sizeof t) != (int)text_n;
    failed |= qu_keys_ids(keys, keys_n, ids) != 1;
    failed |= !failed && qu_rotation_ok((const unsigned char (*)[QU_KEY_ID_BYTES])ids, 0,
                                        (const unsigned char (*)[QU_KEY_ID_BYTES])ids) != 1;
    return failed || !*qu_required() || !*qu_result_text(bad);
}

static void work(int *result)
{
    int i;
    for (i = 0; i < ROUNDS; i++)
        *result |= once((int)(result - wrong) % 2);
}

#ifdef _WIN32
static unsigned __stdcall run(void *p)
{
    work(p);
    return 0;
}
#else
static void *run(void *p)
{
    work(p);
    return NULL;
}
#endif

int main(void)
{
    struct qu_release r = {"app", "1.2", "linux", sizeof data, {0}};
    struct qu_key *k;
    int i, n;
#ifdef _WIN32
    HANDLE t[THREADS];
#else
    pthread_t t[THREADS];
#endif
    CHECK(!hash(r.sha256));
    n = qu_release_text(&r, text, sizeof text);
    if (n <= 0 || qu_key_new(NULL, PASS, strlen(PASS), secret, pub) ||
        qu_key_open(secret, strlen(secret), PASS, strlen(PASS), &k))
        return 2;
    text_n = (size_t)n;
    if (qu_key_sign(k, text, text_n, sig, &sig_n) ||
        qu_keys_make(pub, strlen(pub), NULL, 0, keys, &keys_n))
        return 2;
    qu_key_close(k);
    memcpy(file, text, text_n);
    memcpy(file + text_n, sig, sig_n);
    file_n = text_n + sig_n;
    for (i = 0; i < THREADS; i++) {
#ifdef _WIN32
        t[i] = (HANDLE)_beginthreadex(NULL, 0, run, &wrong[i], 0, NULL);
        if (!t[i])
            return 2;
#else
        if (pthread_create(&t[i], NULL, run, &wrong[i]))
            return 2;
#endif
    }
    for (i = 0; i < THREADS; i++) {
#ifdef _WIN32
        if (WaitForSingleObject(t[i], INFINITE) != WAIT_OBJECT_0)
            return 2;
        CloseHandle(t[i]);
#else
        if (pthread_join(t[i], NULL))
            return 2;
#endif
        EQ(wrong[i], 0);
    }
    return done();
}
