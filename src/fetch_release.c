/* fetch_release.c - fetch the signature, check it, fetch what it names, check that
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "qupdate_fetch.h"
#include "release_file.h"

#include <stdlib.h>
#include <string.h>

const char *qu_fetch_result_text(int result)
{
    static const char *const texts[] = {
        "all of it came",
        "options or an address that can't be used",
        "no connection",
        "no secure connection, or the server's certificate isn't accepted",
        "the server refused, or its answer isn't understood",
        "the server doesn't have it",
        "too large",
        "it took too long",
        "a file can't be read or written",
        "the connection broke off",
    };
    if (result > QU_FETCH_REFUSED)
        return qu_result_text(result - QU_FETCH_REFUSED);
    return result >= 0 && result < (int)(sizeof texts / sizeof *texts) ? texts[result]
                                                                       : "unknown result";
}

/* Where the signature of url is: the path with ".sig" behind it, and then the query. An answer of
 * qu_fetch_release; free *out */
static int sig_url(const char *url, char **out)
{
    const size_t path = strcspn(url, "?#"), n = strlen(url);
    const char *host = strstr(url, "://"), *slash = host ? strchr(host + 3, '/') : NULL;
    if (!slash || slash >= url + path || url[path - 1] == '/') /* no name of a file */
        return QU_FETCH_USAGE;
    if (!(*out = malloc(n + 5)))
        return QU_FETCH_REFUSED + QU_CANNOT_CHECK;
    memcpy(*out, url, path);
    memcpy(*out + path, ".sig", 4);
    memcpy(*out + path + 4, url + path, n - path + 1);
    return QU_FETCH_WHOLE;
}

/* An enum qu_result as one of ours */
static int told(const struct qu_fetch_options *o, int address, const char *what, int result)
{
    if (result == QU_GOOD)
        return QU_FETCH_WHOLE;
    fprintf(stderr, "%s: address %d: %s: %s\n", o->name ? o->name : "qu_fetch", address + 1, what,
            qu_result_text(result));
    return result == QU_CANNOT_READ ? QU_FETCH_FILE
           : result == QU_TOO_LARGE ? QU_FETCH_TOO_LARGE
                                    : QU_FETCH_REFUSED + result;
}

/* Another address wouldn't help. Nothing that one of them has a hand in belongs here */
static int final(int result)
{
    return result == QU_FETCH_WHOLE || result == QU_FETCH_USAGE || result == QU_FETCH_FILE;
}

static int get_signature(const struct qu_fetch_options *o, const char *file,
                         const char *const *urls, int n, const void *keys, size_t keys_n,
                         struct qu_release *r, int *written)
{
    struct qu_fetch_options mine = *o;
    int i, result, worst = QU_FETCH_USAGE;
    mine.file = file;
    mine.max_bytes = QU_RELEASE_MAX;
    mine.resume = 0;
    for (i = 0; i < n; i++) {
        char *url;
        const char *one;
        if ((result = sig_url(urls[i], &url)))
            return result;
        one = url;
        result = qu_fetch(&mine, &one, 1);
        free(url);
        if (result == QU_FETCH_WHOLE) {
            *written = 1;
            result = told(o, i, "the signature",
                          qu_i_release_read(file, keys, keys_n, o->max_bytes, r));
        }
        if (final(result))
            return result;
        if (result > worst)
            worst = result;
    }
    return worst;
}

static int get_archive(const struct qu_fetch_options *o, const char *const *urls, int n,
                       const struct qu_release *r, FILE **opened)
{
    struct qu_fetch_options mine = *o;
    int i, result, wrong, worst = QU_FETCH_USAGE;
    mine.max_bytes = r->size;
    mine.resume = !!o->resume;
    do {
        wrong = 0;
        for (i = 0; i < n; i++) {
            result = qu_fetch(&mine, urls + i, 1);
            if (result == QU_FETCH_WHOLE) {
                result = told(o, i, "the file", qu_i_archive_open(o->file, r, opened));
                if (result != QU_FETCH_WHOLE) {
                    remove(o->file);
                    wrong = 1;
                }
            }
            if (final(result))
                return result;
            if (result > worst)
                worst = result;
        }
        /* It may have been the start that was wrong: all of it, then */
    } while (wrong && mine.resume-- > 0);
    return worst;
}

int qu_fetch_release(const struct qu_fetch_options *o, const char *const *urls, int n,
                     const void *keys, size_t keys_n, struct qu_release *r, FILE **opened)
{
    const size_t file_n = o->file ? strlen(o->file) : 0;
    char *sig;
    int result, written = 0; /* the signature, by us: one from an earlier run stays */
    *opened = NULL;
    r->size = 0;
    memset(r->sha256, 0, sizeof r->sha256);
    if (!file_n || !o->max_bytes || o->max_bytes > INT64_MAX)
        return QU_FETCH_USAGE;
    if (!(sig = malloc(file_n + 5)))
        return QU_FETCH_REFUSED + QU_CANNOT_CHECK;
    memcpy(sig, o->file, file_n);
    memcpy(sig + file_n, ".sig", 5);
    result = get_signature(o, sig, urls, n, keys, keys_n, r, &written);
    if (result == QU_FETCH_WHOLE)
        result = get_archive(o, urls, n, r, opened);
    if (result != QU_FETCH_WHOLE) {
        if (written)
            remove(sig);
        r->size = 0;
        memset(r->sha256, 0, sizeof r->sha256);
    }
    free(sig);
    return result;
}
