/* fetch_release.c - fetch the signature, check it, fetch what it names, check that
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#define _GNU_SOURCE
#include "qupdate_fetch.h"
#include "release_file.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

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

static int only_ours(const struct stat *st)
{
    return S_ISREG(st->st_mode) && st->st_nlink == 1 && st->st_uid == geteuid();
}

/* Was the lock left by one that was killed before it got to the fchmod in lock()? 0: it can be
 * opened now. Never through a link; glibc before 2.32 has no fchmodat for that. */
static int mend(const char *name)
{
    struct stat st;
#ifdef __linux__
    char proc[32];
    const int fd = open(name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;
    snprintf(proc, sizeof proc, "/proc/self/fd/%d", fd);
    const int r = fstat(fd, &st) || !only_ours(&st) || (st.st_mode & 0600) == 0600
                      ? -1
                      : chmod(proc, 0600);
    close(fd);
    return r;
#else
    return lstat(name, &st) || !only_ours(&st) || (st.st_mode & 0600) == 0600
               ? -1
               : fchmodat(AT_FDCWD, name, 0600, AT_SYMLINK_NOFOLLOW);
#endif
}

/* For all of a qu_fetch_release, so that no other one takes away or checks what this one wrote. A
 * file of its own: the others get new ones under their names. -1: another has it, or no such file
 * can be made. */
static int lock(const struct qu_fetch_options *o, const char *name)
{
    struct stat ours, there;
    for (int i = 0; i < 20; i++) {
        const int fd = open(name, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
        if (fd < 0 && errno == EINTR)
            continue;
        if (fd < 0 && errno == EACCES && !mend(name))
            continue;
        if (fd < 0)
            break;
        if (flock(fd, LOCK_EX | LOCK_NB) || fstat(fd, &ours)) {
            close(fd);
            break;
        }
        /* Whatever the umask took: the next one may need it. But no other file's mode */
        if (only_ours(&ours))
            (void)fchmod(fd, 0600);
        if (!stat(name, &there) && ours.st_dev == there.st_dev && ours.st_ino == there.st_ino)
            return fd;
        close(fd); /* the one before us was just done with it */
    }
    fprintf(stderr, "%s: %s can't be locked: is another download at it?\n",
            o->name ? o->name : "qu_fetch", name);
    return -1;
}

int qu_fetch_release(const struct qu_fetch_options *o, const char *const *urls, int n,
                     const void *keys, size_t keys_n, struct qu_release *r, FILE **opened)
{
    const size_t file_n = o->file ? strlen(o->file) : 0;
    char *sig, *locked;
    int fd, result, written = 0; /* the signature, by us: one from an earlier run stays */
    *opened = NULL;
    r->size = 0;
    memset(r->sha256, 0, sizeof r->sha256);
    if (!file_n || !o->max_bytes || o->max_bytes > INT64_MAX)
        return QU_FETCH_USAGE;
    if (!(sig = malloc(2 * file_n + 11)))
        return QU_FETCH_REFUSED + QU_CANNOT_CHECK;
    locked = sig + file_n + 5;
    memcpy(sig, o->file, file_n);
    memcpy(sig + file_n, ".sig", 5);
    memcpy(locked, o->file, file_n);
    memcpy(locked + file_n, ".lock", 6);
    if ((fd = lock(o, locked)) < 0) {
        free(sig);
        return QU_FETCH_FILE;
    }
    qu_i_fetch_lock = fd;
    result = get_signature(o, sig, urls, n, keys, keys_n, r, &written);
    if (result == QU_FETCH_WHOLE)
        result = get_archive(o, urls, n, r, opened);
    if (result != QU_FETCH_WHOLE) {
        if (written)
            remove(sig);
        r->size = 0;
        memset(r->sha256, 0, sizeof r->sha256);
    }
    unlink(locked);
    qu_i_fetch_lock = -1;
    close(fd);
    free(sig);
    return result;
}
