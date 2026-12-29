/* updater.c - a program that updates itself, as small as it can be: what is left to do around the
 * two libraries. update_sequences() in fetch_local_test.py takes it through several releases,
 * mirrors that fail, and being stopped at each step.
 * updater DIR CA-FILE VERSION URL...      or: updater above VERSION VERSION
 *
 * DIR/app stands for the installed program, and has in it what a real one has built in: 16384 bytes
 * of trusted keys, 32 bytes of version (both with zeros behind), then the rest. DIR is a folder
 * that only this program can write to. One updater at a time.
 *
 * Exit code: 0 updated
 * - 2 used wrongly, or VERSION is none, or too long to be in a program
 * - 3 VERSION isn't above the installed one: nothing is asked for
 * - 4 the installed one is damaged: its version is none
 * - 10 + the downloader's or 30 + the checker's answer about the signature
 * - 40 larger than we allow
 * - 50 + the downloader's answer about the archive
 * - 70 not the one that was signed, 71 its version is another one inside, 72 its trusted keys are
 *   none that could check the next release
 * - 80 it can't be installed, 90 a file of ours can't be read
 * If there are several mirrors, the largest of their answers; but 18, 58 and 90, trouble with our
 * own files, end it at once.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* kill, fileno: with -std=c11 too */
#endif
#include <qupdate.h>
#include <qupdate_fetch.h>

#include "test.h"

#include <signal.h>
#include <unistd.h>

#define ARCHIVE_MAX (4u << 20)
#define VERSION_BYTES 32
#define HEAD (QU_KEYS_MAX + VERSION_BYTES)
#define URLS 4

/* QU_STOP=n: the power goes at step n */
static void step(int n)
{
    const char *stop = getenv("QU_STOP");
    if (stop && atoi(stop) == n)
        kill(getpid(), SIGKILL);
}

/* NULL if it can't be read or is over max bytes */
static unsigned char *load(const char *name, size_t max, size_t *n)
{
    FILE *f = fopen(name, "rb");
    unsigned char *b = malloc(max + 1);
    if (f && b) {
        *n = fread(b, 1, max + 1, f);
        if (!ferror(f) && *n <= max) {
            fclose(f);
            return b;
        }
    }
    if (f)
        fclose(f);
    free(b);
    return NULL;
}

/* Numbers with dots between them, of any size */
static int is_version(const char *v)
{
    for (;; v++) {
        const size_t n = strspn(v, "0123456789");
        if (!n)
            return 0;
        v += n;
        if (!*v)
            return 1;
        if (*v != '.')
            return 0;
    }
}

/* 1.10 is above 1.9, 1.0 above 1. 1 yes, 0 no, also if one of them is no version */
static int is_above(const char *a, const char *b)
{
    if (!is_version(a) || !is_version(b))
        return 0;
    for (;; a++, b++) {
        size_t a_n, b_n;
        int order;
        a += strspn(a, "0"); /* 01 is 1 */
        b += strspn(b, "0");
        a_n = strcspn(a, ".");
        b_n = strcspn(b, ".");
        if (a_n != b_n) /* the longer number is the larger one */
            return a_n > b_n;
        if ((order = memcmp(a, b, a_n)))
            return order > 0;
        a += a_n;
        b += b_n;
        if (!*a || !*b)
            return *a && !*b;
    }
}

/* The bytes that were checked, under the program's name: the old one stays until the new one is
 * whole and on the disk */
static int install(const unsigned char *b, size_t n)
{
    FILE *f = fopen("staged", "wb");
    int failed;
    if (!f)
        return -1;
    failed = fwrite(b, 1, n, f) != n;
    step(4);
    failed |= fflush(f) || fsync(fileno(f));
    failed |= fclose(f) != 0;
    step(5);
    if (failed || rename("staged", "app")) {
        remove("staged");
        return -1;
    }
    step(6);
    return 0;
}

/* What is of no use to the next run, whatever it is about. A new.part is: that of a release that
 * isn't installed yet. */
static void tidy(void)
{
    remove("staged");
    remove("new");
    remove("new.sig");
    remove("new.sig.part");
}

/* A signature that is good for this release: from the first mirror that has one. 0 or the exit code
 */
static int get_signature(struct qu_fetch_options *o, struct qu_release *r, const unsigned char *app,
                         char **urls, int n)
{
    int i, worst = 0;
    o->file = "new.sig";
    o->max_bytes = QU_RELEASE_MAX;
    for (i = 0; i < n; i++) {
        char name[1000];
        const char *url = name;
        unsigned char *sig;
        size_t sig_n;
        int result = sig_url(name, sizeof name, urls[i]) ? QU_FETCH_USAGE : qu_fetch(o, &url, 1);
        step(1);
        if (result == QU_FETCH_WHOLE) {
            if (!(sig = load("new.sig", QU_RELEASE_MAX, &sig_n)))
                return 90;
            result = qu_release_check(sig, sig_n, app, QU_KEYS_MAX, r, NULL);
            free(sig);
            if (result == QU_GOOD)
                return r->size > ARCHIVE_MAX ? 40 : 0;
            result += 30;
        } else {
            result += 10;
            if (result == 10 + QU_FETCH_FILE) /* another mirror wouldn't help */
                return result;
        }
        if (result > worst)
            worst = result;
    }
    return worst;
}

/* The archive that was signed, whichever mirror has it. What is there of it is gone on from, also
 * if another mirror sent it. If the whole doesn't fit it goes, and every mirror is asked for all of
 * it: it may have been the start that was wrong. 0 or the exit code */
static int get_archive(struct qu_fetch_options *o, const struct qu_release *r, char **urls, int n,
                       unsigned char **archive, size_t *archive_n)
{
    int i, round, worst = 0, unfit = 0;
    o->file = "new";
    o->max_bytes = r->size;
    o->resume = 1;
    for (round = 0; round < 1 + unfit; round++, o->resume = 0)
        for (i = 0; i < n; i++) {
            const char *url = urls[i];
            const int result = qu_fetch(o, &url, 1);
            step(2);
            if (result == QU_FETCH_WHOLE) {
                if (!(*archive = load("new", ARCHIVE_MAX, archive_n)))
                    return 90;
                if (qu_release_matches(r, *archive, *archive_n))
                    return 0;
                free(*archive);
                *archive = NULL;
                remove("new");
                unfit = 1;
            } else if (result == QU_FETCH_FILE)
                return 50 + result;
            else if (50 + result > worst)
                worst = 50 + result;
        }
    return unfit ? 70 : worst;
}

static int update(const char *ca_file, const char *version, char **urls, int n)
{
    struct qu_fetch_options o = {.seconds = 20, .ca_file = ca_file};
    struct qu_release r = {.product = "app", .version = version, .platform = "any"};
    unsigned char *app, *archive = NULL;
    size_t app_n, archive_n = 0;
    unsigned char ids[2][QU_KEY_ID_BYTES];
    int result = 0;

    if (!is_version(version) || strlen(version) >= VERSION_BYTES)
        return 2;
    o.any_address = o.any_port = 1; /* (servers on this machine) */
    app = load("app", ARCHIVE_MAX, &app_n);
    if (!app)
        return 90;
    if (app_n < HEAD || app[HEAD - 1] || !is_version((char *)app + QU_KEYS_MAX))
        result = 4;
    else if (!is_above(version, (char *)app + QU_KEYS_MAX)) {
        if (!strcmp(version, (char *)app + QU_KEYS_MAX))
            tidy();
        result = 3;
    } else
        result = get_signature(&o, &r, app, urls, n);
    free(app);
    if (!result)
        result = get_archive(&o, &r, urls, n, &archive, &archive_n);
    step(3);
    if (result)
        return result;

    if (archive_n < HEAD || archive[HEAD - 1] || strcmp((char *)archive + QU_KEYS_MAX, version))
        result = 71;
    else if (qu_keys_ids(archive, QU_KEYS_MAX, ids) < 0)
        result = 72;
    else if (install(archive, archive_n))
        result = 80;
    free(archive);
    tidy();
    return result;
}

int main(int argc, char **argv)
{
    signal(SIGXFSZ, SIG_IGN);                   /* (qupdate_fetch.h) */
    if (argc == 4 && !strcmp(argv[1], "above")) /* is argv[2] above argv[3]? */
        return !is_above(argv[2], argv[3]);
    if (argc < 5 || argc > 4 + URLS || chdir(argv[1]))
        return 2;
    return update(argv[2], argv[3], argv + 4, argc - 4);
}
