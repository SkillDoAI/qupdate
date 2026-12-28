/* qupdate-fetch - qu_fetch as a program. It exits with qu_fetch's result.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include "qupdate_fetch.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef QU_FETCH_PROGRAM
#define QU_FETCH_PROGRAM "qupdate-fetch"
#endif

#ifdef QU_FETCH_NO_CERTIFICATE_CHECK
#define CERTIFICATES "Built to accept any server; --ca-file is refused.\n"
#else
#define CERTIFICATES ""
#endif

/* A number of 1 to max */
static int number(const char *s, uint64_t max, uint64_t *v)
{
    char *end;
    if (!s || *s < '0' || *s > '9')
        return -1;
    errno = 0;
    *v = strtoull(s, &end, 10);
    return errno || *end || !*v || *v > max ? -1 : 0;
}

int main(int argc, char **argv)
{
    static char *none[] = {NULL};
    extern char **environ;
    struct qu_fetch_options o = {0};
    uint64_t v;
    int i, fd, r = QU_FETCH_USAGE;
    environ = none; /* no proxy, no resolver options from whoever started us */
    signal(SIGPIPE, SIG_IGN);
    /* Started with 0, 1 or 2 closed: the file or the socket must not become stderr */
    while ((fd = open("/", O_RDONLY | O_CLOEXEC)) >= 0 && fd < 3) {}
    if (fd >= 0)
        close(fd);
    o.name = QU_FETCH_PROGRAM;
    for (i = 1; i < argc && argv[i][0] == '-'; i++) {
        const char *a = argv[i], *next = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(a, "--out") && next)
            o.file = argv[++i];
        else if (!strcmp(a, "--max") && !number(next, INT64_MAX, &o.max_bytes))
            i++;
        else if (!strcmp(a, "--time") && !number(next, QU_FETCH_SECONDS_MAX, &v)) {
            o.seconds = (unsigned)v;
            i++;
        } else if (!strcmp(a, "--idle") && !number(next, QU_FETCH_SECONDS_MAX, &v)) {
            o.idle_seconds = (unsigned)v;
            i++;
        } else if (!strcmp(a, "--resume"))
            o.resume = 1;
        else if (!strcmp(a, "-4") || !strcmp(a, "-6"))
            o.ip = a[1] - '0';
        else if (!strcmp(a, "--ca-file") && next)
            o.ca_file = argv[++i];
        else if (!strcmp(a, "--any-port"))
            o.any_port = 1;
        else if (!strcmp(a, "--any-address"))
            o.any_address = 1;
#ifdef QU_FETCH_TEST
        else if (!strcmp(a, "--allow-local")) {
            o.any_port = 1;
            o.any_address = 2;
        }
#endif
        else
            break;
    }
    if (i < argc && argv[i][0] != '-')
        r = qu_fetch(&o, (const char *const *)argv + i, argc - i);
    if (r == QU_FETCH_USAGE)
        fprintf(stderr, "usage: " QU_FETCH_PROGRAM " --out FILE --max BYTES [--resume] [--time SECONDS]"
                        " [--idle SECONDS] [-6|-4]\n    [--ca-file PEM] [--any-port] [--any-address]"
                        " https://HOST/PATH...\n" CERTIFICATES);
    return r;
}
