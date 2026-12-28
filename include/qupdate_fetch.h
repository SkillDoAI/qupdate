/** @file
 * One file over https into a file, within fixed limits (Linux, macOS).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 *
 * Fetching proves nothing about the file: check it (qupdate.h).
 */
#ifndef QUPDATE_FETCH_H
#define QUPDATE_FETCH_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define QU_FETCH_SECONDS_MAX 1000000 /**< the longest time that can be asked for */

/** How it went. Also the exit codes of qupdate-fetch. */
enum qu_fetch_result {
    QU_FETCH_WHOLE = 0, /**< all of it is in the file */
    QU_FETCH_USAGE,   /**< options or an address that can't be used */
    QU_FETCH_CONNECT, /**< no name, no connection, or an address that isn't allowed */
    QU_FETCH_TLS,     /**< also: the server's certificate isn't accepted */
    QU_FETCH_ANSWER,  /**< refused, or not understood */
    QU_FETCH_GONE,    /**< 404, 410 */
    QU_FETCH_TOO_LARGE,
    QU_FETCH_TIME,
    QU_FETCH_FILE,    /**< trouble with the file; or another download is writing it */
    QU_FETCH_CUT      /**< the connection broke off */
};

/** Set all of it to zero, then what you need. Zero is the safe choice everywhere. */
struct qu_fetch_options {
    const char *file;      /**< written as file.part, renamed when it is whole. Open it once, and check
                              and use what you read there: the name may get another file later */
    uint64_t max_bytes;    /**< must be given */
    int resume;            /**< go on from a file.part that is there. It may be the start of another file */
    unsigned seconds;      /**< for all of it; 0: 600 */
    unsigned idle_seconds; /**< for each wait; 0: 20 */
    int ip;                /**< 4 or 6: only that; 0: both */
    const char *ca_file;   /**< trusted certificates, PEM; NULL: the system's. Refused by a build that
                              checks none */
    int any_port;          /**< otherwise 443 only, redirects included */
    int any_address;       /**< otherwise public internet addresses only, and not our own networks */
    const char *name;      /**< before each message on stderr */
};

/** Tries the addresses in order until one gives the whole file; the last one's result. After
 * QU_FETCH_TIME and QU_FETCH_CUT, file.part keeps what the last one sent, for resume. A resumed file is only as good
 * as its hash: if that is wrong, fetch again without resume.
 *
 * One call at a time in a program. The name lookup runs in a child process, so that it can be
 * stopped; in a program with several threads, start qupdate-fetch instead. */
int qu_fetch(const struct qu_fetch_options *options, const char *const *urls, int n);

#ifdef __cplusplus
}
#endif
#endif
