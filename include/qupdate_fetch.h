/** @file
 * One file over https into a file, within fixed limits (Linux, macOS).
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 *
 * qu_fetch_release brings a release and checks it. qu_fetch brings any file and proves nothing
 * about it: check it (qupdate.h). Where files may come from and what becomes of them is your
 * program's decision.
 */
#ifndef QUPDATE_FETCH_H
#define QUPDATE_FETCH_H

#include "qupdate.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QU_FETCH_SECONDS_MAX 1000000 /**< the longest time that can be asked for */

/** From qu_fetch_release only, and always more than this: the check said no.
 * QU_FETCH_REFUSED + QU_BAD and so on, see qu_result. */
#define QU_FETCH_REFUSED 100

/** How it went. Also the exit codes of qupdate-fetch. A later version may have more of them. */
enum qu_fetch_result {
    QU_FETCH_WHOLE = 0, /**< all of it is in the file */
    QU_FETCH_USAGE,     /**< options or an address that can't be used */
    QU_FETCH_CONNECT,   /**< no name, no connection, or an address that isn't allowed */
    QU_FETCH_TLS,       /**< also: the server's certificate isn't accepted */
    QU_FETCH_ANSWER,    /**< refused, or not understood */
    QU_FETCH_GONE,      /**< 404, 410 */
    QU_FETCH_TOO_LARGE, /**< larger than max_bytes */
    QU_FETCH_TIME,      /**< longer than seconds or idle_seconds; or no clock */
    QU_FETCH_FILE,      /**< trouble with the file; or another download is writing it */
    QU_FETCH_CUT        /**< the connection broke off */
};

/** Set all of it to zero, then what you need. Zero is the safe choice everywhere. A later version
 * may add fields at the end: compile your program again with the header of the version it links to.
 */
struct qu_fetch_options {
    const char *file;   /**< written as file.part, renamed when it is whole. Open it once, and check
                           and use what you read there: the name may get another file later */
    uint64_t max_bytes; /**< must be given */
    int resume; /**< go on from a file.part that is there. It may be the start of another file */
    unsigned seconds;      /**< for all of it; 0: 600, too short for a large file */
    unsigned idle_seconds; /**< for each wait; 0: 20 */
    int ip;                /**< 4 or 6: only that; 0: both; no others */
    const char *ca_file; /**< trusted certificates, PEM; NULL: the system's. Refused by a build that
                            checks none */
    int any_port;        /**< otherwise 443 only, redirects included */
    int any_address;     /**< otherwise public internet addresses only, and not our own networks */
    const char *name;    /**< before each message on stderr */
    int any_certificate; /**< take whatever certificate the server shows, such as one it made
                            itself. Anyone on the way can then read, hold back and swap what is
                            sent: only the signature (qupdate.h) says that the file is right. Not
                            with ca_file */
};

/** Tries the addresses in order until one gives the whole file; the last one's result. For
 * resume, file.part keeps what the last one to send anything sent before it was cut off or ran out
 * of time, and all of it, after QU_FETCH_FILE, if only the renaming failed. What was there before
 * is compared with what comes, and stays except for what differs and all behind that; nothing new
 * stays from an answer that is refused. It is deleted if it is longer than max_bytes, or if reading
 * or writing it fails. A resumed file is only as good as its hash: if that
 * is wrong, fetch again without resume.
 *
 * If your program may run with a limit for file sizes (ulimit -f), ignore SIGXFSZ in it: then a
 * file over the limit is QU_FETCH_FILE. Otherwise the signal ends your program, as it does by
 * default. qu_fetch doesn't change what your program does with signals. Also have 0, 1 and 2 open.
 *
 * One call at a time in a program. The name lookup runs in a child process, so that it can be
 * stopped; in a program with several threads, start qupdate-fetch instead. */
QU_MUST_CHECK int qu_fetch(const struct qu_fetch_options *options, const char *const *urls, int n);

/** The simple way, a whole update: fetches the signature (the address with .sig behind its path),
 * checks it, fetches the file it names and checks that. r says what you ask for (product, version,
 * platform). If the answer is QU_FETCH_WHOLE, *opened is the file, checked and open for reading at
 * its beginning: install from it, then fclose it. Otherwise *opened is NULL.
 *
 * urls are n addresses of the same file, tried in order. max_bytes is your own limit for it. It is
 * written to options->file, and the signature to that name with .sig: a new name in a folder that
 * only your program can write to, not the installed program. Both are yours to delete afterwards.
 * What turns out to be wrong is deleted here; a file of that name from an earlier run may stay.
 * While it runs there is an empty file.lock too, and a second call for the same file, in any
 * program, gives up at once with QU_FETCH_FILE. If the program is killed it stays, and doesn't
 * matter. With resume, a file that is wrong is fetched once more from its beginning. The times are
 * for each download, not for all together.
 *
 * If no address has it, the answer is the highest of theirs, about the signature if none was good.
 * Trouble with a file here ends it at once. Out of memory is QU_FETCH_REFUSED + QU_CANNOT_CHECK.
 * What qu_fetch says about signals and threads holds here too. */
QU_MUST_CHECK int qu_fetch_release(const struct qu_fetch_options *options, const char *const *urls,
                                   int n, const void *keys, size_t keys_n, struct qu_release *r,
                                   FILE **opened);

/** A short English phrase, for the answers of both. */
const char *qu_fetch_result_text(int result);

#ifdef __cplusplus
}
#endif
#endif
