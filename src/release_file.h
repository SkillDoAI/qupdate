/* release_file.h - the two halves of qu_release_open
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_RELEASE_FILE_H
#define QU_RELEASE_FILE_H
#include "qupdate.h"

/* qu_release_check for a file, and is the download no larger than max_bytes? An enum qu_result */
int qu_i_release_read(const char *sig_file, const void *keys, size_t keys_n, uint64_t max_bytes,
                      struct qu_release *r);
/* The download r describes, open at its beginning */
int qu_i_archive_open(const char *file, const struct qu_release *r, FILE **opened);

extern int qu_i_fetch_lock; /* fetch.c: what qu_fetch_release has open meanwhile, or -1 */

#endif
