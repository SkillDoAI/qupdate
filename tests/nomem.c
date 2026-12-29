/* nomem.c - with this in it, allocation number QU_NOMEM of the library fails. fault_test.py
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include <stdio.h>
#include <stdlib.h>

extern int qu_test_nomem;
static int at;

/* The last word on stderr: did it come to that? */
static void nomem_end(void)
{
    if (at && !qu_test_nomem)
        fputs("[no memory]\n", stderr);
}
__attribute__((constructor)) static void nomem_begin(void)
{
    const char *n = getenv("QU_NOMEM");
    at = qu_test_nomem = n ? atoi(n) : 0;
    atexit(nomem_end);
}
