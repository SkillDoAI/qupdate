/* fetch_release.c - an update with qu_fetch_release. What it hands out goes to stdout; the exit
 * code is its answer. fetch_release CA-FILE TRUSTED-KEYS VERSION RESUME URL...
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include <qupdate_fetch.h>
#include <stdlib.h>
#include <string.h>
#ifdef QU_FAULT_H /* the library's own part once more, in here, and its calls fail */
#include "../src/fetch_release.c"
#include "../src/release_file.c"
#endif

#ifdef STUCK /* the library finds this one first */
#include <netdb.h>
#include <unistd.h>
int getaddrinfo(const char *host, const char *port, const struct addrinfo *hints,
                struct addrinfo **res)
{
    (void)host, (void)port, (void)hints, (void)res;
    fclose(fopen("looking", "w"));
    sleep(10);
    _exit(1);
}
#endif

int main(int argc, char **argv)
{
    static unsigned char keys[QU_KEYS_MAX], b[4096];
    struct qu_fetch_options o = {.file = "new", .max_bytes = 1 << 20, .seconds = 20};
    struct qu_release r = {.product = "app", .platform = "any", .size = 1};
    size_t n;
    FILE *f;
    int result;
    if (argc < 6 || !(f = (fopen)(argv[2], "rb")))
        return 2;
    n = (fread)(keys, 1, sizeof keys, f);
    (fclose)(f);
    o.ca_file = argv[1];
    o.any_address = o.any_port = 1; /* (a server on this machine) */
    r.version = argv[3];
    o.resume = atoi(argv[4]);
    if (argc > 6) /* (its own name is the other one tried) */
        o.name = "fetch_release";
    if (strcmp(qu_fetch_result_text(-1), "unknown result") ||
        strcmp(qu_fetch_result_text(50), "unknown result") ||
        strcmp(qu_fetch_result_text(QU_FETCH_REFUSED + 50), "unknown result"))
        return 92;
    /* What can't be used is refused at once, and nothing of before is left */
    for (result = 0; result < 4; result++) {
        struct qu_fetch_options bad = o;
        FILE *none = stdout;
        r.size = r.sha256[0] = 1;
        if (result < 2)
            bad.file = result ? "" : NULL;
        else
            bad.max_bytes = result == 2 ? 0 : UINT64_MAX;
        if (qu_fetch_release(&bad, (const char *const *)argv + 5, 1, keys, n, &r, &none) !=
                QU_FETCH_USAGE ||
            none || r.size || r.sha256[0])
            return 91;
    }
    r.size = 1;
    result = qu_fetch_release(&o, (const char *const *)argv + 5, argc - 5, keys, n, &r, &f);
    if (!f != !!result ||
        !r.size != !!result) /* a file, and what it is, if it is good, only then */
        return 90;
    while (f && (n = (fread)(b, 1, sizeof b, f)))
        (fwrite)(b, 1, n, stdout);
    if (f)
        (fclose)(f);
    fprintf(stderr, "%s\n", qu_fetch_result_text(result));
    return result;
}
