/* fetch_twice.c - several downloads in one process: one that took any certificate must leave
 * nothing behind for the next. fetch_twice URL CA-FILE: a server that CA-FILE does not vouch for
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include <qupdate_fetch.h>

#include "test.h"

int main(int argc, char **argv)
{
    struct qu_fetch_options any = {.file = "twice", .max_bytes = 100000, .seconds = 20};
    struct qu_fetch_options ca;
    const char *url[1];
    int i;
    if (argc != 3)
        return 2;
    url[0] = argv[1];
    any.any_address = any.any_port = 1;
    ca = any;
    any.any_certificate = 1;
    ca.ca_file = argv[2];
    for (i = -1; i < 10; i++) /* 0, 4 and 6 are all there are */
        if (i && i != 4 && i != 6) {
            struct qu_fetch_options odd = any;
            odd.ip = i;
            EQ(qu_fetch(&odd, url, 1), QU_FETCH_USAGE);
        }
    EQ(qu_fetch(&ca, url, 1), QU_FETCH_TLS);
    for (i = 0; i < 3; i++) {
        struct qu_fetch_options none = ca;
        none.ca_file = NULL; /* the system's authorities */
        EQ(qu_fetch(&any, url, 1), QU_FETCH_WHOLE);
        EQ(remove("twice"), 0);
        EQ(qu_fetch(&ca, url, 1), QU_FETCH_TLS);
        EQ(qu_fetch(&none, url, 1), QU_FETCH_TLS);
        EQ(remove("twice"), -1);
        EQ(remove("twice.part"), -1);
    }
    return done();
}
