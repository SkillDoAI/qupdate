/* fetch_unit.c - the parts of the downloader that no server can get at: this machine's networks and
 * the name lookup are made up here. No network. fetch_unit
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _FILE_OFFSET_BITS 64 /* as in fetch.c, which comes too late for it here */
#include <ifaddrs.h>
#include <netdb.h>
int fake_getifaddrs(struct ifaddrs **all);
int fake_getaddrinfo(const char *host, const char *port, const struct addrinfo *hints,
                     struct addrinfo **res);
#define getifaddrs fake_getifaddrs
#define freeifaddrs(all) (void)(all)
#define getaddrinfo fake_getaddrinfo
#ifndef QU_FETCH_NO_CERTIFICATE_CHECK
static int no_roots; /* no list of authorities in any of the usual places */
#include <mbedtls/x509_crt.h>
static int fake_parse_file(mbedtls_x509_crt *all, const char *name)
{
    return no_roots ? -1 : mbedtls_x509_crt_parse_file(all, name);
}
#undef mbedtls_x509_crt_parse_file
#define mbedtls_x509_crt_parse_file fake_parse_file
#endif
#include "../src/fetch.c"
#include "test.h"

static struct ifaddrs *nets;
static int no_nets;
int fake_getifaddrs(struct ifaddrs **all)
{
    *all = nets;
    return no_nets ? -1 : 0;
}

/* What the lookup finds, for each family it is asked for */
static struct addrinfo *found[3];
static int asked_of(int family)
{
    return family == AF_UNSPEC ? 0 : family == AF_INET ? 1 : 2;
}
int fake_getaddrinfo(const char *host, const char *port, const struct addrinfo *hints,
                     struct addrinfo **res)
{
    (void)host, (void)port;
    *res = found[asked_of(hints->ai_family)];
    return *res ? 0 : EAI_NONAME;
}

static struct sockaddr *four(const char *text)
{
    struct sockaddr_in *a = calloc(1, sizeof(struct sockaddr_storage));
    if (!a || inet_pton(AF_INET, text, &a->sin_addr) != 1)
        exit(2);
    a->sin_family = AF_INET;
    return (struct sockaddr *)a;
}
static struct sockaddr *six(const char *text)
{
    struct sockaddr_in6 *a = calloc(1, sizeof(struct sockaddr_storage));
    if (!a || inet_pton(AF_INET6, text, &a->sin6_addr) != 1)
        exit(2);
    a->sin6_family = AF_INET6;
    return (struct sockaddr *)a;
}
static struct sockaddr *any(const char *text)
{
    return !text ? NULL : strchr(text, ':') ? six(text) : four(text);
}

/* Is `to` in one of our own networks, if this is the only one we have? */
static int in_net(const char *to, const char *addr, const char *mask, const char *peer)
{
    static struct ifaddrs none; /* (one without an address, as some systems have) */
    struct ifaddrs net = {.ifa_addr = any(addr), .ifa_netmask = any(mask)};
    struct sockaddr *a = any(to), *p = any(peer);
    int r;
    if (p) {
        net.ifa_flags = IFF_POINTOPOINT;
        net.ifa_dstaddr = p;
    }
    none.ifa_next = &net;
    nets = &none;
    r = ours(a);
    any_addr = 0;
    EQ(may_connect(a), fetch_addr_ok(a) && !r);
    any_addr = 1; /* (whoever allows any address gets them all) */
    CHECK(may_connect(a));
    any_addr = 0;
    free(a);
    free(p);
    free(net.ifa_addr);
    free(net.ifa_netmask);
    return r;
}

static void test_ours(void)
{
    struct sockaddr *a = four("8.8.8.8");
    /* a public network that this machine is in: its neighbours are none of a server's business */
    CHECK(in_net("8.8.8.9", "8.8.8.8", "255.255.255.0", NULL));
    CHECK(!in_net("8.8.9.8", "8.8.8.8", "255.255.255.0", NULL));
    CHECK(in_net("2606:50c0::2", "2606:50c0::1", "ffff:ffff:ffff:ffff::", NULL));
    CHECK(!in_net("2606:50c1::2", "2606:50c0::1", "ffff:ffff:ffff:ffff::", NULL));
    /* an IPv6 address that leads to an IPv4 one */
    CHECK(in_net("64:ff9b::8.8.8.9", "8.8.8.8", "255.255.255.0", NULL));
    CHECK(in_net("2002:808:809::1", "8.8.8.8", "255.255.255.0", NULL));
    CHECK(!in_net("2002:808:909::1", "8.8.8.8", "255.255.255.0", NULL));
    /* a mask of nothing is none: only the address itself */
    CHECK(in_net("8.8.8.8", "8.8.8.8", "0.0.0.0", NULL));
    CHECK(!in_net("8.8.8.9", "8.8.8.8", "0.0.0.0", NULL));
    CHECK(in_net("2606:50c0::1", "2606:50c0::1", "::", NULL));
    CHECK(!in_net("2606:50c1::1", "2606:50c0::1", "::", NULL));
    /* no address or no mask, the other family */
    CHECK(!in_net("8.8.8.8", NULL, "255.0.0.0", NULL));
    CHECK(!in_net("8.8.8.8", "8.8.8.8", NULL, NULL));
    CHECK(!in_net("8.8.8.8", "2606:50c0::1", "ffff::", NULL));
    CHECK(!in_net("2606:50c0::1", "8.8.8.8", "255.0.0.0", NULL));
    /* the other end of a tunnel */
    CHECK(in_net("9.9.9.9", "8.8.8.8", "255.255.255.255", "9.9.9.9"));
    CHECK(!in_net("9.9.9.8", "8.8.8.8", "255.255.255.255", "9.9.9.9"));
    CHECK(in_net("2606:50c0::9", "2606:50c0::1", "ffff:ffff:ffff:ffff:ffff::", "2606:50c0::9"));
    CHECK(!in_net("2606:50c0::8", "2606:50c1::1", "ffff:ffff::", "2606:50c0::9"));
    CHECK(!in_net("9.9.9.9", "2606:50c0::1", "ffff::", "2606:50c0::9"));
    CHECK(!in_net("2606:50c0::9", "8.8.8.8", "255.255.255.255", "9.9.9.9"));
    /* what can't be found out counts as ours */
    no_nets = 1;
    CHECK(ours(a));
    no_nets = 0;
    free(a);
}

static void test_lookup(void)
{
    static struct addr ad[16];
    static struct addrinfo a[20];
    struct fetch_url u = {.host = "a.test", .port = 443, .path = "/"};
    struct sockaddr *good = four("8.8.8.8");
    size_t i;
    pfd = -1;
    t_end = now_ms() + 20000;
    idle_ms = 20000;
    for (i = 0; i < 20; i++) {
        a[i].ai_addr = good;
        a[i].ai_addrlen = sizeof(struct sockaddr_in);
        a[i].ai_next = i < 19 ? &a[i + 1] : NULL;
    }
    /* the first question answers, or only the one for a single family */
    for (i = 0; i < 3; i++) {
        found[0] = found[1] = found[2] = NULL;
        found[i] = &a[19];
        fam = AF_UNSPEC;
        EQ(lookup(&u, ad, 16), 1);
        CHECK(ad[0].len == a[19].ai_addrlen && !memcmp(&ad[0].sa, good, ad[0].len));
    }
    found[1] = &a[19]; /* asked for IPv6 only: the others aren't tried */
    found[0] = found[2] = NULL;
    fam = AF_INET6;
    EQ(lookup(&u, ad, 16), -X_NET);
    found[1] = NULL;
    fam = AF_UNSPEC;
    EQ(lookup(&u, ad, 16), -X_NET);
    /* more than there is room for, and one that is too long */
    found[0] = a;
    EQ(lookup(&u, ad, 16), 16);
    a[0].ai_addrlen = sizeof(struct sockaddr_storage) + 1;
    a[2].ai_addrlen = 0;
    a[2].ai_next = NULL;
    EQ(lookup(&u, ad, 16), 2);
    free(good);
}

/* The socket is full, or has nothing: that is no error */
static void test_socket(void)
{
    static unsigned char b[65536];
    int s[2], r, i;
    EQ(socketpair(AF_UNIX, SOCK_STREAM, 0, s), 0);
    for (i = 0; i < 2; i++)
        EQ(fcntl(s[i], F_SETFL, O_NONBLOCK), 0);
    c.fd = s[0];
    c.until = t_end = now_ms() + 20000;
    EQ(bio_recv(NULL, b, sizeof b), MBEDTLS_ERR_SSL_WANT_READ);
    while ((r = bio_send(NULL, b, sizeof b)) > 0) {
    }
    EQ(r, MBEDTLS_ERR_SSL_WANT_WRITE);
    close(s[0]);
    EQ(bio_recv(NULL, b, sizeof b), MBEDTLS_ERR_NET_RECV_FAILED);
    EQ(bio_send(NULL, b, sizeof b), MBEDTLS_ERR_NET_SEND_FAILED);
    close(s[1]);
}

/* What the parser's own callers never hand it: it must hold all the same */
static void test_parser(void)
{
    static struct fetch_url base = {.host = "a.test", .port = 443, .path = "x"}, got;
    static struct fetch_head h;
    struct fetch_chunk ch;
    static const struct {
        const char *text;
        int is;
    } range[] = {{"bytes 0-1/2", 1},  {"bytes 0-1/*", 1}, {"bytes 0-1/*x", 3}, {"bytes 0-1/", 3},
                 {"bytes 0-1/2x", 3}, {"bytes 0-1/1", 3}, {"bytes 1-0/2", 3},  {"bytes */2", 2}};
    static const char *const first[] = {"HTTP/1.1 200",   "HTTP/1.1 20",   "HTTP/2.1 200",
                                        "HTTP/1.x 200",   "HTTP/1.1_200",  "HTTP/1.1 200x",
                                        "HTTP/1.1 2x0 a", "HTTP/1.1 099 ", "HTTP/1.1 600 "};
    uint8_t blanks[300];
    char p[4] = "";
    size_t used, i;
    EQ(fetch_dots(p, 0), 1);
    CHECK(p[0] == '/');
    EQ(fetch_url_join(&base, "y", &got), -1); /* no '/' in the old path */
    EQ(fetch_url_join(&base, "?y", &got), -1);
    fetch_head_init(&h);
    h.lines = 1;
    h.over = 1; /* an empty line that was too long */
    EQ(fetch_head_line(&h), -1);
    for (i = 0; i < sizeof range / sizeof *range; i++) {
        memset(&h, 0, sizeof h);
        EQ(fetch_range(range[i].text, &h), range[i].is);
    }
    for (i = 0; i < sizeof first / sizeof *first; i++) {
        fetch_head_init(&h);
        h.n = strlen(first[i]);
        memcpy(h.line, first[i], h.n + 1);
        EQ(fetch_head_line(&h), i ? -1 : 0);
    }
    fetch_head_init(&h);
    h.over = 1;
    EQ(fetch_head_line(&h), -1);
    memset(blanks, ' ', sizeof blanks);
    blanks[0] = '5';
    fetch_chunk_init(&ch);
    EQ(fetch_chunk_feed(&ch, blanks, sizeof blanks, &used), -1);
    memset(&ch, 0, sizeof ch);
    ch.st = 99;
    EQ(fetch_chunk_feed(&ch, (const uint8_t *)"x", 1, &used), -1);
}

/* qu_fetch: refused at once, and no file is made */
static void test_options(void)
{
    static char deep[PATH_MAX + 8];
    const struct qu_fetch_options good = {.file = "unit", .max_bytes = 1, .seconds = 1};
    static const char *const url[] = {"https://a.test/x"},
                             *const other[] = {"https://a.test:65536/"},
                             *const bad[] = {"http://a.test/"};
    struct qu_fetch_options o = good;
#define USAGE(change, urls, n)                     \
    do {                                           \
        o = good;                                  \
        change;                                    \
        EQ(qu_fetch(&o, urls, n), QU_FETCH_USAGE); \
    } while (0)
    USAGE(o.file = NULL, url, 1);
    USAGE(o.file = "", url, 1);
    USAGE(o.max_bytes = 0, url, 1);
    USAGE(o.max_bytes = (uint64_t)INT64_MAX + 1, url, 1);
    USAGE(o.seconds = QU_FETCH_SECONDS_MAX + 1, url, 1);
    USAGE(o.idle_seconds = QU_FETCH_SECONDS_MAX + 1, url, 1);
    USAGE(o.ip = 5, url, 1);
    USAGE((void)0, url, 0);
    USAGE((void)0, url, -1);
    USAGE((void)0, bad, 1);
    USAGE((void)0, other, 1);
    USAGE((o.any_certificate = 1, o.ca_file = "x"), url, 1);
    memset(deep, 'x', sizeof deep - 1);
    USAGE((o.any_certificate = 1, o.file = deep, o.name = "somebody"), url, 1);
    o = good;
    o.any_certificate = 1;
    o.file = "/";
    EQ(qu_fetch(&o, url, 1), QU_FETCH_FILE);
#ifndef QU_FETCH_NO_CERTIFICATE_CHECK
    o.file = "unit";
    o.any_certificate = 0;
    no_roots = 1;
    EQ(qu_fetch(&o, url, 1), QU_FETCH_TLS);
    no_roots = 0;
#endif
    CHECK(access("unit", F_OK) && access("unit.part", F_OK));
}

int main(void)
{
    who = "fetch_unit";
    test_ours();
    test_lookup();
    test_socket();
    test_parser();
    test_options();
    return done();
}
