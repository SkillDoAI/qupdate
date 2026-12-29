/* fetch_fuzz.c - damaged addresses, heads and chunked bodies by the thousand for fetch_http.h. Run
 * it under the memory checkers. No network. fetch_fuzz [ROUNDS [SEED]]
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 *
 * First the tables: what must be read and what must be refused, and which internet addresses may be
 * connected to. Then rounds of good input, damaged. Whatever comes in: every buffer is exactly as
 * large as what it holds, an address that is taken is a clean https one that reads back as itself,
 * and a head or a body gives the same result however the network cuts it. The same number gives the
 * same input (argument 2: another start).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* strnlen: with -std=c11 too */
#endif
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include "../src/fetch_http.h"

static uint64_t rs = 0x9E3779B97F4A7C15ull;
static uint32_t rnd(void)
{
    rs ^= rs << 13;
    rs ^= rs >> 7;
    rs ^= rs << 17;
    return (uint32_t)(rs >> 16);
}
static void die(const char *what, const char *in, long round)
{
    printf("FAILED in round %ld: %s: %.300s\n", round, what, in);
    exit(1);
}
static void *need(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p)
        exit(2);
    return p;
}
static void *exact(const void *b, size_t n)
{
    void *p = need(n);
    if (n)
        memcpy(p, b, n);
    return p;
}

/* ---- addresses ---- */
static const char *const url_ok[][4] = {
    /* host, port, path */
    {"https://a.test", "a.test", "443", "/"},
    {"https://a.test/", "a.test", "443", "/"},
    {"https://a.test:8443/x/y?z=1&b", "a.test", "8443", "/x/y?z=1&b"},
    {"https://a.test/x#y?z", "a.test", "443", "/x"},
    {"https://a.test?q", "a.test", "443", "/?q"},
    {"https://[2606:50c0::1]:444/x", "2606:50c0::1", "444", "/x"},
    {"https://8.8.8.8/%41", "8.8.8.8", "443", "/%41"}};
static const char *const url_no[] = {"",
                                     "https",
                                     "https:",
                                     "https:/",
                                     "https://",
                                     "https:///",
                                     "https:///x",
                                     "http://a.test/",
                                     "httpss://a.test/",
                                     " https://a.test/",
                                     "ftp://a.test/",
                                     "a.test/",
                                     "//a.test/",
                                     "/x",
                                     "https://u@a.test/",
                                     "https://[a.b.c]/",
                                     "https://[abcdef]/",
                                     "https://[1:2]/",
                                     "https://[:::]/",
                                     "https://[1.2.3.4]/",
                                     "https://u:p@a.test/",
                                     "https://a.test:0/",
                                     "https://a.test:65536/",
                                     "https://a.test:65979/",
                                     "https://a.test:18446744073709552059/",
                                     "https://a.test:-1/",
                                     "https://a.test:+1/",
                                     "https://a.test: 443/",
                                     "https://a.test:4x/",
                                     "https://a.test:443:443/",
                                     "https://:443/",
                                     "https://[/",
                                     "https://[]/",
                                     "https://[::1/",
                                     "https://[::1]x/",
                                     "https://[::1%25lo]/",
                                     "https://a.test/\r\nX: y",
                                     "https://a.test/\n",
                                     "https://a.test/a b",
                                     "https://a.test/\t",
                                     "https://a.test/\x1b[31m",
                                     "https://a.test/\x7f",
                                     "https://a.test/\xc3\xa9",
                                     "https://a\\.test/",
                                     "https://a.test\\@b.test/",
                                     "https://a%2etest/",
                                     "https://a\r.test/",
                                     "https://a.te st/"};
static const char *const join_ok[][2] = {/* from https://a.test:8443/b/c/d;p?q: RFC 3986, 5.4 */
                                         {"g", "/b/c/g"},
                                         {"./g", "/b/c/g"},
                                         {"g/", "/b/c/g/"},
                                         {"/g", "/g"},
                                         {"?y", "/b/c/d;p?y"},
                                         {"g?y", "/b/c/g?y"},
                                         {"#s", "/b/c/d;p?q"},
                                         {"g#s", "/b/c/g"},
                                         {"g?y#s", "/b/c/g?y"},
                                         {";x", "/b/c/;x"},
                                         {"", "/b/c/d;p?q"},
                                         {".", "/b/c/"},
                                         {"./", "/b/c/"},
                                         {"..", "/b/"},
                                         {"../", "/b/"},
                                         {"../g", "/b/g"},
                                         {"../..", "/"},
                                         {"../../g", "/g"},
                                         {"../../../g", "/g"},
                                         {"../../../../g", "/g"},
                                         {"/./g", "/g"},
                                         {"/../g", "/g"},
                                         {"g.", "/b/c/g."},
                                         {".g", "/b/c/.g"},
                                         {"..g", "/b/c/..g"},
                                         {"./../g", "/b/g"},
                                         {"./g/.", "/b/c/g/"},
                                         {"g/./h", "/b/c/g/h"},
                                         {"g/../h", "/b/c/h"},
                                         {"g?y/./x", "/b/c/g?y/./x"},
                                         {"g?y/../x", "/b/c/g?y/../x"},
                                         {"1:2", NULL},
                                         {"./1:2", "/b/c/1:2"}};
static const char *const loc_no[] = {"http://a.test/",
                                     "HTTP://a.test/",
                                     "file:///etc/passwd",
                                     "ftp://a.test/",
                                     "javascript:1",
                                     "data:,x",
                                     "https:g",
                                     "https:/g",
                                     "h:",
                                     "//",
                                     "///x",
                                     "//u@a.test/",
                                     "//a.test:99999/",
                                     "\\\\a.test\\x",
                                     "/a b",
                                     "/a\rb",
                                     "a\nb",
                                     "\x01",
                                     "/\xff"};
static const char *const words[] = {
    "https://",
    "http://",
    "//",
    "/",
    "/../",
    "/./",
    "..",
    "?",
    "#",
    "@",
    ":",
    ":443",
    ":0",
    ":65536",
    "[::1]",
    "[",
    "]",
    "\\",
    "%",
    "\r",
    "\n",
    " ",
    "\x7f",
    "a.test",
    "99999999999999999999",
    ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    "HTTP/1.1 200 OK\r\n",
    "\r\n",
    "\r\n\r\n",
    "Content-Length: ",
    "Content-Length: 5\r\n",
    "Content-Length: 18446744073709551616\r\n",
    "Transfer-Encoding: chunked\r\n",
    "Location: ",
    "Location: /x\r\n",
    "Content-Range: bytes ",
    "Content-Range: bytes 5-9/10\r\n",
    "Content-Range: bytes */10\r\n",
    "-",
    "+",
    "0",
    "\t",
    ";",
    "ffffffffffffffff",
    "0\r\n\r\n",
    "5\r\nabcde\r\n"};
static size_t damage(char *b, size_t n, size_t cap)
{
    int times = (int)(rnd() % 5);
    while (times--)
        switch (rnd() % 7) {
        case 0:
            if (n)
                b[rnd() % n] = (char)rnd();
            break;
        case 1:
            if (n)
                b[rnd() % n] ^= (char)(1u << (rnd() % 8));
            break;
        case 2:
            if (n && !(rnd() % 3))
                n = rnd() % (n + 1);
            break;
        case 3:
        case 4: {
            const char *w = words[rnd() % (sizeof words / sizeof *words)];
            size_t wl = strlen(w), at = rnd() % (n + 1);
            if (n + wl <= cap) {
                memmove(b + at + wl, b + at, n - at);
                memcpy(b + at, w, wl);
                n += wl;
            }
            break;
        }
        case 5:
            if (n > 2) {
                size_t at = rnd() % (n - 1), len = 1 + rnd() % (n - at - 1);
                memmove(b + at, b + at + len, n - at - len);
                n -= len;
            }
            break;
        default:
            if (n > 2) {
                size_t at = rnd() % (n - 1), len = 1 + rnd() % (n - at - 1);
                if (n + len <= cap) {
                    memmove(b + at + len, b + at, n - at);
                    n += len;
                }
            }
            break;
        }
    return n;
}
/* taken: only what may stand in our request and on stderr, and nothing left to be read in two ways
 */
static void clean(const struct fetch_url *u, const char *in, long r)
{
    size_t hl = strnlen(u->host, sizeof u->host), pl = strnlen(u->path, sizeof u->path);
    if (!hl || hl == sizeof u->host || pl == sizeof u->path || u->path[0] != '/' || !u->port ||
        u->port > 65535)
        die("a taken address without host, path or port", in, r);
    for (size_t i = 0; i < hl; i++)
        if (!strchr(u->lit6 ? "0123456789abcdef:." : "abcdefghijklmnopqrstuvwxyz0123456789-._",
                    u->host[i]))
            die("the host's letters", in, r);
    for (size_t i = 0; i < pl; i++)
        if (u->path[i] < 0x21 || u->path[i] > 0x7e || u->path[i] == '#')
            die("the path's letters", in, r);
    size_t q = strcspn(u->path, "?");
    for (size_t i = 0; i < q; i++)
        if (u->path[i] == '/') {
            size_t l = strcspn(u->path + i + 1, "/?");
            if ((l == 1 && u->path[i + 1] == '.') || (l == 2 && !memcmp(u->path + i + 1, "..", 2)))
                die("dots left in the path", in, r);
        }
    size_t cap = hl + pl + 32;
    char *s = need(cap);
    struct fetch_url *v = need(sizeof *v);
    snprintf(s, cap, u->lit6 ? "https://[%s]:%u%s" : "https://%s:%u%s", u->host, u->port, u->path);
    if (fetch_url_parse(s, v) || strcmp(v->host, u->host) || strcmp(v->path, u->path) ||
        v->port != u->port || v->lit6 != u->lit6)
        die("does not read back as itself", in, r);
    free(v);
    free(s);
}
static long urls(const char *b, size_t n, long r)
{
    static struct fetch_url base;
    long took = 0;
    char *s = need(n + 1);
    memcpy(s, b, n);
    s[n] = 0;
    struct fetch_url *u = need(sizeof *u), *o = need(sizeof *o);
    if (!base.port)
        fetch_url_parse("https://a.test:8443/b/c/d;p?q", &base);
    if (!fetch_url_parse(s, u)) {
        clean(u, s, r);
        took++;
        if (!(rnd() % 4))
            base = *u;
    }
    if (!fetch_url_join(&base, s, o)) {
        clean(o, s, r);
        took++;
    }
    free(o);
    free(u);
    free(s);
    return took;
}
static void url_tables(void)
{
    struct fetch_url *u = need(sizeof *u), *b = need(sizeof *b);
    char big[FETCH_URL_MAX + 64];
    for (size_t i = 0; i < sizeof url_ok / sizeof *url_ok; i++) {
        const char *const *t = url_ok[i];
        if (fetch_url_parse(t[0], u) || strcmp(u->host, t[1]) || u->port != (unsigned)atoi(t[2]) ||
            strcmp(u->path, t[3]))
            die("a good address", t[0], -1);
        clean(u, t[0], -1);
    }
    for (size_t i = 0; i < sizeof url_no / sizeof *url_no; i++)
        if (!fetch_url_parse(url_no[i], u))
            die("a bad address was taken", url_no[i], -1);
    if (fetch_url_parse("https://a.test:8443/b/c/d;p?q", b))
        die("the base", "", -1);
    for (size_t i = 0; i < sizeof join_ok / sizeof *join_ok; i++) {
        int no = fetch_url_join(b, join_ok[i][0], u);
        if (!join_ok[i][1] ? 0
                           : no || strcmp(u->path, join_ok[i][1]) || strcmp(u->host, "a.test") ||
                                 u->port != 8443)
            die("a relative address", join_ok[i][0], -1);
    }
    if (fetch_url_join(b, "//c.test/x", u) || strcmp(u->host, "c.test") || u->port != 443 ||
        strcmp(u->path, "/x"))
        die("a relative address", "//c.test/x", -1);
    if (fetch_url_join(b, "https://c.test:1/x", u) || strcmp(u->host, "c.test") || u->port != 1)
        die("an absolute address", "https://c.test:1/x", -1);
    for (size_t i = 0; i < sizeof loc_no / sizeof *loc_no; i++)
        if (!fetch_url_join(b, loc_no[i], u))
            die("a bad Location was taken", loc_no[i], -1);
    for (size_t n = 1000; n < sizeof big;
         n += n < 7000 ? 500 : 1) { /* long ones: taken whole or not at all */
        memcpy(big, "https://a.test/", 15);
        memset(big + 15, 'a', n - 15);
        big[n] = 0;
        int no = fetch_url_parse(big, u);
        if (no ? n < 8000 : strlen(u->path) != n - 14)
            die("a long address", "", (long)n);
        no = fetch_url_join(b, big + 14, u);
        if (no ? n < 8000 : strlen(u->path) != n - 14)
            die("a long Location", "", (long)n);
        no = fetch_url_join(b, big + 15, u);
        if (no ? n < 8000 : strlen(u->path) != n - 15 + 5)
            die("a long relative Location", "", (long)n);
    }
    free(u);
    free(b);
}

/* ---- which internet addresses ---- */
static int addr(const char *t)
{
    struct sockaddr_storage *s = need(sizeof *s);
    memset(s, 0, sizeof *s);
    struct sockaddr_in *a = (struct sockaddr_in *)s;
    struct sockaddr_in6 *b = (struct sockaddr_in6 *)s;
    if (inet_pton(AF_INET, t, &a->sin_addr) == 1)
        s->ss_family = AF_INET;
    else if (inet_pton(AF_INET6, t, &b->sin6_addr) == 1)
        s->ss_family = AF_INET6;
    else
        die("the table", t, -1);
    void *e = exact(s, s->ss_family == AF_INET ? sizeof *a : sizeof *b);
    int ok = fetch_addr_ok(e);
    free(e);
    free(s);
    return ok;
}
static int v4(uint32_t x)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(x)};
    return fetch_addr_ok((struct sockaddr *)&a);
}
static int v6(const uint8_t *x)
{
    struct sockaddr_in6 a = {.sin6_family = AF_INET6};
    memcpy(&a.sin6_addr, x, 16);
    return fetch_addr_ok((struct sockaddr *)&a);
}
static const char *const no_addr[] = {"0.0.0.0",
                                      "0.255.255.255",
                                      "10.0.0.0",
                                      "10.255.255.255",
                                      "100.64.0.0",
                                      "100.127.255.255",
                                      "127.0.0.1",
                                      "127.255.255.255",
                                      "169.254.0.0",
                                      "169.254.169.254",
                                      "172.16.0.0",
                                      "172.31.255.255",
                                      "192.0.0.1",
                                      "192.0.2.0",
                                      "192.0.2.255",
                                      "192.168.0.0",
                                      "192.168.255.255",
                                      "198.18.0.0",
                                      "198.19.255.255",
                                      "198.51.100.0",
                                      "198.51.100.255",
                                      "203.0.113.0",
                                      "203.0.113.255",
                                      "224.0.0.0",
                                      "224.0.0.251",
                                      "239.255.255.255",
                                      "240.0.0.0",
                                      "255.255.255.255",
                                      "::",
                                      "::1",
                                      "::2",
                                      "::a00:1",
                                      "::808:808",
                                      "::ffff:10.0.0.1",
                                      "::ffff:127.0.0.1",
                                      "::ffff:8.8.8.8",
                                      "::ffff:0:808:808",
                                      "64:ff9b::a00:1",
                                      "64:ff9b::7f00:1",
                                      "64:ff9b::c0a8:101",
                                      "64:ff9b::a9fe:a9fe",
                                      "64:ff9b::6440:1",
                                      "64:ff9b::",
                                      "64:ff9b::ffff:ffff",
                                      "64:ff9b::1:808:808",
                                      "64:ff9b:1::a00:1",
                                      "64:ff9b:1::c0a8:101",
                                      "64:ff9b:1:1::808:808",
                                      "64:ff9b:1:0:1:0:808:808",
                                      "64:ff9b:2::808:808",
                                      "100::1",
                                      "2001::a00:1:0:0:0:0",
                                      "2001:0:808:808::f5ff:fffe",
                                      "2001:20::1",
                                      "2001:1ff:ffff::1",
                                      "2001:db8::",
                                      "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
                                      "2002:a00:1::1",
                                      "2002:7f00:1::1",
                                      "2002:c0a8:101::1",
                                      "2002:a9fe:a9fe::1",
                                      "3fff::1",
                                      "3fff:fff:ffff::1",
                                      "4000::1",
                                      "8000::1",
                                      "fc00::1",
                                      "fdff:ffff::1",
                                      "fe80::1",
                                      "febf::1",
                                      "fec0::1",
                                      "ff00::1",
                                      "ff02::1",
                                      "ff0e::1",
                                      "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"};
static const char *const ok_addr[] = {"1.0.0.0",
                                      "1.1.1.1",
                                      "8.8.8.8",
                                      "9.255.255.255",
                                      "11.0.0.0",
                                      "100.63.255.255",
                                      "100.128.0.0",
                                      "126.255.255.255",
                                      "128.0.0.0",
                                      "169.253.255.255",
                                      "169.255.0.0",
                                      "172.15.255.255",
                                      "172.32.0.0",
                                      "185.199.108.153",
                                      "192.0.1.0",
                                      "192.0.3.0",
                                      "192.167.255.255",
                                      "192.169.0.0",
                                      "198.17.255.255",
                                      "198.20.0.0",
                                      "198.51.99.255",
                                      "198.51.101.0",
                                      "203.0.112.255",
                                      "203.0.114.0",
                                      "223.255.255.255",
                                      "2606:50c0:8000::153",
                                      "2a00:1450:4001::1",
                                      "2001:4860:4860::8888",
                                      "2001:db7:ffff::1",
                                      "2001:db9::1",
                                      "2003::1",
                                      "64:ff9b::808:808",
                                      "64:ff9b::b9c7:6c99",
                                      "64:ff9b:1::808:808"};
static void addr_tables(void)
{
    for (size_t i = 0; i < sizeof no_addr / sizeof *no_addr; i++)
        if (addr(no_addr[i]))
            die("may not be connected to", no_addr[i], -1);
    for (size_t i = 0; i < sizeof ok_addr / sizeof *ok_addr; i++)
        if (!addr(ok_addr[i]))
            die("must be allowed", ok_addr[i], -1);
    struct sockaddr un = {.sa_family = AF_UNIX};
    if (fetch_addr_ok(&un))
        die("not an internet address", "", -1);
}
static void addrs(long r)
{
    uint32_t x = rnd() << 16;
    x ^= rnd();
    int ok = v4(x);
    uint8_t a[16] = {0};
    char t[INET6_ADDRSTRLEN];
    a[12] = (uint8_t)(x >> 24);
    a[13] = (uint8_t)(x >> 16);
    a[14] = (uint8_t)(x >> 8);
    a[15] = (uint8_t)x;
    inet_ntop(AF_INET6, a, t, sizeof t);
    if (v6(a))
        die("IPv4-compatible", t, r);
    a[10] = a[11] = 0xff;
    if (v6(a))
        die("IPv4-mapped", t, r);
    a[10] = a[11] = 0;
    a[1] = 0x64;
    a[2] = 0xff;
    a[3] = 0x9b;
    if (v6(a) != ok)
        die("NAT64 is not as strict as IPv4", t, r);
    int k = 4 + (int)(rnd() % 8);
    a[k] = 1;
    if (v6(a) != (k == 5 && ok))
        die("nearly NAT64", t, r); /* (64:ff9b:1::/96 is the networks' own NAT64) */
    for (int i = 0; i < 16; i++)
        a[i] = (uint8_t)rnd();
    a[0] = 0x20;
    a[1] = 2;
    memcpy(a + 2, &(uint32_t){htonl(x)}, 4);
    if (v6(a) && !ok)
        die("6to4", t, r);
    a[1] = 1;
    a[2] = a[3] = 0;
    memcpy(a + 4, &(uint32_t){htonl(x)}, 4);
    if (v6(a) && !ok)
        die("Teredo's server", t, r);
    memcpy(a + 12, &(uint32_t){htonl(~x)}, 4);
    if (v6(a) && !ok)
        die("Teredo's client", t, r);
    a[0] = (uint8_t)rnd();
    if ((a[0] & 0xe0) != 0x20 && a[0] && v6(a))
        die("outside 2000::/3", t, r);
}

/* ---- heads ---- */
static int head_in(struct fetch_head *h, const char *b, size_t n, int how, size_t *used)
{
    size_t at = 0;
    int r = 0;
    fetch_head_init(h);
    while (at < n && !r) {
        size_t k = how == 0 ? n - at : how == 1 ? 1 : 1 + rnd() % 40, u = 0;
        if (k > n - at)
            k = n - at;
        uint8_t *e = exact(b + at, k);
        r = fetch_head_feed(h, e, k, &u);
        free(e);
        if (u > k || (!r && u != k))
            die("the head's reader lost count", b, 0);
        at += u;
    }
    *used = at;
    return r < 0 ? -1 : r;
}
static int same(const struct fetch_head *a, const struct fetch_head *b)
{
    return a->status == b->status && a->has_len == b->has_len && a->len == b->len &&
           a->chunked == b->chunked && a->range == b->range && a->has_total == b->has_total &&
           a->from == b->from && a->to == b->to && a->total == b->total &&
           a->has_loc == b->has_loc && !strcmp(a->loc, b->loc);
}
static long heads(const char *b, size_t n, long r)
{
    static struct fetch_head *h[3];
    size_t u[3];
    int v[3];
    for (int i = 0; i < 3; i++) {
        if (!h[i])
            h[i] = need(sizeof **h);
        v[i] = head_in(h[i], b, n, i, &u[i]);
    }
    if (v[0] != v[1] || v[0] != v[2])
        die("the cuts change the verdict on a head", b, r);
    if (v[0] != 1)
        return 0;
    if (u[0] != u[1] || u[0] != u[2] || !same(h[0], h[1]) || !same(h[0], h[2]))
        die("the cuts change what a head says", b, r);
    if (u[0] < 2 || b[u[0] - 1] != '\n' || (b[u[0] - 2] != '\n' && b[u[0] - 2] != '\r'))
        die("the head ends elsewhere", b, r);
    if (h[0]->status < 100 || h[0]->status > 599 ||
        (h[0]->range == 1 &&
         (h[0]->from > h[0]->to || (h[0]->has_total && h[0]->to >= h[0]->total))))
        die("nonsense was taken", b, r);
    if (strnlen(h[0]->loc, sizeof h[0]->loc) == sizeof h[0]->loc)
        die("Location without an end", b, r);
    return 1;
}
static const char *const head_ok[] = {
    "HTTP/1.1 200 OK\r\nServer: GitHub.com\r\nContent-Length: 3145728\r\nETag: \"x\"\r\n\r\n",
    "HTTP/1.1 302 Found\r\nlocation:  https://a.test/x?sig=abc \r\nContent-Length: 0\r\n\r\n",
    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes "
    "1048576-3145727/3145728\r\nContent-Length: 2097152\r\n\r\n",
    "HTTP/1.1 416 No\r\nContent-Range: bytes */3145728\r\n\r\n",
    "HTTP/1.0 200 \r\nTRANSFER-ENCODING: Chunked\r\n\r\n",
    "HTTP/1.1 200 OK\r\nX-One: 1\r\nX-Two: 2\r\nX-Three: 3\r\nX: "
    "\r\nContent-Length:5\r\n\r\nabcde"};
static const char *const head_no[] = {
    "\r\n\r\n",
    "HTTP/1.1 20 OK\r\n\r\n",
    "HTTP/1.1 2000 OK\r\n\r\n",
    "HTTP/1.1 -20 OK\r\n\r\n",
    "HTTP/1.1 099 OK\r\n\r\n",
    "HTTP/1.1 600 OK\r\n\r\n",
    "HTTP/2 200 OK\r\n\r\n",
    "http/1.1 200 OK\r\n\r\n",
    "ICY 200 OK\r\n\r\n",
    "HTTP/1.1  200 OK\r\n\r\n",
    " HTTP/1.1 200 OK\r\n\r\n",
#define N(x) "HTTP/1.1 200 OK\r\n" x "\r\n\r\n"
    N("Content-Length: -1"),
    N("Content-Length: +1"),
    N("Content-Length: 1a"),
    N("Content-Length: 0x10"),
    N("Content-Length:"),
    N("Content-Length: 1 2"),
    N("Content-Length: 18446744073709551616"),
    N("Content-Length: 99999999999999999999999999"),
    N("Content-Length: 5\r\nContent-Length: 6"),
    N("Transfer-Encoding: gzip"),
    N("Transfer-Encoding: gzip, chunked"),
    N("Transfer-Encoding: xchunked"),
    N("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked"),
    N("Transfer-Encoding: chunked\r\nTransfer-Encoding: identity"),
    N("Transfer-Encoding: identity\r\nTransfer-Encoding: chunked"),
    N("Content-Length : 5")};
static const char *const range_no[] = {
    /* refused, or marked as no range */
    N("Content-Range: bytes 5-4/10"),
    N("Content-Range: bytes 5-10/10"),
    N("Content-Range: bytes 5/10"),
    N("Content-Range: 5-9/10"),
    N("Content-Range: bytes -5-9/10"),
    N("Content-Range: bytes 5-9/"),
    N("Content-Range: lines 5-9/10"),
    N("Content-Range: bytes 5-99999999999999999999/999999999999999999999"),
    N("Content-Range: bytes 0-4/5\r\nContent-Range: bytes 1-4/5")};
static void head_tables(void)
{
    struct fetch_head *h = need(sizeof *h);
    size_t u;
    char *b = need(200000);
    for (size_t i = 0; i < sizeof head_no / sizeof *head_no; i++)
        if (head_in(h, head_no[i], strlen(head_no[i]), 0, &u) != -1)
            die("a bad head was taken", head_no[i], -1);
    for (size_t i = 0; i < sizeof range_no / sizeof *range_no; i++)
        if (head_in(h, range_no[i], strlen(range_no[i]), 0, &u) == 1 &&
            (h->range == 1 || h->range == 2))
            die("a bad range was taken", range_no[i], -1);
    for (size_t i = 0; i < sizeof head_ok / sizeof *head_ok; i++)
        if (!heads(head_ok[i], strlen(head_ok[i]), -1))
            die("a good head", head_ok[i], -1);
    if (head_in(h, head_ok[0], strlen(head_ok[0]), 0, &u) != 1 || h->status != 200 || !h->has_len ||
        h->len != 3145728 || h->chunked || h->range || h->has_loc)
        die("what it says", head_ok[0], -1);
    if (head_in(h, head_ok[1], strlen(head_ok[1]), 1, &u) != 1 || h->status != 302 || !h->has_loc ||
        strcmp(h->loc, "https://a.test/x?sig=abc"))
        die("what it says", head_ok[1], -1);
    if (head_in(h, head_ok[2], strlen(head_ok[2]), 1, &u) != 1 || h->range != 1 ||
        h->from != 1048576 || h->to != 3145727 || !h->has_total || h->total != 3145728)
        die("what it says", head_ok[2], -1);
    if (head_in(h, head_ok[3], strlen(head_ok[3]), 1, &u) != 1 || h->status != 416 || h->range != 2)
        die("what it says", head_ok[3], -1);
    if (head_in(h, head_ok[4], strlen(head_ok[4]), 1, &u) != 1 || !h->chunked || h->has_len)
        die("what it says", head_ok[4], -1);
    if (head_in(h, head_ok[5], strlen(head_ok[5]), 0, &u) != 1 || u != strlen(head_ok[5]) - 5 ||
        h->len != 5)
        die("where it ends", head_ok[5], -1);
    for (int lines = 80; lines < 130;
         lines++) { /* the limits: 100 lines, 32 KB, whatever the cuts */
        size_t n = (size_t)snprintf(b, 100, "HTTP/1.1 200 OK\r\n");
        for (int i = 0; i < lines; i++)
            n += (size_t)snprintf(b + n, 32, "X-%d: y\r\n", i);
        n += (size_t)snprintf(b + n, 8, "\r\n");
        long ok = heads(b, n, lines);
        if (lines < 95 ? !ok : lines > 101 ? ok : 0)
            die("the number of lines", "", lines);
    }
    for (size_t k = 1000; k < 150000; k += 997) {
        size_t n = (size_t)snprintf(b, 100, "HTTP/1.1 200 OK\r\nX: ");
        memset(b + n, 'y', k);
        n += k;
        memcpy(b + n, "\r\n\r\n", 5);
        n += 4;
        long ok = heads(b, n, (long)k);
        if (k < 32000 ? !ok : k > 32768 ? ok : 0)
            die("the size of a head", "", (long)k);
    }
    for (size_t k = 7000; k < 9000; k++) { /* a Location comes whole or not at all */
        size_t n = (size_t)snprintf(b, 100, "HTTP/1.1 302 OK\r\nLocation: /");
        memset(b + n, 'y', k);
        n += k;
        memcpy(b + n, "\r\n\r\n", 5);
        n += 4;
        int v = head_in(h, b, n, 2, &u);
        if (v == 1 ? !h->has_loc || strlen(h->loc) != k + 1 : k < 8000)
            die("a long Location", "", (long)k);
    }
    free(b);
    free(h);
}

/* ---- chunked bodies ---- */
static int chunk_in(const char *b, size_t n, int how, char *out, size_t *got, size_t *used)
{
    struct fetch_chunk c;
    size_t at = 0;
    int r = 0;
    fetch_chunk_init(&c);
    *got = 0;
    while (at < n && !r) {
        size_t k = how == 0 ? n - at : how == 1 ? 1 : 1 + rnd() % 30, i = 0;
        if (k > n - at)
            k = n - at;
        uint8_t *e = exact(b + at, k);
        while (i < k && !r) {
            size_t u = 0;
            r = fetch_chunk_feed(&c, e + i, k - i, &u);
            if (r < 0)
                break;
            if (u > k - i || (!r && !u) || c.dlen > u ||
                (c.dlen && (c.data < e + i || c.data + c.dlen > e + i + u)))
                die("the chunk reader lost count", b, 0);
            if (c.dlen) {
                memcpy(out + *got, c.data, c.dlen);
                *got += c.dlen;
            }
            i += u;
        }
        free(e);
        at += i;
    }
    *used = at;
    return r < 0 ? -1 : r;
}
static int chunks(const char *b, size_t n, char *body, size_t *len, size_t *end, long r)
{
    size_t g[3], u[3];
    int v[3];
    char *o[3];
    for (int i = 0; i < 3; i++) {
        o[i] = need(n);
        v[i] = chunk_in(b, n, i, o[i], &g[i], &u[i]);
    }
    if (v[0] != v[1] || v[0] != v[2])
        die("the cuts change the verdict on a body", b, r);
    for (int i = 1; i < 3; i++)
        if (g[i] != g[0] || memcmp(o[i], o[0], g[0]) || (v[0] == 1 && u[i] != u[0]))
            die("the cuts change a body", b, r);
    if (body)
        memcpy(body, o[0], g[0]);
    *len = g[0];
    *end = u[0];
    for (int i = 0; i < 3; i++)
        free(o[i]);
    return v[0];
}
static size_t encode(char *b, const char *body, size_t n)
{
    size_t o = 0, at = 0;
    while (at < n) {
        size_t k = 1 + rnd() % 90;
        if (k > n - at)
            k = n - at;
        o += (size_t)snprintf(b + o, 100, rnd() % 2 ? "%zx" : "%zX", k);
        if (!(rnd() % 4))
            o += (size_t)snprintf(b + o, 100, ";a=\"b c\"");
        memcpy(b + o, "\r\n", 2);
        memcpy(b + o + 2, body + at, k);
        memcpy(b + o + 2 + k, "\r\n", 2);
        o += k + 4;
        at += k;
    }
    return o + (size_t)snprintf(b + o, 100,
                                rnd() % 3 ? "0\r\n\r\n" : "000\r\nX-Sum: 12\r\nY: z\r\n\r\n");
}
static const char *const chunk_no[] = {"\r\n",
                                       "x\r\n",
                                       "-1\r\na\r\n",
                                       "+1\r\na\r\n",
                                       " 1\r\na\r\n",
                                       "0x1\r\na\r\n",
                                       "1\r\nab\r\n",
                                       "1\r\na1\r\nb\r\n",
                                       "11111111111111111\r\na",
                                       "10000000000000001\r\na\r\n0\r\n\r\n",
                                       "1\rxa\r\n",
                                       "1 1\r\na\r\n"};

int main(int argc, char **argv)
{
    long rounds = argc > 1 ? atol(argv[1]) : 200000, took = 0, hd = 0, bodies = 0;
    size_t len, end;
    if (argc > 2)
        rs ^= (uint64_t)atol(argv[2]) * 0x2545F4914F6CDD1Dull;
    url_tables();
    addr_tables();
    head_tables();
    for (size_t i = 0; i < sizeof chunk_no / sizeof *chunk_no; i++)
        if (chunks(chunk_no[i], strlen(chunk_no[i]), NULL, &len, &end, -1) != -1)
            die("a bad chunk was taken", chunk_no[i], -1);
    enum { CAP = 50000 };
    char *b = need(CAP), *body = need(CAP), *back = need(CAP);
    for (long r = 0; r < rounds; r++) {
        const char *s = rnd() % 3 ? url_ok[rnd() % (sizeof url_ok / sizeof *url_ok)][0]
                                  : join_ok[rnd() % (sizeof join_ok / sizeof *join_ok)][0];
        size_t n = strlen(s);
        memcpy(b, s, n);
        if (!(rnd() % 500)) {
            size_t k = 7900 + rnd() % 400;
            b[n++] = '/';
            for (size_t i = 0; i < k; i++)
                b[n++] = "a/.?"[rnd() % 9 < 6 ? 0 : 1 + rnd() % 3];
        }
        n = damage(b, n, CAP);
        took += urls(b, n, r);
        addrs(r);
        s = head_ok[rnd() % (sizeof head_ok / sizeof *head_ok)];
        n = strlen(s);
        memcpy(b, s, n);
        if (!(rnd() % 500)) {
            size_t k = rnd() % 40000;
            memmove(b + 17 + k, b + 17, n - 17);
            for (size_t i = 0; i < k; i++)
                b[17 + i] = i % 300 == 299 ? '\n' : i % 300 == 3 ? ':' : 'y';
            n += k;
        } /* at the limits */
        n = damage(b, n, CAP);
        hd += heads(b, n, r);
        size_t m = rnd() % 400;
        for (size_t i = 0; i < m; i++)
            body[i] = (char)(rnd() % 4 ? '0' + rnd() % 10 : rnd());
        n = encode(b, body, m);
        memcpy(b + n, "tail", 4);
        if (chunks(b, n + 4, back, &len, &end, r) != 1 || len != m || memcmp(back, body, m) ||
            end != n)
            die("a good body", b, r);
        n = damage(b, n, CAP);
        bodies += chunks(b, n, NULL, &len, &end, r) == 1;
    }
    printf("fetch_fuzz: %ld rounds, %ld addresses, %ld heads and %ld bodies taken after damage, "
           "nothing outside its buffer\n",
           rounds, took, hd, bodies);
    free(b);
    free(body);
    free(back);
    return 0;
}
