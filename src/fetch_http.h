/* fetch_http.h - what qu_fetch reads from a server before it acts on it: addresses (URLs) and where
 * a redirect leads, the answer's head, chunked bodies, and which internet addresses are public. No
 * I/O, no memory of its own: bytes in, a verdict out, so tests/fetch_fuzz.c can run all of it.
 * Every reader returns 1 = done, 0 = more bytes wanted, < 0 = refused.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef FETCH_HTTP_H
#define FETCH_HTTP_H
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

#if defined __GNUC__ && __GNUC__ >= 7 || defined __clang__
#define QU_FALLTHROUGH __attribute__((fallthrough))
#else
#define QU_FALLTHROUGH (void)0
#endif

#define FETCH_URL_MAX 8192   /* path and query, with the NUL: signed addresses are long */
#define FETCH_HEAD_MAX 32768 /* one answer's head */
#define FETCH_HEAD_LINES 100

struct fetch_url {
    char host[256]; /* lower case; an IPv6 address without its brackets */
    int lit6;       /* it was written as [address] */
    unsigned port;
    char path[FETCH_URL_MAX]; /* from the '/' on, query included, no fragment; only bytes 0x21..0x7e
                               */
};

static int fetch_lc(int c)
{
    return c >= 'A' && c <= 'Z' ? c + 32 : c;
}
static int fetch_digit(int c)
{
    return c >= '0' && c <= '9';
}
static int fetch_alpha(int c)
{
    c = fetch_lc(c);
    return c >= 'a' && c <= 'z';
}
static int fetch_hex(int c)
{
    c = fetch_lc(c);
    return fetch_digit(c) ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* a decimal number at *p, which moves past it; no sign, no blanks, no wrap */
static int fetch_num(const char **p, uint64_t *v)
{
    const char *s = *p;
    uint64_t n = 0;
    if (!fetch_digit((unsigned char)*s))
        return -1;
    for (; fetch_digit((unsigned char)*s); s++) {
        unsigned d = (unsigned)(*s - '0');
        if (n > (UINT64_MAX - d) / 10)
            return -1;
        n = n * 10 + d;
    }
    *p = s;
    *v = n;
    return 0;
}

/* appends s up to its end or a '#' to path[*o..]; anything but printable ASCII refuses (it goes
 * into our request line and onto stderr) */
static int fetch_put(char *path, size_t *o, const char *s)
{
    for (; *s && *s != '#'; s++) {
        if ((unsigned char)*s < 0x21 || (unsigned char)*s > 0x7e || *s == '\\' ||
            *o >= FETCH_URL_MAX - 1)
            return -1; /* a backslash is a '/' to browsers */
        path[(*o)++] = *s;
    }
    path[*o] = 0;
    return 0;
}

/* "." and ".." segments out of p[0..n), which starts with '/'; the new length (RFC 3986, 5.2.4) */
static size_t fetch_dots(char *p, size_t n)
{
    size_t o = 0, i = 0;
    while (i < n) {
        size_t j = i + 1;
        while (j < n && p[j] != '/')
            j++;
        size_t l = j - i - 1;
        if (l == 1 && p[i + 1] == '.') {
            if (j == n)
                p[o++] = '/';
        } else if (l == 2 && p[i + 1] == '.' && p[i + 2] == '.') {
            while (o && p[--o] != '/') {
            }
            if (j == n)
                p[o++] = '/';
        } else {
            memmove(p + o, p + i, j - i);
            o += j - i;
        }
        i = j;
    }
    if (!o)
        p[o++] = '/';
    return o;
}
static void fetch_path_dots(char *path)
{
    size_t q = strcspn(path, "?"), n = strlen(path), o = fetch_dots(path, q);
    memmove(path + o, path + q, n - q + 1);
}

/* host[:port][/path][?query] as it stands after "//". No user@: a browser and a server disagree
 * about such addresses, and we have no use for them. */
static int fetch_authority(const char *s, struct fetch_url *u)
{
    size_t n = 0;
    u->lit6 = 0;
    u->port = 443;
    if (*s == '[') {
        for (s++; fetch_hex((unsigned char)*s) >= 0 || *s == ':' || *s == '.'; s++) {
            if (n >= 64)
                return -1;
            u->host[n++] = (char)fetch_lc(*s);
        }
        u->host[n] = 0;
        struct in6_addr a;
        if (*s++ != ']' || inet_pton(AF_INET6, u->host, &a) != 1)
            return -1;
        u->lit6 = 1;
    } else
        for (; fetch_alpha((unsigned char)*s) || fetch_digit((unsigned char)*s) || *s == '-' ||
               *s == '.' || *s == '_';
             s++) {
            if (n >= 253)
                return -1;
            u->host[n++] = (char)fetch_lc(*s);
        }
    if (!n)
        return -1;
    u->host[n] = 0;
    if (*s == ':') {
        uint64_t p;
        s++;
        if (fetch_num(&s, &p) || !p || p > 65535)
            return -1;
        u->port = (unsigned)p;
    }
    size_t o = 0;
    if (*s != '/') {
        if (*s && *s != '?' && *s != '#')
            return -1;
        u->path[o++] = '/';
    }
    if (fetch_put(u->path, &o, s))
        return -1;
    fetch_path_dots(u->path);
    return 0;
}

/* https://host[:port]/path only; 0 = taken */
static int fetch_url_parse(const char *s, struct fetch_url *u)
{
    static const char sch[] = "https://";
    for (size_t i = 0; i < 8; i++)
        if (fetch_lc((unsigned char)s[i]) != sch[i])
            return -1;
    return fetch_authority(s + 8, u);
}

/* where a Location leads from base: absolute, //host/.., /path, ?query or relative. out is another
 * struct than base. 0 = taken; anything that is not https refuses. */
static int fetch_url_join(const struct fetch_url *base, const char *loc, struct fetch_url *out)
{
    size_t i = 0, o = 0;
    if (fetch_alpha((unsigned char)loc[0]))
        for (i = 1; fetch_alpha((unsigned char)loc[i]) || fetch_digit((unsigned char)loc[i]) ||
                    loc[i] == '+' || loc[i] == '-' || loc[i] == '.';
             i++)
            ;
    if (i && loc[i] == ':')
        return fetch_url_parse(loc, out);
    if (loc[0] == '/' && loc[1] == '/')
        return fetch_authority(loc + 2, out);
    memcpy(out->host, base->host, sizeof out->host);
    out->lit6 = base->lit6;
    out->port = base->port;
    size_t q = strcspn(base->path, "?"), keep = 0; /* how much of the old path stays */
    if (!loc[0] || loc[0] == '#')
        keep = strlen(base->path);
    else if (loc[0] == '?')
        keep = q;
    else if (loc[0] != '/') {
        keep = q;
        while (keep && base->path[keep - 1] != '/')
            keep--;
    }
    memcpy(out->path, base->path, keep);
    o = keep;
    if (fetch_put(out->path, &o, loc) || out->path[0] != '/')
        return -1;
    fetch_path_dots(out->path);
    return 0;
}

/* ---- which addresses may be connected to: public unicast only ---- */
static int fetch_v4_ok(uint32_t a)
{
    static const struct {
        uint32_t net;
        uint8_t bits;
    } no[] = {
        {0x00000000, 8},  /* "this network" */ {0x0a000000, 8},        /* private */
        {0x64400000, 10}, /* shared, CGNAT */ {0x7f000000, 8},         /* loopback */
        {0xa9fe0000, 16}, /* link-local */ {0xac100000, 12},           /* private */
        {0xc0000000, 24}, /* protocol assignments */ {0xc0000200, 24}, /* documentation */
        {0xc0586300, 24}, /* 6to4 relays */ {0xc0a80000, 16},          /* private */
        {0xc6120000, 15}, /* benchmarks */ {0xc6336400, 24},           /* documentation */
        {0xa83f8110, 32},                                              /* Azure's own services */
        {0xcb007100, 24}, /* documentation */ {0xe0000000, 3}, /* multicast, reserved, broadcast */
    };
    for (size_t i = 0; i < sizeof no / sizeof *no; i++)
        if (!((a ^ no[i].net) >> (32 - no[i].bits)))
            return 0;
    return 1;
}
static uint32_t fetch_be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
/* 1 = a leads to an IPv4 address, *v4: NAT64 with one of the two prefixes set aside for it
 * (64:ff9b::/96, and 64:ff9b:1::/96 of the networks' own /48, RFC 8215), or 6to4. A NAT64 prefix of
 * the network's own choosing cannot be told from a server: one out of fd00::/8 is refused with the
 * rest of it, one out of the provider's space is connected to without a look inside. */
static int fetch_v6_inner(const uint8_t *a, uint32_t *v4)
{
    uint32_t w = fetch_be32(a), x = fetch_be32(a + 4);
    if (w == 0x0064ff9b && (!x || x == 0x00010000) && !fetch_be32(a + 8)) {
        *v4 = fetch_be32(a + 12);
        return 1;
    }
    if (w >> 16 == 0x2002) {
        *v4 = fetch_be32(a + 2);
        return 1;
    }
    return 0;
}
static int fetch_v6_ok(const uint8_t *a)
{
    uint32_t w = fetch_be32(a), v4;
    if (w == 0x0064ff9b)
        return fetch_v6_inner(a, &v4) &&
               fetch_v4_ok(v4); /* NAT64: the IPv4 server behind it decides */
    if ((a[0] & 0xe0) != 0x20)
        return 0; /* only 2000::/3 is handed out: ::, ::1, IPv4-mapped, fc00::/7, fe80::/10,
                     ff00::/8 all fall here */
    if (w == 0x20010000)
        return fetch_v4_ok(fetch_be32(a + 4)) &&
               fetch_v4_ok(
                   ~fetch_be32(a + 12)); /* Teredo: its server, and the client it tunnels to */
    if (w >> 9 == 0x20010000 >> 9)
        return 0; /* the rest of 2001::/23: special purposes */
    if (w == 0x20010db8 || w >> 12 == 0x3fff0)
        return 0; /* documentation */
    if (w >> 16 == 0x2002)
        return fetch_v4_ok(fetch_be32(a + 2)); /* 6to4: a tunnel to that IPv4 address */
    return 1;
}
/* 1 = sa may be connected to. Asked about the very address handed to connect(), never about a name.
 */
static int fetch_addr_ok(const struct sockaddr *sa)
{
    if (sa->sa_family == AF_INET) {
        struct sockaddr_in s;
        memcpy(&s, sa, sizeof s);
        return fetch_v4_ok(ntohl(s.sin_addr.s_addr));
    }
    if (sa->sa_family == AF_INET6) {
        struct sockaddr_in6 s;
        memcpy(&s, sa, sizeof s);
        return fetch_v6_ok(s.sin6_addr.s6_addr);
    }
    return 0;
}

/* ---- an answer's head ---- */
struct fetch_head {
    int status; /* 100..599 */
    int has_len, has_coding, chunked, has_loc;
    int range; /* Content-Range: 0 none, 1 "from-to/total", 2 the "star/total" of a 416, 3 one that
                  says nothing usable */
    int has_total; /* with range 1: the total was a number, not '*' */
    uint64_t len, from, to, total;
    char loc[FETCH_URL_MAX];
    /* the reader's own */
    size_t all, n;
    unsigned lines;
    int over;
    char line[FETCH_URL_MAX + 64];
};
static void fetch_head_init(struct fetch_head *h)
{
    memset(h, 0, offsetof(struct fetch_head, loc));
    h->loc[0] = 0;
    h->all = h->n = 0;
    h->lines = 0;
    h->over = 0;
}

/* name is lower case; does s[0..n) spell it, in any case */
static int fetch_is(const char *s, size_t n, const char *name)
{
    for (size_t i = 0; i < n; i++)
        if (!name[i] || fetch_lc((unsigned char)s[i]) != name[i])
            return 0;
    return !name[n];
}
static int fetch_range(const char *p, struct fetch_head *h)
{
    if (!fetch_is(p, 6, "bytes "))
        return 3; /* (stops at the end of a shorter one) */
    p += 6;
    if (p[0] == '*' && p[1] == '/') {
        p += 2;
        return fetch_num(&p, &h->total) || *p ? 3 : 2;
    }
    if (fetch_num(&p, &h->from) || *p++ != '-' || fetch_num(&p, &h->to) || *p++ != '/' ||
        h->from > h->to)
        return 3;
    h->has_total = !(p[0] == '*' && !p[1]);
    return h->has_total && (fetch_num(&p, &h->total) || *p || h->to >= h->total) ? 3 : 1;
}
static int fetch_head_line(struct fetch_head *h)
{
    char *l = h->line;
    size_t n = h->n;
    if (!h->lines++) { /* HTTP/1.x NNN, then anything */
        if (h->over || n < 12 || memcmp(l, "HTTP/1.", 7) || !fetch_digit((unsigned char)l[7]) ||
            l[8] != ' ' || (l[12] && l[12] != ' '))
            return -1;
        for (int i = 9; i < 12; i++) {
            if (!fetch_digit((unsigned char)l[i]))
                return -1;
            h->status = h->status * 10 + (l[i] - '0');
        }
        return h->status < 100 || h->status > 599 ? -1 : 0;
    }
    if (!n && !h->over)
        return h->chunked && h->has_len ? -1
                                        : 1; /* both: one of them lies about where the body ends */
    if (h->lines > FETCH_HEAD_LINES || l[0] == ' ' || l[0] == '\t')
        return -1; /* no folded lines */
    size_t c = strcspn(l, ":");
    if (!c || c == n || l[c - 1] == ' ' || l[c - 1] == '\t')
        return -1;
    char *v = l + c + 1, *e = l + n;
    while (*v == ' ' || *v == '\t')
        v++;
    while (e > v && (e[-1] == ' ' || e[-1] == '\t'))
        e--;
    *e = 0;
    int which = fetch_is(l, c, "content-length")      ? 1
                : fetch_is(l, c, "transfer-encoding") ? 2
                : fetch_is(l, c, "location")          ? 3
                : fetch_is(l, c, "content-range")     ? 4
                                                      : 0;
    if (!which)
        return 0; /* not ours: any length, any content */
    if (h->over)
        return -1;
    const char *p = v;
    uint64_t x;
    switch (which) {
    case 1:
        if (fetch_num(&p, &x) || *p || (h->has_len && x != h->len))
            return -1;
        h->has_len = 1;
        h->len = x;
        break;
    case 2:
        if (h->has_coding++)
            return -1;
        if (fetch_is(v, (size_t)(e - v), "chunked"))
            h->chunked = 1;
        else if (!fetch_is(v, (size_t)(e - v), "identity"))
            return -1; /* gzip and the like: never asked for */
        break;
    case 3:
        if (h->has_loc || (size_t)(e - v) >= sizeof h->loc)
            return -1;
        memcpy(h->loc, v, (size_t)(e - v) + 1);
        h->has_loc = 1;
        break;
    case 4: /* a wrong one is no reason to refuse the answer: the caller asks again without Range */
        h->range = h->range ? 3 : fetch_range(v, h);
        break;
    }
    return 0;
}
/* feeds the head; 1 when its empty line is through, *used = how much of buf belonged to it */
static int fetch_head_feed(struct fetch_head *h, const uint8_t *buf, size_t n, size_t *used)
{
    size_t i = 0;
    int r = 0;
    while (i < n && !r) {
        uint8_t c = buf[i++];
        if (++h->all > FETCH_HEAD_MAX || !c) {
            r = -1;
            break;
        }
        if (c != '\n') {
            if (h->n < sizeof h->line - 1)
                h->line[h->n++] = (char)c;
            else
                h->over = 1;
            continue;
        } /* a longer line is cut; it only matters if it is one we read */
        if (h->n && h->line[h->n - 1] == '\r')
            h->n--;
        h->line[h->n] = 0;
        r = fetch_head_line(h);
        h->n = 0;
        h->over = 0;
    }
    *used = i;
    return r;
}

/* ---- a chunked body ---- */
struct fetch_chunk {
    int st;
    unsigned count; /* digits of a size, bytes of an extension or of the trailers */
    uint64_t left;  /* of the chunk being read */
    const uint8_t *data;
    size_t dlen; /* after each feed: body bytes inside buf, to be written out */
};
enum {
    FETCH_C_SIZE,
    FETCH_C_PAD,
    FETCH_C_EXT,
    FETCH_C_LF,
    FETCH_C_DATA,
    FETCH_C_END,
    FETCH_C_END_LF,
    FETCH_C_TRAIL,
    FETCH_C_TRAIL0
};
static void fetch_chunk_init(struct fetch_chunk *c)
{
    memset(c, 0, sizeof *c);
}
/* reads up to the end of one run of body bytes (data, dlen) or of buf; 1 when the last chunk and
 * the trailers are through. Call again with the rest while *used < n. */
static int fetch_chunk_feed(struct fetch_chunk *c, const uint8_t *buf, size_t n, size_t *used)
{
    size_t i = 0;
    c->data = NULL;
    c->dlen = 0;
    *used = 0;
    while (i < n) {
        if (c->st == FETCH_C_DATA) {
            size_t k = n - i;
            if (k > c->left)
                k = (size_t)c->left;
            c->data = buf + i;
            c->dlen = k;
            c->left -= k;
            i += k;
            if (!c->left)
                c->st = FETCH_C_END;
            break;
        }
        uint8_t ch = buf[i++];
        int v;
        switch (c->st) {
        case FETCH_C_SIZE:
            if ((v = fetch_hex(ch)) >= 0) {
                if (c->count++ >= 16)
                    return -1;
                c->left = c->left << 4 | (unsigned)v;
                break;
            }
            if (!c->count)
                return -1;
            c->count = 0;
            c->st = FETCH_C_PAD;
            QU_FALLTHROUGH;
        case FETCH_C_PAD: /* blanks after the size, as some servers write them */
            if (ch == ' ' || ch == '\t') {
                if (++c->count > 256)
                    return -1;
                break;
            }
            c->st = FETCH_C_EXT;
            if (ch != ';' && ch != '\r' && ch != '\n')
                return -1;
            QU_FALLTHROUGH;
        case FETCH_C_EXT: /* ;extensions: skipped */
            if (ch == '\n')
                c->st = c->left ? FETCH_C_DATA : FETCH_C_TRAIL0;
            else if (ch == '\r')
                c->st = FETCH_C_LF;
            else if ((ch < 0x20 && ch != '\t') || ++c->count > 256)
                return -1;
            if (c->st == FETCH_C_TRAIL0)
                c->count = 0;
            break;
        case FETCH_C_LF:
            if (ch != '\n')
                return -1;
            c->st = c->left ? FETCH_C_DATA : FETCH_C_TRAIL0;
            c->count = 0;
            break;
        case FETCH_C_END: /* the line end after a chunk's bytes */
            if (ch == '\r')
                c->st = FETCH_C_END_LF;
            else if (ch == '\n') {
                c->st = FETCH_C_SIZE;
                c->count = 0;
            } else
                return -1;
            break;
        case FETCH_C_END_LF:
            if (ch != '\n')
                return -1;
            c->st = FETCH_C_SIZE;
            c->count = 0;
            break;
        case FETCH_C_TRAIL0: /* at the start of a trailer line: an empty one ends it all */
        case FETCH_C_TRAIL:
            if (!ch || ++c->count > 4096)
                return -1;
            if (ch == '\n') {
                if (c->st == FETCH_C_TRAIL0) {
                    *used = i;
                    return 1;
                }
                c->st = FETCH_C_TRAIL0;
            } else if (ch != '\r')
                c->st = FETCH_C_TRAIL;
            break;
        default:
            return -1;
        }
    }
    *used = i;
    return 0;
}
#endif
