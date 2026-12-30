/* fetch.c - one file over https into a file, within fixed limits (qupdate_fetch.h)
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 *
 * A server can send us anywhere with a redirect. So connections go to port 443 of public addresses
 * only (may_connect, asked about the address that connect() gets), and to none of this machine's
 * own networks: with IPv6 the printer next door has a public address too. What is left: the
 * router's own outside IPv4 address, which nothing here can know. Sent: GET, Host, User-Agent,
 * Accept, Connection and Range, nothing about the machine. Messages name hosts and paths, never a
 * query (signed addresses carry tokens there), and of what a server chose only the address it
 * redirects to, in printable ASCII.
 */
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "fetch_http.h"
#include "qupdate_fetch.h"
#include "release_file.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wundef" /* (theirs) */
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/net_sockets.h" /* its error numbers only */
#include "mbedtls/oid.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "psa/crypto.h"
#pragma GCC diagnostic pop
#ifndef QU_MBEDTLS_CONFIG_H
#error "MBEDTLS_CONFIG_FILE is somebody else's"
#endif
_Static_assert(sizeof(off_t) >= 8, "files of 2 GB: _FILE_OFFSET_BITS came too late");

enum {
    X_USAGE = QU_FETCH_USAGE,
    X_NET,
    X_TLS,
    X_ANSWER,
    X_GONE,
    X_BIG,
    X_TIME,
    X_FILE,
    X_CUT,
    R_REDIR = -1,
    R_AGAIN = -2
};
#ifndef QU_FETCH_USER_AGENT
#define QU_FETCH_USER_AGENT "qupdate"
#endif
int qu_i_fetch_lock = -1;
#define HOPS 8
#define CONNECT_MS                                                                              \
    8000 /* to connect, and again for the handshake, while another address is left: a dead IPv6 \
            way must not eat the time of IPv4 */
#define FRAME_SLACK \
    (1u << 20) /* chunk sizes and extensions of one answer: no more than its body and this */

static uint64_t max_bytes, size, /* of FILE.part, never above max_bytes */
    have,                        /* so much of it is what this address has sent, or goes on from */
    kept,                        /* and so much is from before this run */
    base;                        /* where this address began to write */
static int resume, fam, any_port, any_addr, any_cert, pfd,
    wrote, /* this address put bytes into FILE.part */
    whole; /* and all of the file is in it, on the disk */
static int64_t t_end, idle_ms;
static const char *who, *ca_file;
static uint32_t bad_cert;
static const char *out;
static char part[PATH_MAX];
static struct {
    int fd;
    int64_t until;
    mbedtls_ssl_context ssl;
} c;
static mbedtls_ssl_config conf;
static mbedtls_ctr_drbg_context drbg;
static mbedtls_entropy_context ent;

/* What Linux does in one step and others in two */
#ifndef __linux__
static int no_exec(int fd)
{
    return fd < 0 ? fd : fcntl(fd, F_SETFD, FD_CLOEXEC) ? (close(fd), -1) : fd;
}
#endif
static int make_pipe(int p[2])
{
#ifdef __linux__
    return pipe2(p, O_CLOEXEC);
#else
    if (pipe(p))
        return -1;
    if (no_exec(p[0]) < 0) {
        close(p[1]);
        return -1;
    }
    if (no_exec(p[1]) < 0) {
        close(p[0]);
        return -1;
    }
    return 0;
#endif
}
static int make_socket(int family)
{
#ifdef __linux__
    return socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
#else
    int on = 1, fd = no_exec(socket(family, SOCK_STREAM, 0));
    if (fd >= 0 && (fcntl(fd, F_SETFL, O_NONBLOCK) ||
                    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof on))) {
        close(fd);
        fd = -1;
    }
    return fd;
#endif
}
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define NO_CLOCK (INT64_MAX / 2) /* later than any deadline: without a clock the time is up */
static int64_t now_ms(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t))
        return NO_CLOCK;
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* "host[:port]/path" for stderr: the parser left only printable ASCII in both; the query stays out
 */
static const char *name(const struct fetch_url *u, char *b, size_t cap)
{
    size_t q = strcspn(u->path, "?");
    char port[8] = "";
    if (u->port != 443)
        snprintf(port, sizeof port, ":%u", u->port);
    snprintf(b, cap, "%s%s%.*s%s", u->host, port, q > 120 ? 120 : (int)q, u->path,
             q > 120 ? "..." : "");
    return b;
}
__attribute__((format(printf, 2, 3))) static void say(const struct fetch_url *u, const char *fmt,
                                                      ...)
{
    char b[400], m[400];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(m, sizeof m, fmt, ap);
    va_end(ap);
    fprintf(stderr, "%s: %s: %s\n", who, name(u, b, sizeof b), m);
}

/* until the socket is ready, `until` or the end of the run; 0 = ready */
static int wait_fd(int fd, short ev, int64_t until)
{
    for (;;) {
        int64_t n = now_ms(), lim = until < t_end ? until : t_end;
        if (n >= lim)
            return -1;
        struct pollfd p = {fd, ev, 0};
        int r = poll(&p, 1, lim - n > 60000 ? 60000 : (int)(lim - n));
        if (r > 0)
            return 0;
        if (r < 0 && errno != EINTR) { /* (the caller will say that time ran out) */
            fprintf(stderr, "%s: cannot wait: %s\n", who, strerror(errno));
            return -1;
        }
    }
}

/* ---- FILE.part ---- */
static int part_cut(uint64_t to)
{
    if (ftruncate(pfd, (off_t)to)) {
        fprintf(stderr, "%s: cannot shorten %s: %s\n", who, part, strerror(errno));
        return X_FILE;
    }
    have = size = to;
    if (kept > to)
        kept = to;
    return 0;
}
/* Others could write to it, and may still have it open: nothing in it can be relied on. Its mode
 * stays, for the next run to see. (FAT mounted for all to write is started afresh each time too.)
 */
static int part_loose(const struct stat *st)
{
    return st->st_nlink != 1 || st->st_mode & 022;
}
/* Is it our file that has the name? 1 yes, 0 no, -1 that can't be found out */
static int part_ours(int fd)
{
    struct stat st, at;
    if (fstat(fd, &st))
        return -1;
    if (lstat(part, &at))
        return errno == ENOENT ? 0 : -1;
    return at.st_dev == st.st_dev && at.st_ino == st.st_ino;
}
/* The lock is for as long as we have it open. Without it a second run on the same FILE would go on
 * writing into ours after the caller has checked it. Without --resume it is a new file always. */
static int part_open(void)
{
    struct stat st;
    int n = snprintf(part, sizeof part, "%s.part", out);
    if (n < 0 || (size_t)n >= sizeof part) {
        fprintf(stderr, "%s: the file's name is too long\n", who);
        return X_USAGE;
    }
    for (int i = 0; i < 20; i++) {
        /* O_NONBLOCK: a pipe planted under the name must not hold us */
        int fresh = 0, fd = open(part, O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        if (fd < 0 && errno == EINTR)
            continue;
        if (fd < 0 && errno == ENOENT) {
            fresh = 1;
            fd = open(part, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
            if (fd < 0 && (errno == EEXIST || errno == EINTR))
                continue;
            if (fd < 0)
                break;
        }
        if (fd < 0 || fstat(fd, &st) || !S_ISREG(st.st_mode)) {
            if (fd >= 0)
                close(fd);
            /* Without the lock only a link, a pipe and the like are deleted. A file that can't be
             * opened stays: another run may be writing it. */
            if (lstat(part, &st)) {
                if (errno != ENOENT)
                    break;
            } else if (S_ISREG(st.st_mode) || unlink(part))
                break;
            continue;
        }
        if (flock(fd, LOCK_EX | LOCK_NB)) {
            int busy = errno == EWOULDBLOCK;
            close(fd);
            if (!busy)
                break;
            fprintf(stderr, "%s: %s is being written by another download\n", who, part);
            return X_FILE;
        }
        n = part_ours(fd);
        if (n != 1) { /* 0: the one before us was just done with it */
            close(fd);
            if (n)
                break;
            continue;
        }
        /* Ours alone, whatever the umask took. An old one may have been anybody's to read: that
         * ends here, or the file does */
        if ((!fresh && (!resume || part_loose(&st) || st.st_uid != geteuid())) ||
            (fchmod(fd, 0600) && !fresh)) {
            n = unlink(part);
            close(fd);
            if (n)
                break;
            continue;
        }
        if (fstat(fd, &st)) {
            close(fd);
            break;
        } /* (its size, now that nobody else writes) */
        pfd = fd;
        have = kept = size = (uint64_t)st.st_size;
        return have > max_bytes ? part_cut(0) : 0;
    }
    fprintf(stderr, "%s: cannot write %s\n", who, part);
    return X_FILE;
}
/* The next bytes of the file. What is there already is only compared: a server that sends all of it
 * again takes nothing away, unless it is another file. That goes from the first byte that differs.
 */
static int sink(const uint8_t *b, size_t n)
{
    while (n && have < size) {
        uint8_t old[4096];
        size_t k = n < sizeof old ? n : sizeof old, same = 0;
        ssize_t r;
        if (k > size - have)
            k = (size_t)(size - have);
        r = pread(pfd, old, k, (off_t)have);
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            return X_FILE;
        while (same < (size_t)r && old[same] == b[same])
            same++;
        b += same;
        n -= same;
        have += same;
        if ((!r || same < (size_t)r) && part_cut(have))
            return X_FILE;
    }
    if (n > max_bytes - have) /* (only now: however it is cut up, the comparing comes first) */
        return X_BIG;
    if (n && !wrote) {
        base = have;
        wrote = 1;
    }
    while (n) {
        ssize_t w = pwrite(pfd, b, n, (off_t)have);
        if (w < 0 && errno == EINTR)
            continue;
        if (!w)
            errno = ENOSPC;
        if (w <= 0)
            return X_FILE;
        b += w;
        n -= (size_t)w;
        have += (uint64_t)w;
        size = have;
    }
    return 0;
}
static int to_disk(int fd)
{
#ifdef F_FULLFSYNC /* macOS: fsync leaves it in the disk's own memory */
    if (!fcntl(fd, F_FULLFSYNC))
        return 0;
#endif
    return fsync(fd);
}
/* the whole file is in FILE.part: on the disk first, then under its name */
static int part_done(void)
{
    int r;
    while ((r = to_disk(pfd)) && errno == EINTR) {
    }
    if (r) {
        fprintf(stderr, "%s: cannot write %s: %s\n", who, part, strerror(errno));
        return X_FILE;
    }
    r = part_ours(pfd);
    if (r != 1) {
        fprintf(stderr, "%s: %s is %s\n", who, part,
                r ? "there no more, or can't be looked at" : "another file by now");
        return X_FILE;
    }
    whole = 1;
    if (rename(part, out)) {
        fprintf(stderr, "%s: cannot give %s its name: %s. All of it is in %s\n", who, out,
                strerror(errno), part);
        return X_FILE;
    }
    char dir[PATH_MAX];
    const char *s = strrchr(
        out, '/'); /* the new name on the disk too; a filesystem that cannot do it is no error */
    int n = snprintf(dir, sizeof dir, "%.*s", s ? (int)(s - out) + 1 : 1, s ? out : ".");
    if (n > 0 && (size_t)n < sizeof dir) {
        int d = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (d >= 0) {
            if (fsync(d) && errno == EIO)
                fprintf(stderr, "%s: note: the disk failed: look whether %s is still there\n", who,
                        out);
            close(d);
        }
    }
    return 0;
}

/* ---- the connection ---- */
#define OWN6_BITS 48 /* what a provider gives one house at most: its other networks share it */
/* 1 = sa is this machine or a neighbour on one of its networks (IPv6: within the same /48), or that
 * cannot be found out. A NAT64 or 6to4 address is also asked about by the IPv4 address it leads to.
 */
static int ours(const struct sockaddr *sa)
{
    struct ifaddrs *all, *i;
    struct sockaddr_in s4;
    struct sockaddr_in6 s6;
    const uint8_t *d6 = NULL;
    uint32_t d4 = 0;
    int v4 = 1, hit = 0;
    if (sa->sa_family == AF_INET) {
        memcpy(&s4, sa, sizeof s4);
        d4 = ntohl(s4.sin_addr.s_addr);
    } else {
        memcpy(&s6, sa, sizeof s6);
        d6 = s6.sin6_addr.s6_addr;
        v4 = fetch_v6_inner(d6, &d4);
    }
    if (getifaddrs(&all))
        return 1;
    for (i = all; i && !hit; i = i->ifa_next) {
        if (!i->ifa_addr || !i->ifa_netmask)
            continue;
        if ((i->ifa_flags & IFF_POINTOPOINT) &&
            i->ifa_dstaddr) { /* the other end of a tunnel or a modem line */
            if (i->ifa_dstaddr->sa_family == AF_INET && v4 &&
                ntohl(
                    ((const struct sockaddr_in *)(const void *)i->ifa_dstaddr)->sin_addr.s_addr) ==
                    d4) {
                hit = 1;
                break;
            }
            if (i->ifa_dstaddr->sa_family == AF_INET6 && d6 &&
                !memcmp(&((const struct sockaddr_in6 *)(const void *)i->ifa_dstaddr)->sin6_addr, d6,
                        16)) {
                hit = 1;
                break;
            }
        }
        if (i->ifa_addr->sa_family == AF_INET && v4) {
            uint32_t a = ntohl(
                         ((const struct sockaddr_in *)(const void *)i->ifa_addr)->sin_addr.s_addr),
                     m = ntohl(((const struct sockaddr_in *)(const void *)i->ifa_netmask)
                                   ->sin_addr.s_addr);
            hit = !((d4 ^ a) & (m ? m : ~0u)); /* (a tunnel without a mask: itself only) */
        } else if (i->ifa_addr->sa_family == AF_INET6 && d6) {
            const uint8_t
                *a = ((const struct sockaddr_in6 *)(const void *)i->ifa_addr)->sin6_addr.s6_addr,
                *m = ((const struct sockaddr_in6 *)(const void *)i->ifa_netmask)->sin6_addr.s6_addr;
            static const uint8_t none[OWN6_BITS / 8];
            const int no_mask = !memcmp(m, none, sizeof none);
            hit = 1;
            for (int k = 0; k < OWN6_BITS / 8; k++)
                if ((d6[k] ^ a[k]) & (no_mask ? 0xff : m[k]))
                    hit = 0;
        }
    }
    freeifaddrs(all);
    return hit;
}
static int may_connect(const struct sockaddr *sa)
{
#ifdef QU_FETCH_TEST /* --allow-local: this machine's own addresses only */
    if (any_addr == 2) {
        if (sa->sa_family == AF_INET &&
            ((const uint8_t *)&((const struct sockaddr_in *)(const void *)sa)->sin_addr)[0] == 127)
            return 1;
        if (sa->sa_family == AF_INET6 &&
            IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)(const void *)sa)->sin6_addr))
            return 1;
        return fetch_addr_ok(sa) && !ours(sa);
    }
#endif
    return any_addr || (fetch_addr_ok(sa) && !ours(sa));
}
static int port_ok(const struct fetch_url *u)
{
    return u->port == 443 || any_port;
}
/* The name's addresses, asked for in a child: getaddrinfo knows no deadline of ours, a child can be
 * ended. They come back through a pipe; how many, or minus an exit code. */
struct addr {
    socklen_t len;
    struct sockaddr_storage sa;
};
static int lookup(const struct fetch_url *u, struct addr *ad, int max)
{
    char port[8];
    int p[2];
    size_t got = 0, cap = (size_t)max * sizeof *ad;
    int late = 0;
    ssize_t r;
    snprintf(port, sizeof port, "%u", u->port);
    pid_t kid = make_pipe(p) ? -2 : fork();
    if (kid < 0) {
        if (kid == -1) {
            close(p[0]);
            close(p[1]);
        }
        say(u, "cannot start the name lookup");
        return -X_NET;
    }
    if (!kid) {
        close(pfd); /* and the locks, should we be killed before it ends */
        if (qu_i_fetch_lock >= 0)
            close(qu_i_fetch_lock);
        struct addrinfo hints = {.ai_family = fam,
                                 .ai_socktype = SOCK_STREAM,
                                 .ai_flags = AI_NUMERICSERV},
                        *res, *a;
        int e = getaddrinfo(u->host, port, &hints, &res);
        /* musl gives nothing when one of its two questions fails: a router that knows no AAAA must
         * not cost the A */
        if (e && fam == AF_UNSPEC) {
            hints.ai_family = AF_INET;
            e = getaddrinfo(u->host, port, &hints, &res);
        }
        if (e && fam == AF_UNSPEC) {
            hints.ai_family = AF_INET6;
            e = getaddrinfo(u->host, port, &hints, &res);
        }
        if (e)
            _exit(1);
        for (a = res; a && max--; a = a->ai_next) {
            struct addr one = {.len = a->ai_addrlen};
            if (a->ai_addrlen > sizeof one.sa)
                continue;
            memcpy(&one.sa, a->ai_addr, a->ai_addrlen);
            ssize_t w; /* (whole or not at all: it is far below PIPE_BUF) */
            while ((w = write(p[1], &one, sizeof one)) < 0 && errno == EINTR) {
            }
            if (w != sizeof one)
                break;
        }
        _exit(0);
    }
    close(p[1]);
    for (int64_t until = now_ms() + idle_ms; got < cap; got += (size_t)r) {
        if (wait_fd(p[0], POLLIN, until)) {
            late = 1;
            break;
        }
        r = read(p[0], (char *)ad + got, cap - got);
        if (r < 0 && errno == EINTR)
            r = 0;
        else if (r <= 0)
            break;
    }
    /* (ended and gone, if the program ignores SIGCHLD: its number may be somebody else's) */
    close(p[0]);
    if (!waitpid(kid, NULL, WNOHANG))
        kill(kid, SIGKILL);
    while (waitpid(kid, NULL, 0) < 0 && errno == EINTR) {
    }
    if (got >= sizeof *ad)
        return (int)(got / sizeof *ad);
    say(u, late ? "time ran out looking up the name" : "no address for this name");
    return late ? -X_TIME : -X_NET;
}
/* The library goes round by itself over records it skips (alerts that only warn, tickets,
 * change-cipher records) for as long as a server sends them, and a body that never pauses never
 * lets us wait. So the clock is read here: "would block" brings the library back to tls_wait, which
 * finds the time gone. */
static int late(void)
{
    int64_t n = now_ms();
    return n >= t_end || n >= c.until;
}
static int bio_send(void *p, const unsigned char *b, size_t n)
{
    (void)p;
    ssize_t r = send(c.fd, b, n, MSG_NOSIGNAL);
    return r >= 0                              ? (int)r
           : errno == EAGAIN || errno == EINTR ? MBEDTLS_ERR_SSL_WANT_WRITE
                                               : MBEDTLS_ERR_NET_SEND_FAILED;
}
static int bio_recv(void *p, unsigned char *b, size_t n)
{
    if (late())
        return MBEDTLS_ERR_SSL_WANT_READ;
    (void)p;
    ssize_t r = recv(c.fd, b, n, 0);
    return r >= 0                              ? (int)r
           : errno == EAGAIN || errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ
                                               : MBEDTLS_ERR_NET_RECV_FAILED;
}
/* r from the library: 1 = it waited for the socket, call again; 0 = r is final; -1 = time ran out
 */
static int tls_wait(int r)
{
    if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE)
        return 0;
    return wait_fd(c.fd, r == MBEDTLS_ERR_SSL_WANT_READ ? POLLIN : POLLOUT, c.until) ? -1 : 1;
}
#ifdef QU_FETCH_NO_CERTIFICATE_CHECK
/* The library reads every certificate a server sends and gives up on one it cannot place. Nothing
 * is verified here and only the first one's key is used, so CMakeLists.txt has the library's two
 * readers of a chain call this: the first as it is, critical extensions and all, the others not at
 * all. */
static int any_ext(void *p, mbedtls_x509_crt const *crt, mbedtls_x509_buf const *oid, int critical,
                   const unsigned char *b, const unsigned char *e)
{
    (void)p;
    (void)crt;
    (void)oid;
    (void)critical;
    (void)b;
    (void)e;
    return 0;
}
int qu_fetch_crt(mbedtls_x509_crt *chain, const unsigned char *b, size_t n);
int qu_fetch_crt(mbedtls_x509_crt *chain, const unsigned char *b, size_t n)
{
    return chain->version ? 0
                          : mbedtls_x509_crt_parse_der_with_ext_cb(chain, b, n, 1, any_ext, NULL);
}
#endif
/* The name the server picks its site by. An address written out is no name; but where certificates
 * are checked the library compares with it, and without one it would take any server's. */
static const char *tls_name(const struct fetch_url *u)
{
#ifdef QU_FETCH_NO_CERTIFICATE_CHECK
    struct in_addr v4;
    if (u->lit6 || inet_pton(AF_INET, u->host, &v4) == 1)
        return NULL;
#endif
    return u->host;
}
/* the handshake on c.fd within ms; on failure the connection is gone and *err is the library's word
 */
static int tls_open(const struct fetch_url *u, int64_t ms, int *err)
{
    int r = -1, w = 0;
    mbedtls_ssl_init(&c.ssl);
    mbedtls_ssl_set_bio(&c.ssl, NULL, bio_send, bio_recv, NULL);
    c.until = now_ms() + ms;
    if (!mbedtls_ssl_setup(&c.ssl, &conf) && !mbedtls_ssl_set_hostname(&c.ssl, tls_name(u)))
        while ((r = mbedtls_ssl_handshake(&c.ssl)) && (w = tls_wait(r)) > 0) {
        }
    if (!r)
        return 0;
    *err = r;
    bad_cert = mbedtls_ssl_get_verify_result(&c.ssl);
    mbedtls_ssl_free(&c.ssl);
    close(c.fd);
    return w ? X_TIME : X_TLS;
}
/* Connected and TLS up, at the first of the name's addresses that does both: an IPv6 way that takes
 * the call and then says nothing must not keep us from IPv4. 0 or an exit code. */
static int dial(const struct fetch_url *u)
{
    static struct addr ad[16];
    int n = lookup(u, ad, 16), rc = X_NET, shut = 0, err = 0;
    if (n < 0)
        return -n;
    for (int i = 0; i < n && now_ms() < t_end; i++) {
        const struct sockaddr *sa = (const struct sockaddr *)&ad[i].sa;
        int64_t ms = i + 1 < n && idle_ms > CONNECT_MS ? CONNECT_MS : idle_ms;
        if (ad[i].len > sizeof ad[i].sa || !may_connect(sa)) {
            shut = 1;
            continue;
        }
        int fd = make_socket(sa->sa_family);
        if (fd < 0)
            continue;
        int r = connect(fd, sa,
                        ad[i].len); /* the address that was just checked, no second lookup */
        if (r && errno == EINPROGRESS && !wait_fd(fd, POLLOUT, now_ms() + ms)) {
            int e = 0;
            socklen_t l = sizeof e;
            r = getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &l) || e;
        }
        if (r) {
            close(fd);
            continue;
        }
        c.fd = fd;
        if (!(rc = tls_open(u, ms, &err)))
            return 0;
    }
    if (rc == X_NET && now_ms() >= t_end)
        rc = X_TIME, say(u, "time ran out before a connection");
    else if (rc == X_NET)
        say(u, shut ? "not a public address: not connected" : "no connection");
    else if (rc == X_TIME)
        say(u, "time ran out in the TLS handshake");
    else if (err == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED)
        say(u, "the server's certificate is not accepted: %s",
            bad_cert & (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)
                ? "expired, or this machine's clock is wrong"
            : bad_cert & MBEDTLS_X509_BADCERT_EXT_KEY_USAGE
                ? "it, or one above it, is limited to other uses or names"
            : bad_cert & MBEDTLS_X509_BADCERT_CN_MISMATCH ? "it is for another name"
                                                          : "not by an authority trusted here");
    else
        say(u, "TLS failed (-0x%04x)", (unsigned)-err);
    return rc;
}
static void tls_close(void)
{
    (void)mbedtls_ssl_close_notify(&c.ssl); /* one try, no waiting */
    mbedtls_ssl_free(&c.ssl);
    close(c.fd);
}
/* > 0 bytes, 0 the server closed properly (close_notify), or minus an exit code */
static int tls_read(uint8_t *b, size_t n)
{
    for (;;) {
        int r = mbedtls_ssl_read(&c.ssl, b, n), w;
        if (r > 0)
            return r;
        if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY)
            return 0;
        if (!(w = tls_wait(r)))
            return -X_CUT; /* the line dropped, or a damaged record */
        if (w < 0)
            return -X_TIME;
    }
}
static int tls_write(const char *b, size_t n)
{
    while (n) {
        int r = mbedtls_ssl_write(&c.ssl, (const unsigned char *)b, n), w;
        if (r > 0) {
            b += r;
            n -= (size_t)r;
            continue;
        }
        if (!(w = tls_wait(r)))
            return X_CUT;
        if (w < 0)
            return X_TIME;
    }
    return 0;
}

/* One request. 0 = the whole file is in FILE.part, R_REDIR = go to *next, R_AGAIN = ask again from
 * the start (the server would not continue what we have), or an exit code. */
static int one(const struct fetch_url *u, struct fetch_url *next, int afresh)
{
    static uint8_t buf[16384];
    static struct fetch_head h;
    static char req[FETCH_URL_MAX + 512];
    char port[8] = "", range[48] = "", nm[400];
    const uint64_t from = afresh ? 0 : have;
    size_t len = 0, pos = 0, used;
    int r, infos = 0;
    int rc = dial(u);
    if (rc)
        return rc;
    if (u->port != 443)
        snprintf(port, sizeof port, ":%u", u->port);
    if (from)
        snprintf(range, sizeof range, "Range: bytes=%llu-\r\n", (unsigned long long)from);
    r = snprintf(req, sizeof req,
                 "GET %s HTTP/1.1\r\nHost: %s%s%s%s\r\nUser-Agent: " QU_FETCH_USER_AGENT
                 "\r\nAccept: */*\r\nConnection: close\r\n%s\r\n",
                 u->path, u->lit6 ? "[" : "", u->host, u->lit6 ? "]" : "", port, range);
    if (r < 0 || (size_t)r >= sizeof req) {
        say(u, "the request can't be written");
        rc = X_ANSWER;
        goto done;
    }
    c.until =
        now_ms() +
        idle_ms; /* the request out and the whole head in: a server that drips it gets no more */
    if ((rc = tls_write(req, (size_t)r)))
        goto cut;
    fetch_head_init(&h);
    for (;;) {
        if (pos == len) {
            if ((r = tls_read(buf, sizeof buf)) <= 0) {
                rc = r ? -r : X_CUT;
                goto cut;
            }
            len = (size_t)r;
            pos = 0;
        }
        r = fetch_head_feed(&h, buf + pos, len - pos, &used);
        pos += used;
        if (r < 0) {
            say(u, "answer not understood");
            rc = X_ANSWER;
            goto done;
        }
        if (!r)
            continue;
        if (h.status >= 200)
            break;
        if (h.status == 101 || ++infos > 3) {
            say(u, "answer not understood");
            rc = X_ANSWER;
            goto done;
        }
        fetch_head_init(&h); /* 100, 103: the real answer follows */
    }
    uint64_t want = UINT64_MAX, got = 0; /* bytes of body: announced, written */
    switch (h.status) {
    case 301:
    case 302:
    case 303:
    case 307:
    case 308:
        if (!h.has_loc || fetch_url_join(u, h.loc, next) || !port_ok(next)) {
            say(u, "%d to an address that is not followed", h.status);
            rc = X_ANSWER;
        } else {
            say(u, "%d, on to %s", h.status, name(next, nm, sizeof nm));
            rc = R_REDIR;
        }
        goto done;
    case 404:
    case 410:
        say(u, "%d, not there", h.status);
        rc = X_GONE;
        goto done;
    case 416:
        if (from && h.range == 2 && h.total == from) {
            say(u, "%llu bytes, was whole already", (unsigned long long)have);
            if (size > have)
                rc = part_cut(have);
            goto done;
        }
        if (from) {
            rc = R_AGAIN;
            goto done;
        }
        say(u, "answer %d", h.status);
        rc = X_ANSWER;
        goto done;
    case 206:
        if (!from) {
            say(u, "answer 206 to a request for all of it");
            rc = X_ANSWER;
            goto done;
        }
        if (h.range != 1 || !h.has_total || h.from != from || h.to != h.total - 1 ||
            h.total > max_bytes) {
            rc = R_AGAIN;
            goto done;
        }
        want = h.total - from; /* from <= to < total <= --max: no wrap */
        if (h.has_len && h.len != want) {
            rc = R_AGAIN;
            goto done;
        }
        break;
    case 200:
        if (h.has_len)
            want = h.len;
        if (h.has_len && h.len > max_bytes) {
            say(u, "%llu bytes, more than allowed", (unsigned long long)h.len);
            rc = X_BIG;
            goto done;
        }
        have = 0; /* it starts from byte 0, Range or not */
        break;
    default:
        say(u, "answer %d", h.status);
        rc = X_ANSWER;
        goto done;
    }
    if (h.chunked) {
        struct fetch_chunk ch;
        uint64_t frame = 0;
        fetch_chunk_init(&ch);
        for (r = 0; !r;) {
            if (pos == len) {
                c.until = now_ms() + idle_ms;
                if ((r = tls_read(buf, sizeof buf)) <= 0) {
                    rc = r ? -r : X_CUT;
                    goto cut;
                }
                len = (size_t)r;
                pos = 0;
            }
            r = fetch_chunk_feed(&ch, buf + pos, len - pos, &used);
            pos += used;
            frame += used -
                     ch.dlen; /* a byte of body in 250 of extensions would make --max mean little */
            if (r >= 0 && ch.dlen > want - got) { /* what fits first, as if it had come alone */
                if ((rc = sink(ch.data, (size_t)(want - got))))
                    goto cut;
                r = -1;
            }
            if (r < 0 || frame > got + FRAME_SLACK) {
                say(u, "answer not understood");
                rc = X_ANSWER;
                goto done;
            }
            if (ch.dlen && (rc = sink(ch.data, ch.dlen)))
                goto cut;
            got += ch.dlen;
        }
        if (want != UINT64_MAX && got != want) {
            say(u, "answer not understood");
            rc = X_ANSWER;
            goto done;
        }
    } else
        for (;;) {
            size_t k = len - pos;
            if (k > want - got)
                k = (size_t)(want - got);
            if (k && (rc = sink(buf + pos, k)))
                goto cut;
            got += k;
            if (got == want)
                break;
            c.until = now_ms() + idle_ms;
            if ((r = tls_read(buf, sizeof buf)) < 0) {
                rc = -r;
                goto cut;
            }
            if (!r) {
                if (want != UINT64_MAX)
                    rc = X_CUT;
                goto cut;
            } /* no length given: a proper close is the end, a drop is not */
            len = (size_t)r;
            pos = 0;
        }
cut:
    if (!rc && size > have) /* the file ends here */
        rc = part_cut(have);
    if (rc == X_CUT)
        say(u, "cut off after %llu bytes", (unsigned long long)have);
    else if (rc == X_TIME)
        say(u, "time ran out after %llu bytes", (unsigned long long)have);
    else if (rc == X_BIG)
        say(u, "more than the %llu bytes allowed", (unsigned long long)max_bytes);
    else if (rc == X_FILE)
        say(u, "cannot write %s after %llu bytes: %s", part, (unsigned long long)have,
            strerror(errno));
    else if (!rc)
        say(u, "%llu bytes", (unsigned long long)have);
done:
    tls_close();
    return rc;
}

static int get(const char *s)
{
    static struct fetch_url u, next;
    int again = 0, hop = 0, r;
    if (fetch_url_parse(s, &u))
        return X_USAGE;
    /* What an earlier address sent is never gone on from here: it may have been another file. It
     * stays for the next run, as long as this one sends nothing else. */
    have = kept;
    wrote = 0;
    for (;;) {
        if (now_ms() >= t_end) {
            say(&u, "time ran out");
            return X_TIME;
        }
        r = one(&u, &next, again);
        if (r == R_REDIR) {
            if (++hop > HOPS) {
                say(&u, "too many redirects");
                return X_ANSWER;
            }
            u = next;
            continue;
        }
        if (r != R_AGAIN)
            return r;
        if (again++) {
            say(&u, "no usable answer to a request for the rest");
            return X_ANSWER;
        }
    }
}

#ifndef QU_FETCH_NO_CERTIFICATE_CHECK
static mbedtls_x509_crt roots;
static int load_roots(void)
{
    static const char *const usual[] = {"/etc/ssl/certs/ca-certificates.crt",
                                        "/etc/pki/tls/certs/ca-bundle.crt",
                                        "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"};
    mbedtls_x509_crt_init(&roots);
    /* (more than 0: so many in the list weren't understood, the rest is loaded) */
    if (ca_file)
        return mbedtls_x509_crt_parse_file(&roots, ca_file) < 0 || !roots.version ? -1 : 0;
    for (size_t i = 0; i < sizeof usual / sizeof *usual; i++)
        if (mbedtls_x509_crt_parse_file(&roots, usual[i]) >= 0 && roots.version)
            return 0;
    return -1;
}
/* What the library leaves out: a server's name counts only as a subjectAltName, and an authority,
 * also a trusted one, may be limited to other uses, or to some names, which nothing here could
 * check. */
static int more_checks(void *p, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    static const uint8_t names[] = {0x06, 0x03, 0x55, 0x1d, 0x1e}; /* nameConstraints */
    (void)p;
    if (!depth) {
        if (!mbedtls_x509_crt_has_ext_type(crt, MBEDTLS_X509_EXT_SUBJECT_ALT_NAME))
            *flags |= MBEDTLS_X509_BADCERT_CN_MISMATCH;
        return 0;
    }
    if (mbedtls_x509_crt_check_extended_key_usage(crt, MBEDTLS_OID_SERVER_AUTH,
                                                  MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH)))
        *flags |= MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    for (size_t i = 0; i + sizeof names <= crt->v3_ext.len; i++)
        if (!memcmp(crt->v3_ext.p + i, names, sizeof names))
            *flags |= MBEDTLS_X509_BADCERT_EXT_KEY_USAGE;
    return 0;
}
#endif
static int tls_setup(void)
{
    if (psa_crypto_init() != PSA_SUCCESS ||
        mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const unsigned char *)"qu_fetch",
                              8) ||
        mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT)) {
        fprintf(stderr, "%s: no TLS (no random numbers?)\n", who);
        return X_TLS;
    }
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    mbedtls_ssl_conf_min_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
#ifdef QU_FETCH_NO_CERTIFICATE_CHECK
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
#else
    if (any_cert) {
        mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_NONE);
        return 0;
    }
    if (load_roots()) {
        fprintf(stderr, "%s: no trusted certificates in %s\n", who,
                ca_file ? ca_file : "the usual places");
        return X_TLS;
    }
    mbedtls_ssl_conf_authmode(&conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&conf, &roots, NULL);
    mbedtls_ssl_conf_verify(&conf, more_checks, NULL);
#endif
    return 0;
}

int qu_fetch(const struct qu_fetch_options *o, const char *const *urls, int n)
{
    static struct fetch_url u;
    int rc = X_USAGE;
    who = o->name ? o->name : "qu_fetch";
    ca_file = o->ca_file;
    out = o->file;
    max_bytes = o->max_bytes;
    resume = o->resume;
    if (o->ip && o->ip != 4 && o->ip != 6)
        return X_USAGE;
    fam = o->ip == 4 ? AF_INET : o->ip == 6 ? AF_INET6 : AF_UNSPEC;
    any_port = o->any_port;
    any_addr = o->any_address;
    any_cert = o->any_certificate;
    have = 0;
    kept = 0;
    size = 0;
    pfd = -1;
    wrote = 0;
    whole = 0;
    if (!out || !*out || !max_bytes || max_bytes > INT64_MAX || n < 1 ||
        o->seconds > QU_FETCH_SECONDS_MAX || o->idle_seconds > QU_FETCH_SECONDS_MAX)
        return X_USAGE;
    for (int i = 0; i < n; i++)
        if (fetch_url_parse(urls[i], &u) || !port_ok(&u))
            return X_USAGE;
#ifdef QU_FETCH_NO_CERTIFICATE_CHECK
    if (ca_file) {
        fprintf(stderr, "%s: built to accept any server: a list of authorities is of no use\n",
                who);
        return X_USAGE;
    }
    fprintf(stderr, "%s: built to accept any server: check the signature of what it brings\n", who);
#else
    if (any_cert && ca_file) {
        fprintf(stderr, "%s: a list of authorities, or any certificate: not both\n", who);
        return X_USAGE;
    }
    if (any_cert)
        fprintf(stderr, "%s: told to accept any server: check the signature of what it brings\n",
                who);
#endif
    t_end = now_ms();
    if (t_end == NO_CLOCK) {
        fprintf(stderr, "%s: no clock: %s\n", who, strerror(errno));
        return X_TIME;
    }
    t_end += (int64_t)(o->seconds ? o->seconds : 600) * 1000;
    idle_ms = (int64_t)(o->idle_seconds ? o->idle_seconds : 20) * 1000;
    mbedtls_ssl_config_init(&conf);
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    struct stat st;
    if (!lstat(out, &st) && S_ISDIR(st.st_mode)) { /* now, not after all of it has come */
        fprintf(stderr, "%s: %s is a folder\n", who, out);
        rc = X_FILE;
        goto done;
    }
    if ((rc = tls_setup()))
        goto done;
    if ((rc = part_open()))
        goto done;
    for (int i = 0; i < n; i++) {
        rc = get(urls[i]);
        if (rc && wrote && rc != X_CUT && rc != X_TIME && rc != X_FILE && part_cut(base))
            rc = X_FILE; /* nothing of a refused answer stays */
        if (!rc || rc == X_FILE || now_ms() >= t_end)
            break; /* a server that went silent is no reason to skip the next */
    }
    if (!rc)
        rc = part_done();
    /* nothing to go on from: no empty file is left behind, nor one that failed us. Emptied first,
     * which can only be ours; the name may be another's by now */
    if (rc && !whole && (!size || rc == X_FILE)) {
        const int emptied = ftruncate(pfd, 0);
        (void)emptied; /* (if not, the signature still tells) */
        if (part_ours(pfd) == 1)
            unlink(part);
    }
done:
    if (pfd >= 0)
        close(pfd);
#ifndef QU_FETCH_NO_CERTIFICATE_CHECK
    mbedtls_x509_crt_free(&roots);
#endif
    mbedtls_ssl_config_free(&conf);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);
    return rc;
}
