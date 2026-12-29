/* fault.h - put before a program's source (cc -include): the system call number QU_FAULT fails.
 * QU_FAULT_AS: "error", "access" (EACCES, no locks), "gone" (ENOENT), "eintr", or "short" for
 * writes and reads that only do a part. QU_FAULT_CALL: only calls of this name count, or with this
 * before it if it ends in ":". QU_FAULT_FOR: so many in a row, not one. fault_test.py and
 * fetch_local_test.py go through all of them.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_FAULT_H
#define QU_FAULT_H
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _FILE_OFFSET_BITS 64 /* as in the programs */
#undef _FORTIFY_SOURCE       /* its macros have the same names */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <termios.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* (weak: one of each for a program of several files) */
#define FAULT_ONE __attribute__((weak))
FAULT_ONE FILE *fault_file;
FAULT_ONE long fault_calls, fault_at, fault_for = 1;
FAULT_ONE char fault_as[8] = "error", fault_only[48];
/* Before main, which may empty the environment */
__attribute__((constructor)) static void fault_begin(void)
{
    const char *n = getenv("QU_FAULT"), *how = getenv("QU_FAULT_AS"),
               *only = getenv("QU_FAULT_CALL"), *many = getenv("QU_FAULT_FOR");
    fault_at = n ? strtol(n, NULL, 10) : 0;
    if (many)
        fault_for = strtol(many, NULL, 10);
    if (how)
        snprintf(fault_as, sizeof fault_as, "%s", how);
    if (only)
        snprintf(fault_only, sizeof fault_only, "%s", only);
}
/* The others never wait, so no signal can end them */
static int fault_eintr(const char *what)
{
    static const char *const waits[] = {"write", "pwrite",        "read",   "pread",
                                        "send",  "recv",          "poll",   "open",
                                        "fsync", "lib:getrandom", "waitpid"};
    for (size_t i = 0; i < sizeof waits / sizeof *waits; i++)
        if (!strcmp(what, waits[i]))
            return 1;
    return 0;
}
/* 1 = this one fails, 2 = it does a part of its n bytes (0: it has none, or none to leave out). The
 * last word on stderr tells the test that there was one. */
static int fault_now(const char *what, size_t n)
{
    const size_t only = strlen(fault_only);
    if (only &&
        (fault_only[only - 1] == ':' ? strncmp(what, fault_only, only) : strcmp(what, fault_only)))
        return 0;
    if (fault_at < 0) /* only count */
        dprintf(2, "[calls: %s]\n", what);
    fault_calls++;
    if (fault_at < 1 || fault_calls < fault_at || fault_calls - fault_at >= fault_for ||
        (!strcmp(fault_as, "eintr") && !fault_eintr(what)) || (!strcmp(fault_as, "short") && n < 2))
        return 0;
    dprintf(2, "[fault: %s %s]\n", what, fault_as);
    if (!strcmp(fault_as, "short"))
        return 2;
    errno = !strcmp(fault_as, "eintr")    ? EINTR
            : !strcmp(fault_as, "gone")   ? ENOENT
            : !strcmp(fault_as, "access") ? (!strcmp(what, "flock") ? ENOLCK : EACCES)
            : strstr(what, "write")       ? ENOSPC
                                          : EIO;
    return 1;
}
#define FAULT(what, bad, ...) (fault_now(what, 0) ? (bad) : (__VA_ARGS__))

static inline ssize_t fault_write(int fd, const void *p, size_t n)
{
    const int f = fault_now("write", n);
    return f == 1 ? -1 : write(fd, p, f ? n / 2 : n);
}
static inline ssize_t fault_pwrite(int fd, const void *p, size_t n, off_t at)
{
    const int f = fault_now("pwrite", n);
    return f == 1 ? -1 : pwrite(fd, p, f ? n / 2 : n, at);
}
static inline ssize_t fault_pread(int fd, void *p, size_t n, off_t at)
{
    const int f = fault_now("pread", n);
    return f == 1 ? -1 : pread(fd, p, f ? n / 2 : n, at);
}
static inline ssize_t fault_read(int fd, void *p, size_t n)
{
    const int f = fault_now("read", n);
    return f == 1 ? -1 : read(fd, p, f ? n / 2 : n);
}
static inline ssize_t fault_send(int fd, const void *p, size_t n, int flags)
{
    const int f = fault_now("send", n);
    return f == 1 ? -1 : send(fd, p, f ? n / 2 : n, flags);
}
static inline ssize_t fault_recv(int fd, void *p, size_t n, int flags)
{
    const int f = fault_now("recv", n);
    return f == 1 ? -1 : recv(fd, p, f ? n / 2 : n, flags);
}
/* An error in the middle: some bytes did come */
static inline size_t fault_fread(void *p, size_t size, size_t n, FILE *f)
{
    if (fault_now("fread", 0) == 1) {
        fault_file = f;
        return fread(p, size, n / 2, f);
    }
    return fread(p, size, n, f);
}
static inline int fault_ferror(FILE *f)
{
    return f == fault_file || ferror(f);
}
/* (a function: what stands in the brackets is done, also when it fails) */
static inline int fault_unlink(const char *name)
{
    return fault_now("unlink", 0) ? -1 : unlink(name);
}
/* It closes all the same */
static inline int fault_close(int fd)
{
    const int f = fault_now("close", 0), e = errno, r = close(fd);
    if (f)
        errno = e;
    return f ? -1 : r;
}
static inline int fault_fclose(FILE *file)
{
    const int f = fault_now("fclose", 0), e = errno, r = fclose(file);
    if (f)
        errno = e;
    return f ? EOF : r;
}

#undef fread
#undef ferror
#define write(...) fault_write(__VA_ARGS__)
#define pwrite(...) fault_pwrite(__VA_ARGS__)
#define read(...) fault_read(__VA_ARGS__)
#define pread(...) fault_pread(__VA_ARGS__)
#define send(...) fault_send(__VA_ARGS__)
#define recv(...) fault_recv(__VA_ARGS__)
#define fread(...) fault_fread(__VA_ARGS__)
#define ferror(f) fault_ferror(f)
#define close(fd) fault_close(fd)
#define fopen(...) FAULT("fopen", NULL, (fopen)(__VA_ARGS__))
#define malloc(n) FAULT("malloc", NULL, (malloc)(n))
#define calloc(...) FAULT("calloc", NULL, (calloc)(__VA_ARGS__))
#define open(...) FAULT("open", -1, (open)(__VA_ARGS__))
#define fsync(fd) FAULT("fsync", -1, (fsync)(fd))
#define rename(...) FAULT("rename", -1, (rename)(__VA_ARGS__))
#define fwrite(p, size, n, f) FAULT("fwrite", 0, (fwrite)(p, size, n, f))
#define fclose(f) fault_fclose(f)
#define fseek(...) FAULT("fseek", -1, (fseek)(__VA_ARGS__))
#define setvbuf(...) FAULT("setvbuf", -1, (setvbuf)(__VA_ARGS__))
#define fflush(f) FAULT("fflush", EOF, (fflush)(f))
#define unlink(p) fault_unlink(p)
#define fchmod(...) FAULT("fchmod", -1, (fchmod)(__VA_ARGS__))
#define ftruncate(...) FAULT("ftruncate", -1, (ftruncate)(__VA_ARGS__))
#define flock(...) FAULT("flock", -1, (flock)(__VA_ARGS__))
#define fcntl(...) FAULT("fcntl", -1, (fcntl)(__VA_ARGS__))
#define pipe(p) FAULT("pipe", -1, (pipe)(p))
#define pipe2(...) FAULT("pipe2", -1, (pipe2)(__VA_ARGS__))
#define waitpid(...) FAULT("waitpid", -1, (waitpid)(__VA_ARGS__))
#define fork() FAULT("fork", -1, (fork)())
#define poll(...) FAULT("poll", -1, (poll)(__VA_ARGS__))
#define socket(...) FAULT("socket", -1, (socket)(__VA_ARGS__))
#define connect(...) FAULT("connect", -1, (connect)(__VA_ARGS__))
#define getsockopt(...) FAULT("getsockopt", -1, (getsockopt)(__VA_ARGS__))
#define setsockopt(...) FAULT("setsockopt", -1, (setsockopt)(__VA_ARGS__))
#define fstat(...) FAULT("fstat", -1, (fstat)(__VA_ARGS__))
#define stat(...) FAULT("stat", -1, (stat)(__VA_ARGS__))
#define lstat(...) FAULT("lstat", -1, (lstat)(__VA_ARGS__))
#define tcsetattr(...) FAULT("tcsetattr", -1, (tcsetattr)(__VA_ARGS__))
#define getaddrinfo(...) FAULT("getaddrinfo", EAI_FAIL, (getaddrinfo)(__VA_ARGS__))
#define getifaddrs(p) FAULT("getifaddrs", -1, (getifaddrs)(p))
#define clock_gettime(...) FAULT("clock_gettime", -1, (clock_gettime)(__VA_ARGS__))
#endif
