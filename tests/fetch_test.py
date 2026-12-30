#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
"""fetch_test.py -- qupdate-fetch against good, broken and hostile servers (fetch_srv.py).
  fetch_test.py qupdate-fetch-test qupdate-fetch [ONLY]     needs root in a container: podman run --network none
      --cap-add SYS_ADMIN --cap-add NET_ADMIN --device /dev/net/tun (Docker with AppArmor: --security-opt apparmor=unconfined)
Build with QU_FETCH_NO_CERTIFICATE_CHECK=ON: the servers' certificates are nobody's (fetch_local_test.py has the others).
qupdate-fetch-test is the build with -DQU_FETCH_TEST (--allow-local). FETCH_SAN=1: the programs are sanitizer builds
(no memory limit, no chroot). ONLY: a pattern for the cases to run.
Everything happens in a network made here, with no way out, in which EVERY address is this machine. So the normal
program can be tried as it is with public addresses, and a connection to an address it must not touch is seen.
The machine's own addresses there are F.OWN4 and F.OWN6, which the program finds out and keeps away from.
Its own /etc too. The cases run side by side; one line each: PASS or FAIL, the program (test or normal), the case.
"""

import concurrent.futures as cf, ctypes, fcntl, os, re, shutil, socket, stat, struct, subprocess, sys, tempfile, threading, time
import fetch_srv as F
from fetch_srv import HEAD, PKG, PKG2, SECRET

SAN = bool(os.environ.get("FETCH_SAN"))
V6ONLY = "--v6only" in sys.argv
args = [a for a in sys.argv[1:] if a[:2] != "--"]
if len(args) < 2:
    sys.exit(__doc__)
BIN = dict(t=os.path.abspath(args[0]), n=os.path.abspath(args[1]))
BIN["v"] = BIN["n"]
ONLY = args[2] if len(args) > 2 else ""
larger = max
most = [0]
libc = ctypes.CDLL(None, use_errno=True)
plock = threading.Lock()
failed = []


def say(ok, name, why=""):
    with plock:
        print(
            ("PASS " if ok else "FAIL ") + name + (": " + "; ".join(why) if why else ""), flush=True
        )
        if not ok:
            failed.append(name)


# ================================================================ a network and an /etc of our own
def mount(src, dst, kind, flags, data=None):
    if libc.mount(src.encode(), dst.encode(), kind.encode(), flags, data):
        raise OSError(ctypes.get_errno(), "mount " + dst)


def netlink(kind, flags, body):
    k = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    k.send(struct.pack("=IHHII", 16 + len(body), kind, 5 | flags, 1, 0) + body)
    e = struct.unpack("=i", k.recv(4096)[16:20])[0]
    if e:
        raise OSError(-e, "netlink %d: %s" % (kind, os.strerror(-e)))


def attr(k, b):
    return struct.pack("=HH", 4 + len(b), k) + b


tun = []


def tunnel():
    """With an address for each end"""
    tun.append(os.open("/dev/net/tun", os.O_RDWR))
    fcntl.ioctl(tun[0], 0x400454CA, struct.pack("=16sH22x", b"tunnel", 0x1001))  # TUNSETIFF
    i = socket.if_nametoindex("tunnel")
    netlink(16, 0, struct.pack("=BxHiII", 0, 0, i, 1, 1))
    for fam, own, peer in (
        (socket.AF_INET, "93.184.230.1", F.PEER4),
        (socket.AF_INET6, "2606:2800:444::1", F.PEER6),
    ):
        a, b = socket.inet_pton(fam, own), socket.inet_pton(fam, peer)
        netlink(
            20, 0x600, struct.pack("=BBBBI", fam, len(a) * 8, 2, 0, i) + attr(1, b) + attr(2, a)
        )


def world():
    if libc.unshare(0x40000000 | 0x20000):  # CLONE_NEWNET | CLONE_NEWNS
        print(
            "FAIL no network of its own (%s): run as root in a container with --cap-add SYS_ADMIN --cap-add NET_ADMIN --device /dev/net/tun"
            % os.strerror(ctypes.get_errno())
        )
        sys.exit(1)
    libc.mount(
        None, b"/", None, 0x44000, None
    )  # MS_REC | MS_PRIVATE (in a plain chroot / is no mount: then look below)
    if " shared:" in open("/proc/self/mountinfo").read():
        print("FAIL the mounts here are shared with the machine")
        sys.exit(1)
    lo = struct.pack("=I", 1)
    netlink(16, 0, struct.pack("=BxHiII", 0, 0, 1, 1, 1))  # lo up
    for fam, ip, bits, tags in (
        (socket.AF_INET, F.OWN4, 24, ("closed",)),
        (socket.AF_INET6, F.OWN6, 64, ("closed", "shut6")),
    ):
        if fam == socket.AF_INET and V6ONLY:
            netlink(21, 0, struct.pack("=BBBBI", 2, 8, 0, 0, 1) + attr(2, b"\x7f\0\0\1"))
            continue
        a = socket.inet_pton(fam, ip)
        netlink(
            20, 0x600, struct.pack("=BBBBI", fam, bits, 2, 0, 1) + attr(1, a) + attr(2, a)
        )  # one public address of its own, with neighbours
        netlink(
            24, 0x600, struct.pack("=BBBBBBBBI", fam, 0, 0, 0, 255, 3, 254, 2, 0) + attr(4, lo)
        )  # and "local" is every address there is
        if fam == socket.AF_INET6:  # and one without a mask: not everything is its neighbour
            b = socket.inet_pton(fam, "2606:2800:333::1")
            netlink(20, 0x600, struct.pack("=BBBBI", fam, 0, 2, 0, 1) + attr(1, b) + attr(2, b))
        for t in tags:  # but for these: nobody there
            a = socket.inet_pton(fam, (F.ADDR4 if fam == socket.AF_INET else F.ADDR6)[t])
            netlink(
                24,
                0x600,
                struct.pack("=BBBBBBBBI", fam, len(a) * 8, 0, 0, 255, 3, 0, 7, 0) + attr(1, a),
            )
    tunnel()
    e = tempfile.mkdtemp(prefix="etc-")
    for n, t in (
        (
            "resolv.conf",
            "nameserver %s\noptions timeout:3 attempts:3\n" % ("::1" if V6ONLY else "127.0.0.1"),
        ),
        (
            "hosts",
            "127.0.0.1 localhost\n::1 localhost\n10.0.0.1 hosts-private.test\n%s hosts-public.test\n"
            % F.PUB4,
        ),
        ("nsswitch.conf", "hosts: files dns\n"),
        ("passwd", "root:x:0:0::/:/bin/sh\nnobody:x:65534:65534::/:/bin/sh\n"),
        ("group", "root:x:0:\n"),
    ):
        open(e + "/" + n, "w").write(t)
    os.chmod(e, 0o755)
    mount(e, "/etc", "none", 0x1000)
    return e


work = tempfile.mkdtemp(prefix="fetch-")
os.chmod(work, 0o755)
etc = world()
W = F.World(wide=True, v6only=V6ONLY)
F.dns(W, ("::1" if V6ONLY else "127.0.0.1", 53))

# ================================================================ one run of the program
ENV = {
    "PATH": "/usr/bin:/bin",
    "HOME": "/",
    **{
        k: "http://127.0.0.1:3128"
        for k in ("http_proxy", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY")
    },
}  # (3128 tells on whoever comes)
ALLOWED = {"host", "user-agent", "accept", "connection", "range"}


class LeftOut(Exception):
    """This case can't be tried with this build"""


class Run:
    """name; url: strings with @pages/x for that server under a name of this run's own"""

    def __init__(s, prog, rid, name):
        s.prog, s.id, s.name, s.dir, s.why = (
            prog,
            "%s%d" % (prog, rid),
            name,
            "%s/%s%d" % (work, prog, rid),
            [],
        )
        os.mkdir(s.dir)
        s.out = s.dir + "/file"
        s.runs = 0
        s.port_too = None  # that this run may ask for beside the usual one

    def port(s, tag):
        p = F.PORT.get(tag, 8441) if s.prog == "t" else 443
        return "" if p == 443 else ":%d" % p

    def url(s, u):
        return re.sub(
            r"^@((?:[\w-]+\.)*)([\w-]+)",
            lambda m: "https://%s.%s%s.test%s" % (s.id, m[1], m[2], s.port(m[2])),
            u,
        )  # @pages/x, @v6drop.pages/x

    def log(s):
        return list(W.log.get(s.id, []))

    def bad(s, *w):
        s.why.append(" ".join(str(x) for x in w)[:300])

    def go(s, *urls, max=4 << 20, args=(), time_=30, idle=10, raw=None, hard=75, pre=(), **popen):
        cmd = [*pre, popen.pop("exe", BIN[s.prog])]
        if raw is None:
            cmd += [
                "--out",
                popen.pop("out", s.out),
                "--max",
                str(max),
                *(["--time", str(time_)] if time_ else []),
                *(["--idle", str(idle)] if idle else []),
                *(["--allow-local"] if s.prog == "t" else []),
                *args,
                *map(s.url, urls),
            ]
        else:
            cmd += [s.url(a) for a in raw]
        s.runs += 1
        s.mem = 0
        ef = "%s/err%d" % (s.dir, s.runs)
        t = time.time()
        err = popen.pop("stderr", None) or open(ef, "wb")
        p = subprocess.Popen(
            cmd,
            env=ENV,
            stdin=subprocess.DEVNULL,
            stdout=open(s.dir + "/stdout", "ab"),
            stderr=err,
            **popen,
        )
        while p.poll() is None:
            try:  # (just started, it may still be us, with the memory of all of this)
                if os.path.samefile("/proc/%d/exe" % p.pid, "/proc/self/exe"):
                    continue
                s.mem = larger(
                    s.mem,
                    int(re.search(r"VmHWM:\s+(\d+)", open("/proc/%d/status" % p.pid).read())[1]),
                )
            except (OSError, TypeError):
                pass
            if time.time() - t > hard:
                p.kill()
                p.wait()
                s.bad("hung, killed after %d s" % hard)
                break
            time.sleep(0.01)
        most[0] = larger(most[0], 0 if pre else s.mem)
        s.took = time.time() - t
        s.code = p.returncode
        s.err = open(ef, "rb").read() if os.path.exists(ef) else b""
        if s.code < 0 and s.took < hard:
            s.bad("killed by signal", -s.code)
        s.texts(len(urls))
        return s.code

    def texts(s, n):
        e = s.err
        if re.search(rb"[^\x20-\x7e\n]", e):
            s.bad("control characters on stderr:", e)
        if SECRET.encode() in e or re.search(rb"https?://\S*\?|\?\w+=", e):
            s.bad("a query string on stderr:", e)
        if b"Sanitizer" in e or b"runtime error" in e:
            s.bad("the memory checker:", e[:300])
        if s.code not in (0, None) and not e.strip() and not os.path.exists(s.dir + "/noerr"):
            s.bad("failed without a word")
        if any(len(l) > 400 for l in e.split(b"\n")):
            s.bad("a line of", larger(map(len, e.split(b"\n"))), "letters on stderr")
        if e.count(b"\n") > 60:
            s.bad(e.count(b"\n"), "lines on stderr")
        if os.path.getsize(s.dir + "/stdout"):
            s.bad("something on stdout")
        if not SAN and s.mem > 8192:
            s.bad("memory: %d KB" % s.mem)

    def read(s, f=None):
        try:
            return open(f or s.out, "rb").read()
        except OSError:
            return None

    def part(s):
        return s.read(s.out + ".part")

    left = None

    def leave(s, b):  # a .part as an earlier run of the program would leave it
        s.left = b
        with os.fdopen(os.open(s.out + ".part", os.O_WRONLY | os.O_CREAT, 0o600), "wb") as f:
            f.write(b)

    def expect(s, codes, body=None, limit=4 << 20):
        """codes allowed; with 0 the file must be whole, with any other there must be none"""
        codes = codes if isinstance(codes, tuple) else (codes,)
        b, p = s.read(), s.part()
        if s.code not in codes:
            s.bad(
                "exit %s, not %s: %s"
                % (
                    s.code,
                    " or ".join(map(str, codes)),
                    s.err.decode("latin1").strip().replace("\n", " | ")[-200:],
                )
            )
        if s.code == 0:
            if b is None:
                s.bad("exit 0 and no file")
            elif body is not None and b != body:
                s.bad("wrong bytes: %d of them, not %d" % (len(b), len(body)))
            elif stat.S_IMODE(os.stat(s.out).st_mode) != 0o600:
                s.bad("mode %o" % stat.S_IMODE(os.stat(s.out).st_mode))
            if p is not None:
                s.bad(".part left behind")
        elif b is not None:
            s.bad("a file of %d bytes after a failure" % len(b))
        # (what an earlier run left, and nothing usable came: it stays as it was)
        if p is not None and (s.code == 8 or s.code == 6 and p != s.left):
            s.bad("a .part of %d bytes after exit %d" % (len(p), s.code))
        if p == b"":
            s.bad("an empty .part")
        if p is not None and len(p) > limit:
            s.bad(".part of %d bytes, more than --max" % len(p))

    def sent(s, resume=False):
        for r in s.log():
            names = [k.lower() for k, _ in r["hdr"]]
            h = {k.lower(): v for k, v in r["hdr"]}
            host, _, port = r["host"].partition(":")
            p = F.PORT[r["tag"]] if s.prog == "t" else 443
            if not re.fullmatch(r"GET /[\x21-\x7e]* HTTP/1\.1", r["line"]):
                s.bad("request line", repr(r["line"][:80]))
            if "#" in r["line"]:
                s.bad("a fragment was sent")
            if set(names) - ALLOWED or len(names) != len(set(names)):
                s.bad("headers sent:", names)
            if (
                h.get("user-agent") != "qupdate"
                or h.get("accept") != "*/*"
                or h.get("connection", "").lower() != "close"
            ):
                s.bad("headers sent:", h)
            if "range" in h and not resume:
                s.bad("Range without --resume")
            if port not in ("" if p == 443 else str(p), s.port_too):
                s.bad("Host:", r["host"])
            if r["tls"] not in ("TLSv1.2", "TLSv1.3"):
                s.bad(r["tls"])


CASES = []


def case(name, progs="tn"):
    def add(f):
        CASES.append((name, progs, f))
        return f

    return add


def simple(name, url, codes, body=HEAD, progs="tn", then=None, **kw):
    """one address, one run"""

    def f(r):
        r.go(*(url if isinstance(url, tuple) else (url,)), **kw)
        r.expect(codes, body, kw.get("max", 4 << 20))
        r.sent()
        if then:
            then(r)

    CASES.append((name, progs, f))


def asked(*paths):
    def f(r):
        got = [x["path"] for x in r.log()]
        if got != list(paths):
            r.bad("asked for", got, "not", list(paths))

    return f


def within(a, b):
    def f(r):
        if not a <= r.took <= b:
            r.bad("took %.1f s, not %s to %s" % (r.took, a, b))

    return f


def soon(r):
    within(0, 12)(r)


# ================================================================ the real thing, as GitHub does it
if V6ONLY:  # no IPv4 address at all, names of IPv4 servers made up by the network (DNS64)

    def fam(want):
        def f(r):
            if {x["local"].split("::")[0] for x in r.log()} != {want}:
                r.bad("went to", [x["local"] for x in r.log()])

        return f

    for a in ((), ("-6",)):
        simple(
            "head file" + " ".join(("",) + a),
            "@pages/dl/latest.head",
            0,
            progs="v",
            args=a,
            then=fam("2606:2800:220:1"),
        )
        simple(
            "a server with IPv4 only, through NAT64" + " ".join(("",) + a),
            "@only4/dl/latest.head",
            0,
            progs="v",
            args=a,
            then=fam("64:ff9b"),
        )
    simple(
        "package from github", "@github/o/r/releases/latest/download/app-8.pkg", 0, PKG, progs="v"
    )
    simple("-4 finds nothing", "@pages/dl/latest.head", 2, progs="v", args=["-4"], then=soon)
    simple("an IPv4 address", "https://8.8.8.8/dl/latest.head", 2, progs="v", then=soon)
    simple(
        "a private address behind NAT64",
        "https://a0a000001.addr.test/dl/latest.head",
        (2, 4),
        progs="v",
        then=soon,
    )
else:
    simple("head file", "@pages/dl/latest.head", 0, then=asked("/dl/latest.head"))
    simple("package from pages", "@pages/dl/app-8.pkg", 0, PKG)
    simple("port 443", "@default/dl/latest.head", 0)

    def flow(r):
        got = r.log()
        if [x["tag"] for x in got] != ["github", "github", "release"] or len(
            got[-1]["query"]
        ) < 900:
            r.bad("way:", [(x["tag"], len(x["query"])) for x in got])

    simple(
        "package from github, two redirects, 900 letters",
        "@github/o/r/releases/latest/download/app-8.pkg",
        0,
        PKG,
        then=flow,
    )
    simple("signed address too old", "@github/stale", 4)
    simple("signed address too old, then pages", ("@github/stale", "@pages/dl/app-8.pkg"), 0, PKG)
    simple("largest size allowed", "@pages/dl/latest.head", 0, max=8192)
    simple("one byte too large", "@pages/dl/latest.head", 6, max=8191)
    simple("known too large", "@pages/big", 6, then=soon)

    # ================================================================ TLS
    for tag in (
        "tls12",
        "tls13",
        "rsa12",
        "release",
        "rsa4096",
        "p384",
        "chain",
        "expired",
        "othername",
        "kex384",
        "crumbs",
    ):
        simple("TLS " + tag, "@%s/dl/app-8.pkg" % tag, 0, PKG)

    @case("name sent in the clear (SNI)")
    def _(r):
        name = "%s.sni.test" % r.id
        r.go("@sni/x")
        r.expect(3)
        if not any(b"\0" + bytes([len(name)]) + name.encode() in h for h in W.hello):
            r.bad("no SNI in the first message")

    for tag in ("tls11", "garbage", "plain", "alert"):
        simple("TLS " + tag, "@%s/dl/latest.head" % tag, 3, then=soon)
    simple("TLS slam", "@slam/dl/latest.head", (2, 3), then=soon)
    # nothing is verified, so what stands behind or in the certificate must not matter: extensions marked critical, a key or a signature of a kind the library has not
    for n, what in (
        ("nc", "name constraints"),
        ("pc", "policy constraints"),
        ("cp", "a policy"),
        ("ed", "Ed25519"),
        ("ml", "an ML-DSA key"),
    ):
        for v in ("12", "13"):
            simple(
                "TLS 1.%s, behind the certificate: %s" % (v[1], what),
                "@%s%s/dl/app-8.pkg" % (n, v),
                0,
                PKG,
            )
    for v in ("12", "13"):
        simple(
            "TLS 1.%s, a certificate with name constraints" % v[1],
            "@leafnc%s/dl/app-8.pkg" % v,
            0,
            PKG,
        )
    # records the library skips without coming back to us, for as long as they come
    simple(
        "warnings without end in the handshake",
        "@alertflood/x",
        7,
        time_=3,
        idle=20,
        hard=25,
        then=within(2.5, 8),
    )
    simple(
        "change-cipher records without end",
        "@ccsflood/x",
        7,
        time_=30,
        idle=2,
        hard=25,
        then=within(1.5, 8),
    )
    simple("cut inside a TLS record", "@midrecord/dl/app-8.pkg", 9, then=soon)
    simple("stops inside a TLS record", "@midstall/dl/app-8.pkg", 7, idle=2, then=within(1.5, 8))

    # ================================================================ redirects
    for n in (301, 302, 303, 307, 308):
        simple("redirect %d" % n, "@pages/r/%d" % n, 0, then=asked("/r/%d" % n, "/dl/latest.head"))
    for n in (300, 304, 305, 306):
        simple("answer %d with a Location" % n, "@pages/s/%d" % n, 4, then=asked("/s/%d" % n))
    simple("8 redirects", "@pages/hop/8", 0, then=asked(*["/hop/%d" % n for n in range(8, -1, -1)]))
    simple("9 redirects", "@pages/hop/9", 4)

    def count(r):
        if len(r.log()) != 9:
            r.bad(len(r.log()), "requests, not 9")

    simple("a loop", "@pages/loop", 4, then=count)
    simple("a loop of two", "@pages/pingpong", 4, then=count)
    simple("a loop, then the next address", ("@pages/loop", "@pages/dl/latest.head"), 0)
    simple("header names in any case", "@pages/lower", 0)
    simple("no Location", "@pages/none", 4)
    simple("empty Location", "@pages/blank", 4)
    for p in ("name", "dot", "up", "upup", "abs", "host", "frag"):
        simple(
            "relative redirect: " + p,
            "@pages/a/b/rel-%s?x=/y/z" % p,
            0,
            then=asked("/a/b/rel-" + p, "/a/b/good"),
        )

    def frag(r):
        if [x["query"] for x in r.log()][1:] != ["q=1"]:
            r.bad("asked for", r.log()[-1]["line"])

    simple("fragment after a query dropped", "@pages/a/b/abs-frag", 0, then=frag)
    simple("fragment on the command line", "@pages/dl/latest.head#x", 0)

    def query(r):
        g = [(x["path"], x["query"]) for x in r.log()]
        if len(g) != 9 or g[1] != ("/a/b/rel-query", "good=" + SECRET):
            r.bad("asked for", g[:3], len(g))

    simple("relative redirect: a query alone", "@pages/a/b/rel-query", 4, then=query)
    simple("the same Location twice", "@pages/two-same", (0, 4))
    simple("two Locations", "@pages/two-other", (0, 4))
    simple("a redirect with a body", "@pages/with-body", 0)
    simple("Location of 7900 letters", "@pages/loc-7900", 0)
    simple("Location of 9000", "@pages/loc-9k", 4, then=asked("/loc-9k"))
    simple("to a name that is none", "@pages/no-host", 2)

    def came(r):  # what it said and where it really was
        return [(x["host"], x["port"]) for x in r.log()]

    @case("redirect to another port", "n")
    def _(r):
        r.port_too, to = str(F.OTHER), "%s.pages.test:%d" % (r.id, F.OTHER)
        r.go("@pages/to/" + to)
        r.expect(0)
        if came(r) != [("%s.pages.test" % r.id, 443), (to, F.OTHER)]:
            r.bad("asked", came(r))

    @case("another port on the command line", "n")
    def _(r):
        r.port_too, at = str(F.OTHER), "%s.pages.test:%d" % (r.id, F.OTHER)
        r.go("https://%s/dl/latest.head" % at)
        r.expect(0)
        if came(r) != [(at, F.OTHER)]:
            r.bad("asked", came(r))

    for n, loc, c in F.BAD_LOC:

        def only(r, loc=loc, c=c):
            if c != 0 and len(r.log()) != 1:
                r.bad("went on to", [x["line"][:80] for x in r.log()][1:])
            if any("evil" in x["raw"].decode("latin1").lower() for x in r.log()):
                r.bad("a header smuggled in")

        simple("bad Location: " + n, "@pages/bad/" + n, {0: (0, 4), 2: (2, 4), 4: 4}[c], then=only)

    # ================================================================ never into the owner's network
    lit = lambda a: "[%s]" % a if ":" in a else a

    def asname(a):
        b = socket.inet_pton(socket.AF_INET6 if ":" in a else socket.AF_INET, a)
        return "%s%s.addr.test" % ("q" if len(b) == 16 else "a", b.hex())

    for a in F.BAD_ADDR:
        simple(
            "refused: " + a, "https://%s/dl/latest.head" % lit(a), (1, 2, 4), progs="n", then=soon
        )
        simple(
            "refused, by name: " + a,
            "https://%s/dl/latest.head" % asname(a),
            (2, 4),
            progs="n",
            then=soon,
        )
        simple(
            "refused, by redirect: " + a,
            "@pages/to/" + lit(a),
            (2, 4),
            progs="n",
            then=asked("/to/" + lit(a)),
        )
        if ":" not in a:
            simple(
                "refused, name redirected to: " + a,
                "@pages/to/" + asname(a),
                (2, 4),
                progs="n",
                then=asked("/to/" + asname(a)),
            )
    for i, u in enumerate(F.NUMBERS):
        simple("refused: " + u, u + "dl/latest.head", (1, 2, 4), progs="n", then=soon)
        simple(
            "refused, by redirect: " + u,
            "@pages/num/%d" % i,
            (2, 4),
            progs="n",
            then=asked("/num/%d" % i),
        )
    for a in F.GOOD_ADDR:
        simple("allowed: " + a, "https://%s/dl/latest.head" % lit(a), 0, progs="n")
        simple("allowed, by name: " + a, "https://%s/dl/latest.head" % asname(a), 0, progs="n")
    simple(
        "a name in the hosts file: private",
        "https://hosts-private.test/dl/latest.head",
        (2, 4),
        progs="n",
    )
    simple(
        "a name in the hosts file: public", "https://hosts-public.test/dl/latest.head", 0, progs="n"
    )
    simple(
        "a name with a private and a public address",
        "https://a0a000001.aac100001.a08080808.addr.test/dl/latest.head",
        (0, 2, 4),
        progs="n",
    )
    simple(
        "a name with ::1 and a public address",
        "https://q%s1.a08080808.addr.test/dl/latest.head" % ("0" * 31),
        (0, 2, 4),
        progs="n",
    )

    @case("a name that changes to 127.0.0.1", "n")
    def _(r):  # looked up once for each connection, and the address checked is the address used
        n = "%s.rebind.test" % r.id
        r.go("https://%s/dl/latest.head" % n, args=["-4"])
        r.expect(0, HEAD)
        if W.asked.get((n, 1)) != 1:
            r.bad(W.asked.get((n, 1)), "lookups for one connection")
        r.go("https://%s/dl/latest.head" % n, args=["-4"], out=r.dir + "/second")
        if r.code not in (2, 4) or os.path.exists(r.dir + "/second"):
            r.bad("then exit", r.code)

    @case("no authorities for a program that asks for none", "tn")
    def _(r):
        r.go("@pages/dl/latest.head", args=["--ca-file", "/etc/hosts"])
        r.expect(1)

    @case("no --allow-local in the normal program", "n")
    def _(r):
        if b"allow-local" in r.read(BIN["n"]) or b"allow-local" not in r.read(BIN["t"]):
            r.bad("the option's name is in the wrong program")
        r.go("@pages/dl/latest.head", args=["--allow-local"])
        r.expect(1)
        if r.log():
            r.bad("connected")

    # ================================================================ bodies
    for n in ("chunked", "until-close", "until-close-10"):
        simple(n, "@pages/" + n, 0, PKG)
    for n in (
        "chunked-ext",
        "chunked-tiny",
        "no-reason",
        "case",
        "spaces",
        "hints",
        "90-headers",
        "30k-headers",
        "too-long",
        "esc-header",
    ):
        simple(n, "@pages/" + n, (0, 4) if n == "esc-header" else 0)
    simple("empty", "@pages/empty", (0, 4), b"")
    simple("too large and endless, chunked", "@pages/endless-chunks", 6, then=soon)
    simple(
        "endless, 250 bytes of extension for each of the file", "@pages/endless-ext", 4, then=soon
    )
    simple("too large and endless, until close", "@pages/endless", 6, then=soon)
    simple("endless behind its Content-Length", "@pages/endless-lie", 0, PKG[:8192], then=soon)
    for n, c in dict(
        negative=4,
        huge=(4, 6),
        wrap32=(4, 6),
        wrap64=(4, 6),
        hex=4,
        tail=4,
        plus=4,
        blank=4,
        list=(0, 4),
        twice=(0, 4),
        two=4,
        chunked=4,
        **{"chunked-same": 4},
    ).items():
        simple("Content-Length: " + n, "@pages/len-" + n, c, then=soon)
    simple("Transfer-Encoding: gzip", "@pages/te-gzip", 4)
    simple("Transfer-Encoding: gzip, chunked", "@pages/te-both", 4)
    for n, c in dict(
        word=4, blank=4, minus=4, x=4, huge=(4, 6, 9), wrap=(4, 6), nocrlf=4, long=4, zeros=4
    ).items():
        simple("chunk size: " + n, "@pages/chunk-" + n, c, then=soon)

    def prefix(n):
        def f(r):
            p = r.part()
            if p is None:
                r.bad("no .part")
            elif p != PKG[: len(p)] or len(p) != n:
                r.bad(
                    ".part of %d bytes, not %d, %s"
                    % (len(p), n, "right so far" if p == PKG[: len(p)] else "WRONG BYTES")
                )

        return f

    for n, k in (
        ("0", 0),
        ("1", 1),
        ("half", 1500000),
        ("half-rude", 1500001),
        ("last", len(PKG) - 1),
    ):
        simple("cut: " + n, "@pages/cut-" + n, 9, then=prefix(k) if k else soon)
    for n in ("chunk", "chunk-end", "chunk-last"):
        simple("cut: " + n, "@pages/cut-" + n, 9)
    simple("until close, but no goodbye", "@pages/until-rude", 9)
    simple("cut in the headers", "@pages/cut-head", (4, 9))
    simple("cut in the headers, no goodbye", "@pages/cut-head-rude", (4, 9))
    simple("hangs up instead of answering", "@pages/hang-up", (4, 9))
    simple("cut, then the next address", ("@pages/cut-half", "@github/dl/app-8.pkg"), 0, PKG)

    # ================================================================ answers
    for n in (101, 204, 400, 401, 403, 429, 500, 503):
        simple("answer %d" % n, "@pages/s/%d" % n, 4, then=soon)
    for n in (404, 410):
        simple("answer %d" % n, "@pages/s/%d" % n, 5, then=soon)
    for n in ("old09", "garbage", "icy", "http2", "http9", "s2000", "s20", "sneg", "sjoin"):
        simple("status line: " + n, "@pages/status-" + n, 4, then=soon)
    for n in (
        "endless-headers",
        "endless-line",
        "endless-status",
        "endless-1xx",
        "130-headers",
        "40k-headers",
        "esc-reason",
    ):
        simple(n, "@pages/" + n, 4, then=soon)
    for n in ("endless-trailer",):
        simple(n, "@pages/" + n, (4, 6), then=soon)
    for n in ("no-colon", "nul", "bare-lf", "fold"):
        simple("odd header: " + n, "@pages/" + n, (0, 4), then=soon)
    simple("206 to a plain question", "@pages/206-unasked", 4)

    # ================================================================ time
    for n, u in (
        ("before TLS", "@mute/x"),
        ("in the handshake", "@stallshake/x"),
        ("before the answer", "@pages/silent-head"),
        ("in the headers", "@pages/silent-half"),
        ("in the body", "@pages/silent-body"),
    ):
        simple("silent " + n, u, 7, idle=2, then=within(1.5, 8))
    simple(
        "silent, 20 s without --idle",
        "@pages/silent-head",
        7,
        idle=None,
        time_=None,
        then=within(18, 27),
    )
    for n, u in (
        ("handshake", "@drip/x"),
        ("headers", "@pages/drip-head"),
        ("body", "@pages/drip-body"),
        ("chunks", "@pages/drip-chunk"),
    ):
        simple("a byte a second: " + n, u, 7, time_=4, idle=3, then=within(2.5, 9))
    simple("slow but never idle", "@pages/slow-but-sure", 0, b"8 bytes.", idle=3, time_=30)
    simple(
        "--time is for all addresses together",
        ("@pages/silent-head", "@github/silent-head", "@release/silent-head"),
        7,
        time_=4,
        idle=3,
        then=within(2.5, 9),
    )
    simple(
        "a name server that does not answer, then an address",
        ("https://x.silent.test/x", "https://8.8.8.8/dl/latest.head"),
        0,
        progs="n",
        idle=2,
        then=within(1.5, 12),
    )
    simple(
        "silent, then the next address",
        ("@pages/silent-head", "@github/dl/latest.head"),
        0,
        idle=2,
        then=within(1.5, 9),
    )
    simple(
        "a name server that does not answer",
        "https://x.silent.test/x",
        (2, 7),
        time_=4,
        idle=3,
        then=within(1, 9),
    )

    # ================================================================ names and connections
    simple("no such name", "https://x.none.test/x", 2, then=soon)
    simple("the name server fails", "https://x.failing.test/x", 2, then=lambda r: within(0, 25)(r))
    simple("nobody listens", "@closed/x", 2, then=soon)
    simple("IPv6 dead, IPv4 good", "@dead6/dl/latest.head", 0, idle=20, then=soon)
    simple("IPv4 dead, IPv6 good", "@dead4/dl/latest.head", 0, idle=20, then=soon)
    simple("IPv6 shut, IPv4 good", "@shut6/dl/latest.head", 0, then=soon)
    simple(
        "IPv6 takes the call and says nothing, IPv4 good",
        "@mute6/dl/latest.head",
        0,
        idle=20,
        then=soon,
    )
    simple(
        "IPv6 takes the call and hangs up, IPv4 good",
        "@slam6/dl/latest.head",
        0,
        idle=20,
        then=soon,
    )
    # a name server that cannot do one of the two questions (old routers: AAAA) must not cost the other one's answer
    for n in ("v6servfail", "v6notimp", "v6refused", "v6formerr", "v6drop", "v4servfail", "v4drop"):
        simple(
            "name server: " + n,
            "@%s.pages/dl/latest.head" % n,
            0,
            idle=30,
            time_=60,
            then=within(0, 25),
        )
    simple("all dead", "@deadall/x", (2, 7), time_=5, then=within(0, 10))
    simple(
        "dead, then the next address",
        ("@deadall/x", "@pages/dl/latest.head"),
        0,
        idle=20,
        time_=60,
        then=within(0, 45),
    )

    def fam(v6):
        def f(r):
            if [":" in x["local"] for x in r.log()] != [v6]:
                r.bad("went to", [x["local"] for x in r.log()])

        return f

    simple("-4", "@pages/dl/latest.head", 0, args=["-4"], then=fam(False))
    simple("-6", "@pages/dl/latest.head", 0, args=["-6"], then=fam(True))
    simple("-6, a name with IPv4 only", "@only4/dl/latest.head", 2, args=["-6"])
    simple("-4, a name with IPv6 only", "@only6/dl/latest.head", 2, args=["-4"])
    simple("a name with IPv6 only", "@only6/dl/latest.head", 0)
    simple(
        "404, then good",
        ("@pages/x", "@github/dl/latest.head"),
        0,
        then=asked("/x", "/dl/latest.head"),
    )
    simple(
        "no name, no TLS, then good",
        ("https://x.none.test/x", "@garbage/x", "@github/dl/latest.head"),
        0,
    )
    simple("404, then no TLS", ("@pages/x", "@garbage/x"), 3)
    simple("no TLS, then 404", ("@garbage/x", "@pages/x"), 5)
    simple(
        "the first good one is enough",
        ("@pages/dl/latest.head", "@github/x"),
        0,
        then=asked("/dl/latest.head"),
    )

    # ================================================================ going on where it stopped
    MB = 1 << 20

    def resume(
        name, url, codes, body=PKG, have=PKG[:MB], first=MB, max=4 << 20, asks=None, more=None
    ):
        def f(r):
            r.leave(have)
            r.go(url, args=["--resume"], max=max)
            r.expect(codes, body, max)
            r.sent(resume=True)
            rng = [dict((k.lower(), v) for k, v in x["hdr"]).get("range") for x in r.log()]
            if first is not None and (not rng or rng[0] != "bytes=%d-" % first):
                r.bad("Range:", rng)
            if asks and len(rng) != asks:
                r.bad(len(rng), "requests:", rng)
            if more:
                more(r)

        CASES.append((name, "tn", f))

    resume("resume", "@pages/dl/app-8.pkg", 0, asks=1)
    resume("resume through a redirect", "@pages/r-hop", 0, asks=2)
    resume("resume, one byte missing", "@pages/dl/app-8.pkg", 0, have=PKG[:-1], first=len(PKG) - 1)
    resume("resume from an empty .part", "@pages/dl/app-8.pkg", 0, have=b"", first=None)
    resume("resume, all there already", "@pages/dl/app-8.pkg", 0, have=PKG, first=None)
    resume(
        "resume, .part longer than the file",
        "@pages/dl/app-8.pkg",
        0,
        have=PKG + b"x" * 1000,
        first=None,
    )
    resume(
        "resume, .part longer than --max",
        "@pages/dl/app-8.pkg",
        0,
        have=b"x" * (5 << 20),
        first=None,
    )

    def stays(r):
        if r.part() != r.left:
            r.bad("what was there is gone")

    resume("resume, the whole too large", "@pages/dl/app-8.pkg", 6, max=2 * MB, more=stays)
    resume("resume, server ignores Range", "@pages/no-ranges", 0)
    resume("resume, 416", "@pages/always-416", 0, asks=2)
    resume("resume, 416 for ever", "@pages/ever-416", 4, more=stays)
    for n in ("start", "later", "before", "none", "junk", "unit", "back", "huge", "total"):
        resume("resume, wrong Content-Range: " + n, "@pages/cr-" + n, 0, asks=2)
    resume("resume, Content-Length against Content-Range", "@pages/cr-len", 0, asks=2)
    for n, u, m in (
        ("refused", "@pages/junk-chunk", 4 << 20),
        ("overlong", "@pages/junk-endless", len(PKG)),
    ):  # (the second one fits to the byte: no 416 from the good server to save the day)

        def f(r, u=u, m=m):
            r.go(u, "@github/dl/app-8.pkg", args=["--resume"], max=m)
            r.expect(0, PKG, m)

        CASES.append(
            ("resume: the bytes of a first address's %s answer are not gone on from" % n, "tn", f)
        )
    simple(
        "a refused answer leaves no .part",
        "@pages/junk-chunk",
        4,
        then=lambda r: r.part() is not None and r.bad("a .part of %d bytes" % len(r.part())),
    )
    resume("resume, less than asked", "@pages/cr-short", (0, 4, 9))
    resume("resume, chunked answer from the start", "@pages/chunked", 0)
    resume("resume, chunks: less than announced", "@pages/cr-chunks-few", 4)
    resume("resume, chunks: more than announced", "@pages/cr-chunks-many", 4)

    @case("resume a limping server to the end")
    def _(r):
        for i in range(5):
            r.go("@pages/limp", args=["--resume"])
            if r.code != (0 if i == 4 else 9):
                return r.bad("try %d: exit %s %s" % (i + 1, r.code, r.err))
        r.expect(0, PKG)
        r.sent(resume=True)
        rng = [dict((k.lower(), v) for k, v in x["hdr"]).get("range") for x in r.log()]
        if rng != [None] + ["bytes=%d-" % (700001 * i) for i in range(1, 5)]:
            r.bad("Range:", rng)

    def twice(name, url, codes, body, max=4 << 20):
        def f(r):
            r.go(url, max=max)
            if r.code != 9:
                r.bad("first try: exit", r.code)
            r.left = r.part()
            r.go(url, args=["--resume"], max=max)
            r.expect(codes, body, max)
            r.sent(resume=True)

        CASES.append((name, "tn", f))

    twice("the file changed between two tries", "@pages/changed", 0, None)
    twice("the file changed and is too large now", "@pages/changed-more", (0, 6), None)

    @case("without --resume an old .part is not used")
    def _(r):
        r.leave(PKG2[:MB])
        r.go("@pages/dl/app-8.pkg")
        r.expect(0, PKG)
        r.sent()

        # ================================================================ files

    @case("umask 0: still 0600")
    def _(r):
        r.go("@pages/dl/latest.head", umask=0)
        r.expect(0, HEAD)

    for a in ([], ["--resume"]):

        @case("a .part that all may read: still 0600 " + " ".join(a))
        def _(r, a=a):
            r.leave(PKG[: 1 << 20])
            os.chmod(r.out + ".part", 0o644)
            r.go("@pages/dl/app-8.pkg", args=a)
            r.expect(0, PKG)

    @case("an old file is replaced only by a whole one")
    def _(r):
        open(r.out, "wb").write(b"old")
        r.go("@pages/cut-half")
        if r.code != 9 or r.read() != b"old":
            r.bad("exit", r.code, "file", (r.read() or b"")[:9])
        r.go("@pages/dl/latest.head")
        r.expect(0, HEAD)

    @case(".part is a link to another file")
    def _(r):
        open(r.dir + "/victim", "wb").write(b"mine")
        for a in ([], ["--resume"]):
            os.symlink("victim", r.out + ".part")
            r.go("@pages/dl/latest.head", args=a)
            if r.read(r.dir + "/victim") != b"mine":
                r.bad("written through the link")
            if os.path.islink(r.out):
                r.bad("the link was moved to the name")
            r.expect(0, HEAD)

    for a in ((), ("--resume",)):

        @case(".part is another name of another file, or somebody else's " + " ".join(a))
        def _(r, a=a):
            for other in ("link", "owner"):
                r.leave(b"mine")
                victim = r.dir + "/victim-" + other
                if other == "link":
                    os.link(r.out + ".part", victim)
                else:
                    os.chown(r.out + ".part", 12345, 12345)
                    fd = os.open(r.out + ".part", os.O_RDONLY)
                r.go("@pages/dl/app-8.pkg", args=a)
                r.expect(0, PKG)
                if other == "link" and open(victim, "rb").read() != b"mine":
                    r.bad("the other file was written to")
                if other == "owner":
                    if os.pread(fd, 100, 0) != b"mine":
                        r.bad("written into somebody else's file")
                    os.close(fd)
                if os.stat(r.out).st_uid != os.geteuid():
                    r.bad("not ours")

    for a in ([], ["--resume"]):

        @case("somebody else's .part, being written " + " ".join(a))
        def _(r, a=a):
            r.leave(PKG[:5000])
            os.chown(r.out + ".part", 12345, 12345)
            with open(r.out + ".part", "rb") as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                r.go("@pages/dl/app-8.pkg", args=a)
            if r.part() != PKG[:5000]:
                r.bad("the .part was touched")
            else:
                os.unlink(r.out + ".part")
            r.expect(8)

        @case("somebody else's .part, and no right to write to it " + " ".join(a))
        def _(r, a=a):
            r.leave(PKG[:5000])
            os.chmod(r.dir, 0o777)
            r.go("@pages/dl/app-8.pkg", args=a, user=65534, group=65534, extra_groups=[])
            if r.part() != PKG[:5000]:
                r.bad("the .part was touched")
            else:
                os.unlink(r.out + ".part")
            r.expect(8)

    @case(".part is a pipe")
    def _(r):
        os.mkfifo(r.out + ".part")
        r.go("@pages/dl/latest.head", hard=40)
        r.expect(0, HEAD)

    @case(".part is a folder")
    def _(r):
        os.mkdir(r.out + ".part")
        r.go("@pages/dl/latest.head")
        os.rmdir(r.out + ".part") if os.path.isdir(r.out + ".part") else 0
        r.expect(8)

    simple("no such folder", "@pages/dl/latest.head", 8, out="/nowhere/at/all/file")

    @case("a folder it may not write")
    def _(r):
        os.mkdir(r.dir + "/shut", 0o755)
        os.chmod(r.dir, 0o755)
        r.go(
            "@pages/dl/latest.head",
            out=r.dir + "/shut/file",
            user=65534,
            group=65534,
            extra_groups=[],
        )
        r.expect(8)
        if os.listdir(r.dir + "/shut"):
            r.bad(os.listdir(r.dir + "/shut"))

    @case("disk full")
    def _(r):
        d = r.dir + "/small"
        os.mkdir(d)
        mount("tmpfs", d, "tmpfs", 0, b"size=1m")
        r.go("@pages/dl/app-8.pkg", out=d + "/file")
        r.expect(8)
        if os.listdir(d):
            r.bad("on the full disk:", os.listdir(d))

    @case("on the disk before it has its name")
    def _(r):
        if SAN:
            raise LeftOut
        r.go(
            "@pages/dl/latest.head",
            pre=[
                "strace",
                "-f",
                "-o",
                r.dir + "/calls",
                "-e",
                "trace=fsync,rename,renameat,renameat2",
            ],
        )
        r.expect(0, HEAD)
        calls = re.findall(r"^\d+ +(\w+)\(.*\) += 0$", open(r.dir + "/calls").read(), re.M)
        if not re.fullmatch("fsync,rename\\w*(,fsync)?", ",".join(calls)):
            r.bad("calls:", calls)

    @case("no 0, 1 and 2 open")
    def _(r):  # then the file itself must not become fd 2 and get the messages
        open(r.dir + "/noerr", "w")
        r.go(
            "@github/o/r/releases/latest/download/app-8.pkg",
            preexec_fn=lambda: [os.close(i) for i in (0, 1, 2)],
        )
        r.expect(0, PKG)

    for fd in (0, 1, 2):

        @case("only %d closed" % fd)
        def _(r, fd=fd):
            open(r.dir + "/noerr", "w")
            r.go("@github/o/r/releases/latest/download/app-8.pkg", preexec_fn=lambda: os.close(fd))
            r.expect(0, PKG)

        @case("only %d closed, cut off" % fd)
        def _(r, fd=fd):
            open(r.dir + "/noerr", "w")
            r.go("@pages/cut-half", preexec_fn=lambda: os.close(fd))
            r.expect(9)
            prefix(1500000)(r)

    @case("nobody reads stderr")
    def _(r):
        open(r.dir + "/noerr", "w")
        a, b = os.pipe()
        os.close(a)
        r.go("@github/o/r/releases/latest/download/app-8.pkg", stderr=b)
        os.close(b)
        r.expect(0, PKG)

    @case("nobody at home: chroot, no root, resolv.conf only")
    def _(r):
        if SAN:
            raise LeftOut
        d = r.dir + "/jail"
        os.makedirs(d + "/etc")
        os.mkdir(d + "/o")
        os.chmod(d + "/o", 0o777)
        open(d + "/etc/resolv.conf", "w").write("nameserver 127.0.0.1\n")
        open(d + "/f", "wb").write(r.read(BIN[r.prog]))
        os.chmod(d + "/f", 0o755)

        def jail():
            os.chroot(d)
            os.chdir("/")
            os.setgroups([])
            os.setgid(65534)
            os.setuid(65534)

        for u, body in (
            ("@pages/dl/latest.head", HEAD),
            ("@github/o/r/releases/latest/download/app-8.pkg", PKG),
        ):
            r.out = "/o/file"
            r.go(u, preexec_fn=jail, exe="/f")
            r.out = d + "/o/file"
            r.expect(0, body)
            r.sent()
            if r.read() is not None:
                os.unlink(r.out)

    @case("the same memory for 48 MB")
    def _(r):
        for _ in range(50):  # (a small one can be over before it is measured)
            r.go("@pages/dl/latest.head")
            r.expect(0, HEAD)
            a = r.mem
            os.unlink(r.out)
            if a:
                break
        r.go("@pages/big", max=F.BIG)
        r.expect(0, PKG * 16, F.BIG)
        if not a or not r.mem:
            r.bad("the memory could not be measured")
        elif not SAN and r.mem > a + 1500:
            r.bad("%d KB, not about %d" % (r.mem, a))
        if os.path.exists(r.out):
            os.unlink(r.out)

    # ================================================================ the command line
    O = ["--out", "OUT", "--max", "9000"]
    U = ["@pages/dl/latest.head"]
    for n, a in {
        "nothing": [],
        "no address": O,
        "no --out": O[2:] + U,
        "no --max": O[:2] + U,
        "unknown option": O + ["--insecure"] + U,
        "--max 0": O[:3] + ["0"] + U,
        "--max -1": O[:3] + ["-1"] + U,
        "--max 9k": O[:3] + ["9k"] + U,
        "--max ''": O[:3] + [""] + U,
        "--max 30 digits": O[:3] + ["9" * 30] + U,
        "--time x": O + ["--time", "x"] + U,
        "--time -1": O + ["--time", "-1"] + U,
        "--idle 1e9999": O + ["--idle", "1e9999"] + U,
        "--out ''": ["--out", ""] + O[2:] + U,
        "http address": O + ["http://pages.test/x"],
        "no scheme": O + ["pages.test/x"],
        "user@": O + ["https://a@pages.test/x"],
        "a space": O + ["https://pages.test/a b"],
        "a line end": O + ["https://pages.test/a\r\nX: y"],
        "9000 letters": O + ["https://pages.test/" + "a" * 9000],
    }.items():

        def f(r, a=a, n=n):
            r.go(
                # (first: behind an address it is wrong itself)
                raw=(["--allow-local"] if r.prog == "t" and a else [])
                + [x.replace("OUT", r.out) for x in a]
            )
            r.expect(
                (1, 4)
                if n
                in ("http address", "no scheme", "user@", "a space", "a line end", "9000 letters")
                else 1
            )
            if r.log():
                r.bad("connected")

        CASES.append(("usage: " + n, "tn", f))


# ================================================================
left_out = []


def one(job):
    i, name, prog, f = job
    r = Run(prog, i, name)
    name = {"t": "test", "n": "normal", "v": "IPv6 only"}[prog] + ": " + name
    try:
        f(r)
    except LeftOut:
        left_out.append(name)
        print("LEFT OUT", name, flush=True)
        return
    except Exception as e:
        r.bad("%s: %s" % (type(e).__name__, e))
    say(not r.why, name, r.why)
    if not r.why:
        shutil.rmtree(r.dir, ignore_errors=True)  # (3 MB each)


t0 = time.time()
jobs = [(i, n, p, f) for i, (n, ps, f) in enumerate(CASES) for p in ps if re.search(ONLY, n)]
other = (
    None
    if V6ONLY
    else subprocess.Popen([sys.executable, os.path.abspath(__file__), *args, "--v6only"])
)


def cost(j):
    return (
        0 if re.search("silent|a byte|dead|--time|name server|slow", j[1]) else 1
    )  # the waiting ones first


with cf.ThreadPoolExecutor(
    int(os.environ.get("FETCH_JOBS") or min(48, 8 * (os.cpu_count() or 2)))
) as ex:
    list(ex.map(one, sorted(jobs, key=cost)))
say(
    not W.touched,
    "no connection to an address or port that is none of its business (%s)"
    % ("IPv6 only" if V6ONLY else "all runs"),
    [str(sorted(set(W.touched))[:8])] if W.touched else "",
)
if other:
    failed += ["IPv6 only"] * (other.wait() != 0)
print(
    "%s fetch_test%s: %d runs, %d failed, %d left out, at most %d KB of memory, %.0f s"
    % (
        "FAIL" if failed else "PASS",
        " (IPv6 only)" if V6ONLY else "",
        len(jobs) + 1,
        len(failed),
        len(left_out),
        most[0],
        time.time() - t0,
    ),
    flush=True,
)
os._exit(bool(failed))
