#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
"""fetch_local_test.py QUPDATE-FETCH-TEST QUPDATE-FETCH-FAULT FETCH-TWICE FETCH-RELEASE QUPDATE UPDATER... -- against servers on this machine: whose certificates qupdate-fetch takes,
what other programs can do to its file, large files,
and what is left when its system calls fail."""

import http.server, os, re, shutil, socket, ssl, subprocess, sys, tempfile, threading, time
from concurrent.futures import ThreadPoolExecutor

prog, faulty, twice, release, tool, *updaters = (os.path.abspath(p) for p in sys.argv[1:])
os.environ["ASAN_OPTIONS"] = os.environ["UBSAN_OPTIONS"] = "exitcode=99"  # (none of its own codes)
work = tempfile.mkdtemp()
os.chdir(work)
BODY = b"".join(b"%07d " % i for i in range(1000))  # 8000 bytes, no two parts alike
failed = []


def find_openssl():
    """3.4 or later, for these certificates. The one that comes with macOS is LibreSSL."""
    for p in (
        os.environ.get("OPENSSL"),
        "openssl",
        "/opt/homebrew/opt/openssl/bin/openssl",
        "/usr/local/opt/openssl/bin/openssl",
    ):
        if p and shutil.which(p):
            m = re.match(
                r"OpenSSL (\d+)\.(\d+)",
                subprocess.run((p, "version"), capture_output=True, text=True).stdout,
            )
            if m and (int(m[1]), int(m[2])) >= (3, 4):
                return p
    print("left out: needs the program openssl, 3.4 or later (OPENSSL=path)")
    sys.exit(77)


OPENSSL = find_openssl()


def openssl(*a):
    subprocess.run((OPENSSL,) + a, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def key(name):
    openssl(
        "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", name + ".key"
    )


def ca(name, by=None, extra=""):
    key(name)
    with open(name + ".cnf", "w") as f:
        f.write(
            "[req]\ndistinguished_name=d\n[d]\n[v]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n"
            + extra
        )
    signer = ("-CA", by + ".pem", "-CAkey", by + ".key") if by else ()
    openssl(
        "req",
        "-x509",
        "-new",
        "-key",
        name + ".key",
        "-subj",
        "/CN=" + name,
        "-days",
        "30",
        "-config",
        name + ".cnf",
        "-extensions",
        "v",
        *signer,
        "-out",
        name + ".pem",
    )


def cert(name, by, alt, dates=("-days", "10"), extra=""):
    key(name)
    with open(name + ".ext", "w") as f:
        f.write(
            "%sbasicConstraints=critical,CA:FALSE\n%s"
            % ("subjectAltName=%s\n" % alt if alt else "", extra)
        )
    with open(name + ".cnf", "w") as f:
        f.write("[req]\ndistinguished_name=d\n[d]\n")
    openssl(
        "req",
        "-new",
        "-key",
        name + ".key",
        "-subj",
        "/CN=localhost",
        "-config",
        name + ".cnf",
        "-out",
        name + ".csr",
    )
    openssl(
        "x509",
        "-req",
        "-in",
        name + ".csr",
        "-CA",
        by + ".pem",
        "-CAkey",
        by + ".key",
        "-set_serial",
        "7",
        *dates,
        "-extfile",
        name + ".ext",
        "-out",
        name + ".pem",
    )


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.asked += 1
        to = self.path[4:] if self.path.startswith("/to/") else None
        if self.path in ("/gone", "/never"):
            self.send_response(404 if self.path == "/gone" else 416)
            self.end_headers()
            return
        self.send_response(302 if to else 200)
        if to:
            self.send_header("Location", "https://" + to)
        self.send_header("Content-Length", "0" if to else str(len(BODY)))
        self.end_headers()
        if not to:
            self.wfile.write(BODY)

    def log_message(self, *a):
        pass


class Mirror(http.server.BaseHTTPRequestHandler):
    """/held: another file, sent once go is set. /cut: the start of another file. /whole: the real one, ranges too.
    /plain: no ranges. /odd: another range than was asked for."""

    go, held = threading.Event(), threading.Event()

    def do_GET(self):
        self.server.asked += 1
        m = re.match(r"bytes=(\d+)-", self.headers.get("Range", ""))
        k = int(m[1]) if m and self.path in ("/whole", "/odd") else 0
        if self.path.startswith("/empty"):  # all of it, and that is nothing
            self.send_response(200)
            if self.path == "/empty-chunks":
                self.send_header("Transfer-Encoding", "chunked")
            elif self.path == "/empty":
                self.send_header("Content-Length", "0")
            self.end_headers()
            self.wfile.write(b"0\r\n\r\n" if self.path == "/empty-chunks" else b"")
            self.wfile.flush()
            try:
                self.connection.unwrap()  # a proper end
            except OSError:
                pass
            return
        if self.path.startswith(
            ("/half", "/too-much")
        ):  # from the start: a part, or a byte more than there is
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            all_ = BODY + b"x" if self.path.startswith("/too") else BODY[:4000]
            k = self.path.rpartition("-")[2]  # bytes in a chunk, and in a record
            k = int(k) if k.isdigit() else 1000
            all_ = [all_[i : i + k] for i in range(0, len(all_), k)]
            for b in all_:
                self.wfile.write(b"%x\r\n%s\r\n" % (len(b), b))
            self.wfile.write(b"no chunk\r\n" if "nonsense" in self.path else b"")
            return
        if m and self.path == "/300":  # a file of 300 bytes, and they are there
            self.send_response(416)
            self.send_header("Content-Range", "bytes */300")
            self.end_headers()
            return
        if m and self.path == "/cut-rest":
            self.send_response(206)
            self.send_header("Content-Range", "bytes %s-%d/%d" % (m[1], len(BODY) - 1, len(BODY)))
            self.end_headers()
            self.wfile.write(b"X" * 1000)
            return
        if m and self.path.startswith("/rest-too-much"):  # all of the rest and a byte, in one chunk
            self.send_response(206)
            self.send_header("Content-Range", "bytes %s-%d/%d" % (m[1], len(BODY) - 1, len(BODY)))
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            rest = BODY[int(m[1]) :] + b"x"
            rest = b"%x\r\n%s\r\n0\r\n\r\n" % (len(rest), rest)
            k = int(self.path.rpartition("-")[2])
            for i in range(0, len(rest), k):
                self.wfile.write(rest[i : i + k])
            return
        if m and self.path == "/bad-rest":  # some of the rest, then nonsense
            self.send_response(206)
            self.send_header("Content-Range", "bytes %s-%d/%d" % (m[1], len(BODY) - 1, len(BODY)))
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"3\r\nBAD\r\nno chunk\r\n")
            return
        if self.path in ("/closes", "/closes-206", "/bad-chunk"):  # answers without a byte of body
            self.send_response(206 if m and self.path == "/closes-206" else 200)
            if self.path == "/bad-chunk":
                self.send_header("Transfer-Encoding", "chunked")
            else:
                self.send_header("Content-Length", str(len(BODY)))
            self.end_headers()
            self.wfile.write(b"no chunk\r\n" if self.path == "/bad-chunk" else b"")
            return
        if self.path == "/gone" or k >= len(BODY):
            self.send_response(404 if self.path == "/gone" else 416)
            self.send_header("Content-Range", "bytes */%d" % len(BODY))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(206 if k else 200)
        if k and self.path == "/odd":
            self.send_header("Content-Range", "bytes 1-%d/%d" % (len(BODY) - 1, len(BODY)))
        elif k:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (k, len(BODY) - 1, len(BODY)))
        self.send_header("Content-Length", str(len(BODY) - k))
        self.end_headers()
        if self.path == "/held":
            self.wfile.flush()
            self.held.set()
            self.go.wait(15)
            self.wfile.write(b"X" * len(BODY))
        elif self.path in ("/cut", "/right-cut"):
            self.wfile.write(b"X" * 1000 if self.path == "/cut" else BODY[:1000])
        else:
            self.wfile.write(BODY[k:])

    def log_message(self, *a):
        pass


LARGE = (5 << 30) + 1000  # over 4 GB; a size cut to 32 bits would be 1 GB


class Large(http.server.BaseHTTPRequestHandler):
    """A file of LARGE bytes: the last ones are "z". Sends no more than the last 1000; /cut: half of what is asked for."""

    def do_GET(self):
        m = re.match(r"bytes=(\d+)-", self.headers.get("Range", ""))
        k = int(m[1]) if m else 0
        self.send_response(416 if k >= LARGE else 206 if k else 200)
        if k >= LARGE:
            self.send_header("Content-Range", "bytes */%d" % LARGE)
        elif k:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (k, LARGE - 1, LARGE))
        self.send_header("Content-Length", str(max(LARGE - k, 0)))
        self.end_headers()
        if 0 < LARGE - k <= 1000:
            self.wfile.write(b"z" * ((LARGE - k) // (2 if self.path == "/cut" else 1)))

    def log_message(self, *a):
        pass


ERRORS = set(range(1, 10))  # the exit codes of qupdate-fetch; a signal would be below 0


class Server(http.server.ThreadingHTTPServer):
    asked = 0
    request_queue_size = 100

    def handle_error(self, *a):
        pass


class Server6(Server):
    address_family = socket.AF_INET6


def has_ipv6():
    try:
        with socket.socket(socket.AF_INET6) as s:
            s.bind(("::1", 0))
        return True
    except OSError:
        return False


def serve(name, tls, page=Page, six=False):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = c.maximum_version = tls
    c.load_cert_chain(name + ".pem", name + ".key")
    s = Server6(("::1", 0), page) if six else Server(("127.0.0.1", 0), page)
    s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def case(name, want, url, *opts, server=None):
    if os.path.exists("out"):
        os.unlink("out")
    r = subprocess.run(
        [prog, "--out", "out", "--max", "100000", "--time", "20", "--allow-local", *opts, url],
        stderr=subprocess.PIPE,
        stdin=subprocess.DEVNULL,
    )
    got = open("out", "rb").read() if os.path.exists("out") else None
    ok = r.returncode == want and got == (BODY if want == 0 else None)
    if want and server and server.asked:
        ok, r.stderr = False, b"it sent its request"
    print(
        ("PASS " if ok else "FAIL ")
        + name
        + ("" if ok else ": exit %d, %s" % (r.returncode, r.stderr))
    )
    if not ok:
        failed.append(name)


def check(name, ok, what=""):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else (": %s" % (what,))[:2000]))
    if not ok:
        failed.append(name)


def contents(f="out"):
    return open(f, "rb").read() if os.path.exists(f) else None


def files():
    s = serve("fine", ssl.TLSVersion.TLSv1_3, Mirror)
    at = "https://localhost:%d" % s.server_port
    cmd = [
        prog,
        "--out",
        "out",
        "--max",
        "100000",
        "--time",
        "20",
        "--allow-local",
        "--ca-file",
        "good.pem",
    ]

    def fresh():
        for f in ("out", "out.part"):
            if os.path.lexists(f):
                os.unlink(f)

    def run(*a, max_="100000"):
        i = cmd.index("--max") + 1
        return subprocess.run([*cmd[:i], max_, *cmd[i + 1 :], *a], stderr=subprocess.PIPE)

    for opt in ((), ("--resume",)):
        o = " ".join(opt)
        # What was checked must not change under its name afterwards
        fresh()
        Mirror.go.clear()
        Mirror.held.clear()
        first = subprocess.Popen(cmd + [*opt, at + "/held"], stderr=subprocess.PIPE)
        Mirror.held.wait(15)
        second = run(*opt, at + "/whole")
        check(
            "a second run on the same file gives up " + o,
            second.returncode == 8 and b"another download" in second.stderr and contents() is None,
            second,
        )
        # The same with each of its system calls failing once: the first one's file stays where it is
        was = os.lstat("out.part").st_ino, contents("out.part")
        again = [faulty, *cmd[1:], *opt, at + "/whole"]
        env = dict(os.environ, QU_FAULT="-1")
        r = subprocess.run(again, env=env, stderr=subprocess.PIPE)
        calls = r.stderr.decode().split("[calls: ")[1:]
        gone, codes = [], set()
        for i, how in [(i, h) for i in range(1, len(calls) + 1) for h in ("error", "access")]:
            env.update(QU_FAULT=str(i), QU_FAULT_AS=how)
            codes.add(subprocess.run(again, env=env, stderr=subprocess.DEVNULL).returncode)
            now = contents("out.part")
            if now is None or (os.lstat("out.part").st_ino, now) != was:
                gone.append(calls[i - 1].split("]")[0] + " " + how)
                break
        seen = {c.split("]")[0] for c in calls} >= {"open", "fstat", "flock"}
        check(
            "nor does it touch that file when a system call fails " + o,
            seen and not gone and codes <= ERRORS and contents() is None,
            (gone, codes, calls),
        )
        Mirror.go.set()
        check(
            "and the first one ends as if alone " + o,
            first.wait() == 0 and contents() == b"X" * len(BODY),
            first.returncode,
        )
        first.stderr.close()

        # Somebody put another file under the .part's name: it is neither renamed nor deleted, also
        # when it can't be found out whose it is (the last system calls, each failing once)
        def replaced(n, call=""):
            fresh()
            Mirror.go.clear()
            Mirror.held.clear()
            first = subprocess.Popen(
                [faulty, *cmd[1:], *opt, at + "/held"],
                stderr=subprocess.PIPE,
                env=dict(os.environ, QU_FAULT=str(n), QU_FAULT_CALL=call),
            )
            Mirror.held.wait(15)
            os.unlink("out.part")
            with open("out.part", "wb") as f:
                f.write(b"another's")
            Mirror.go.set()
            said = first.communicate()[1].decode()
            stays = contents() is None and contents("out.part") == b"another's"
            return first.returncode if stays else None, said

        code, said = replaced(0)
        check("a file that isn't the one it wrote doesn't get the name " + o, code == 8, said)
        bad = []
        for call, last in (
            ("fcntl" if sys.platform == "darwin" else "fsync", 1),
            ("fstat", 2),
            ("lstat", 2),
        ):
            total = replaced(-1, call)[1].count("[calls: ")
            for n in range(total - last + 1, total + 1):
                code, said = replaced(n, call)
                if code not in ERRORS or "[fault: " + call not in said:  # (None: it was touched)
                    bad.append((call, n, total, code, said))
        check(
            "nor is it deleted if that can't be found out " + o,
            not bad,
            bad,
        )
        fresh()
        r = run(*opt, at + "/cut", at + "/whole")
        check(
            "what a bad mirror began isn't gone on from " + o,
            r.returncode == 0 and contents() == BODY,
            r,
        )
        # One that can't be opened: somebody may be writing it all the same
        fresh()
        with open("out.part", "wb") as f:
            f.write(BODY[:500])
        os.chmod("out.part", 0o444)
        r = run(*opt, at + "/whole")
        if not os.geteuid():
            print("(root has every right to a .part: make hostile tries it as somebody else)")
        else:
            stays = contents() is None and contents("out.part") == BODY[:500]
            check("a .part it has no right to write to stays " + o, r.returncode == 8 and stays, r)
        # A file that anybody could open for writing
        fresh()
        fd = os.open("out.part", os.O_CREAT | os.O_RDWR)
        os.write(fd, BODY[:500])
        os.fchmod(fd, 0o666)
        r = run(*opt, at + "/whole")
        os.pwrite(fd, b"EVIL", 0)
        os.close(fd)
        check(
            "one who had the old .part open can't write to the new one " + o,
            r.returncode == 0 and contents() == BODY,
            r,
        )
        for what, make in (("a pipe", os.mkfifo), ("a link", lambda p: os.symlink("good.pem", p))):
            fresh()
            make("out.part")
            was = contents("good.pem")
            r = run(*opt, at + "/whole")
            check(
                what + " in the way is moved out of it " + o,
                r.returncode == 0
                and contents() == BODY
                and not os.path.islink("out")
                and contents("good.pem") == was,
                r,
            )
    fresh()
    os.mkdir("out.part")
    check(
        "a folder in the way stays",
        run(at + "/whole").returncode == 8 and os.path.isdir("out.part"),
    )
    os.rmdir("out.part")
    with open("out.part", "wb") as f:
        f.write(BODY[:500])
    os.chmod("out.part", 0o600)
    r = run("--resume", at + "/whole")
    check("an own .part is gone on from", r.returncode == 0 and contents() == BODY, r)
    # What came earlier isn't given away for an answer that brings nothing
    for url, max_, want in (
        ("/plain", "7999", 6),
        ("/half", "8000", 9),
        ("/half-nonsense", "8000", 4),
        ("/too-much", "8000", 6),
        ("/too-much-1", "8000", 6),
        ("/gone", "8000", 5),
        ("/closes", "8000", 9),
        ("/closes-206", "8000", 9),
        ("/bad-chunk", "8000", 4),
        ("/bad-rest", "8000", 4),
    ):
        fresh()
        with open("out.part", "wb") as f:
            f.write(BODY[:7000])
        os.chmod("out.part", 0o600)
        r = subprocess.run(
            [prog, "--out", "out", "--max", max_, "--allow-local", "--ca-file", "good.pem"]
            + ["--resume", at + url],
            stderr=subprocess.PIPE,
        )
        check(
            "an own .part stays after " + url,
            r.returncode == want and contents() is None and contents("out.part") == BODY[:7000],
            r,
        )
    # Another file takes its place from where they differ, and nothing of a refused one stays
    for url, want, left in (
        ("/cut", 9, b"X" * 1000),
        ("/half", 9, BODY[:4000]),
        ("/half-nonsense", 4, BODY[:3000]),
        ("/too-much", 6, BODY[:3000]),
        ("/too-much-1", 6, BODY[:3000]),
        ("/plain", 0, None),
    ):
        fresh()
        with open("out.part", "wb") as f:
            f.write(BODY[:3000] + b"Y" * 4000)
        os.chmod("out.part", 0o600)
        r = subprocess.run(
            [prog, "--out", "out", "--max", "8000", "--allow-local", "--ca-file", "good.pem"]
            + ["--resume", at + url],
            stderr=subprocess.PIPE,
        )
        ok = r.returncode == want and contents("out.part") == left
        check("a start of another file: " + url, ok and contents() == (None if want else BODY), r)
    # However the network cuts it: a byte too much, after 0 to 8000 of what is there. The next
    # mirror goes on from where they differ.
    for same in 0, 1, 3000, 4095, 4096, 4097, 6999, 7000:
        for cut in 1, 7, 1000, 4096, 8001:
            fresh()
            with open("out.part", "wb") as f:
                f.write(BODY[:same] + b"Y" * (7000 - same))
            os.chmod("out.part", 0o600)
            r = run("--resume", at + "/too-much-%d" % cut, at + "/whole", max_="8000")
            what = "%d right ones, then a byte too much in pieces of %d" % (same, cut)
            check(what, r.returncode == 0 and contents() == BODY, r)
    for cut in (
        1,
        7,
        1000,
        9000,
    ):  # and one that goes on from there, after a mirror with another file
        fresh()
        with open("out.part", "wb") as f:
            f.write(BODY[:300])
        os.chmod("out.part", 0o600)
        r = run("--resume", at + "/cut-rest", at + "/rest-too-much-%d" % cut)
        left = contents("out.part")
        what = "a byte too much of the rest, in pieces of %d" % cut
        check(what, r.returncode == 4 and left == BODY[:300], (r, left and len(left)))
    # What a mirror sent before it broke off stays too, if the next ones bring nothing
    for had in b"", BODY[:300]:
        for then, want in ("/gone", 5), ("/closes", 9), ("/bad-chunk", 4):
            fresh()
            run(at + "/cut")
            one = contents("out.part")
            fresh()
            with open("out.part", "wb") as f:
                f.write(had)
            os.chmod("out.part", 0o600)
            r = run("--resume", at + "/cut", at + then)
            ok = r.returncode == want and contents() is None and one
            check("what came stays after " + then, ok and contents("out.part") == one, r)
    # ... or if the next one gets further, and is refused
    for then, want in ("/half-nonsense", 4), ("/too-much", 6):
        fresh()
        r = subprocess.run(
            [prog, "--out", "out", "--max", "8000", "--allow-local", "--ca-file", "good.pem"]
            + ["--resume", at + "/right-cut", at + then],
            stderr=subprocess.PIPE,
        )
        ok = r.returncode == want and contents("out.part") == BODY[:1000]
        check("what came stays, and nothing of " + then, ok and contents() is None, r)
    # ... but is no part of what another one says is whole, or sends
    for had, first, then, want in (
        (b"", "/cut", "/empty", b""),
        (b"", "/cut", "/empty-chunks", b""),
        (BODY[:300], "/cut", "/whole", BODY),
        (BODY[:300], "/cut-rest", "/whole", BODY),
        (BODY[:300], "/cut-rest", "/plain", BODY),
        (BODY[:300], "/cut-rest", "/empty", b""),
        (BODY[:300], "/cut-rest", "/300", BODY[:300]),
    ):
        fresh()
        with open("out.part", "wb") as f:
            f.write(had)
        os.chmod("out.part", 0o600)
        r = run("--resume", at + first, at + then)
        ok = (
            r.returncode == 0
            and contents() == want
            and b"after %d" % (len(had) * (first != "/cut") + 1000) in r.stderr
        )
        check("a mirror's start isn't left in the file: " + first + then, ok, r)
    for url in "/empty", "/empty-chunks", "/empty-close":
        fresh()
        with open("out.part", "wb") as f:
            f.write(BODY[:7000])
        os.chmod("out.part", 0o600)
        r = run("--resume", at + url)
        ok = r.returncode == 0 and contents() == b"" and contents("out.part") is None
        check("what an own .part held isn't taken for the file: " + url, ok, r)
    fresh()
    asked = s.asked
    os.mkdir("out")
    r = run(at + "/whole")
    ok = r.returncode == 8 and b"is a folder" in r.stderr and s.asked == asked
    check("a folder for a target: said before anything is fetched", ok, (r, s.asked - asked))
    os.rmdir("out")
    env = dict(os.environ, QU_FAULT="1", QU_FAULT_CALL="rename")
    r = subprocess.run([faulty, *cmd[1:], at + "/whole"], stderr=subprocess.PIPE, env=env)
    ok = r.returncode == 8 and contents() is None and contents("out.part") == BODY
    check("only the renaming failed: all of it stays", ok and b"All of it is in" in r.stderr, r)
    count = subprocess.run(
        [faulty, *cmd[1:], at + "/whole"],
        stderr=subprocess.PIPE,
        env=dict(os.environ, QU_FAULT="-1", QU_FAULT_CALL="fsync"),
    ).stderr.count(b"[calls: ")
    env = dict(os.environ, QU_FAULT=str(count), QU_FAULT_CALL="fsync")
    r2 = subprocess.run([faulty, *cmd[1:], at + "/whole"], stderr=subprocess.PIPE, env=env)
    ok = r2.returncode == 0 and contents() == BODY and b"the disk failed" in r2.stderr
    check("the folder can't be written to the disk: said", ok, r2)
    os.unlink("out")
    with open("out.part", "wb") as f:
        f.write(BODY)
    os.chmod("out.part", 0o600)
    r = run("--resume", at + "/whole")
    check("and is taken by the next run", r.returncode == 0 and contents() == BODY, r)


def options():
    s = serve("fine", ssl.TLSVersion.TLSv1_3)
    at = "localhost:%d" % s.server_port
    url, ca_file = "https://%s/x" % at, ("--ca-file", "good.pem")
    out = ("--out", "opt", "--max", "100000")

    def run(want, *a, said=b""):
        r = subprocess.run([prog, *a], capture_output=True)
        got, left = contents("opt"), os.path.exists("opt.part")
        ok = r.returncode == want and got == (None if want else BODY) and not left
        check("%s: %d" % (" ".join(a)[:150], want), ok and said in r.stderr, r)
        if got:
            os.unlink("opt")

    any_, usage = ("--any-address",), b"usage: "
    other = serve("fine", ssl.TLSVersion.TLSv1_3)  # on another port
    to_other = "https://%s/to/localhost:%d/" % (at, other.server_port)
    run(0, *out, *any_, *ca_file, "--time", "20", "--idle", "9", "-4", url)
    run(0, *out, *any_, *ca_file, to_other)
    run(2, *out, *ca_file, url, said=b"not a public address")  # this machine; any port
    run(1, *out, *any_, *ca_file, "--any-port", url, said=usage)  # there was one until 0.1.1
    if has_ipv6():
        six = serve("six", ssl.TLSVersion.TLSv1_3, six=True)
        url6 = "https://[::1]:%d/" % six.server_port
        run(0, *out, *any_, *ca_file, "-6", url6)
        run(2, *out, *any_, *ca_file, "-4", url6)
    run(1, said=usage)
    run(1, *out, said=usage)
    run(1, "--max", "9", url, said=usage)
    run(1, "--out", "opt", url, said=usage)
    run(1, "--out", "", "--max", "9", url, said=usage)
    run(1, *out, "--rot13", url, said=usage)
    twice_ = b"an option twice"  # (the last one would win, and nobody would know)
    for more in (
        (*out, *out[-2:]),
        (*out[:2], *out[:2]),
        ("--time", "9", "--time", "9"),
        ("--idle", "9", "--idle", "8"),
    ):
        run(1, *out[-2:], *more, url, said=twice_)
    for more in ("-4", "-6"), ("-6", "-6"), ("--ca-file", "a", "--ca-file", "b"):
        run(1, *out, *more, url, said=twice_)
    run(1, *out, "--allow-local", url, "https://" + at + "/a b", said=usage)
    run(1, *out, "http://localhost/", said=usage)
    for opt in ("--max", "--time", "--idle"):
        for v in ("0", "", "-1", "1x", "x", "99999999999999999999", str(1 << 63)):
            run(1, *out, opt, v, url, said=usage)
        run(1, *out, opt, said=usage)
    for opt in ("--out", "--ca-file"):
        run(1, *out, opt, said=usage)
    run(
        1,
        "--out",
        "d/" * 3000 + "opt",
        "--max",
        "9",
        "--allow-local",
        *ca_file,
        url,
        said=b"too long",
    )
    run(
        8,
        "--out",
        "nowhere/opt",
        "--max",
        "9",
        "--allow-local",
        *ca_file,
        url,
        said=b"cannot write",
    )
    ok = (*out, "--allow-local", *ca_file)
    run(0, *ok, "https://" + ("%s/to/" % at) * 8 + at + "/")
    run(4, *ok, "https://" + ("%s/to/" % at) * 9 + at + "/", said=b"too many redirects")
    run(5, *ok, "https://%s/gone" % at)
    run(0, *ok, "https://%s/gone" % at, url)
    with open(
        "opt.part", "wb"
    ) as f:  # that much is there, and the server has no more to send, ever
        f.write(BODY[:500])
    os.chmod("opt.part", 0o600)
    r = subprocess.run([prog, *ok, "--resume", "https://%s/never" % at], capture_output=True)
    stays = contents("opt") is None and contents("opt.part") == BODY[:500]
    check("416 for ever", r.returncode == 4 and stays and b"answer 416" in r.stderr, r)
    # more is there than may be
    with open("opt.part", "wb") as f:
        f.write(b"x" * 100001)
    os.chmod("opt.part", 0o600)
    run(0, *ok, "--resume", url)


def large():
    at = "https://localhost:%d" % serve("fine", ssl.TLSVersion.TLSv1_3, Large).server_port
    small = "https://localhost:%d/whole" % serve("fine", ssl.TLSVersion.TLSv1_3, Mirror).server_port

    def run(part, most, *a, by=()):
        for f in ("out", "out.part"):
            if os.path.lexists(f):
                os.unlink(f)
        if part:
            os.close(os.open("out.part", os.O_CREAT | os.O_WRONLY, 0o600))
            os.truncate("out.part", part)  # a hole: no room on the disk
        cmd = [prog, "--out", "out", "--max", str(most), "--time", "20", "--resume"]
        cmd += ["--allow-local", "--ca-file", "good.pem", *a]
        return subprocess.run([*by, *cmd], stderr=subprocess.PIPE)

    def end(f="out"):
        if not os.path.exists(f):
            return None
        with open(f, "rb") as g:
            g.seek(max(os.path.getsize(f) - 1001, 0))
            return os.path.getsize(f), g.read()

    whole = (LARGE, b"\0" + b"z" * 1000)
    r = run(LARGE - 1000, LARGE, at + "/")
    check("the end of a large file", r.returncode == 0 and end() == whole, r)
    r = run(LARGE - 1000, LARGE, at + "/cut", at + "/")
    check("the same after a mirror that breaks off", r.returncode == 0 and end() == whole, r)
    r = run(LARGE, LARGE, at + "/")
    check("a large file that was whole", r.returncode == 0 and end()[0] == LARGE, r)
    for most in (LARGE - 1, LARGE % (1 << 32)):
        r = run(0, most, at + "/")
        check("a large file, --max %d" % most, r.returncode == 6 and end("out.part") is None, r)

    # As a full disk: the shell's limit for files
    limit = """import os, resource, signal, sys
signal.signal(signal.SIGXFSZ, signal.SIG_DFL)  # Python ignores it, and that would be passed on
resource.setrlimit(resource.RLIMIT_FSIZE, (400, 400))
os.environ["LLVM_PROFILE_FILE"] = "/dev/null"  # (make coverage couldn't write either)
os.execv(sys.argv[1], sys.argv[1:])"""

    r = run(0, 100000, small, by=(sys.executable, "-c", limit))
    check(
        "no room for the file",
        r.returncode == 8 and b"after 400 bytes: " in r.stderr and end("out.part") is None,
        r,
    )

    # A server may change its key on the way, and mbedTLS 3.6 can't follow: --resume goes on
    os.unlink("out") if os.path.exists("out") else None
    for _ in range(10):  # (somebody else may take the free port first)
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = str(free.getsockname()[1])
        server = subprocess.Popen(
            [OPENSSL, "s_server", "-tls1_3", "-accept", port, "-cert", "fine.pem"]
            + ["-key", "fine.key"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            bufsize=0,
        )
        line = b"-"
        while line and line.strip() != b"ACCEPT":
            line = server.stdout.readline()
        if line:
            break
        server.communicate()
    else:
        sys.exit("openssl s_server doesn't start")
    try:
        server.stdin.write(b"HTTP/1.1 200 OK\nContent-Length: %d\n\n" % len(BODY) + BODY[:500])
        cmd = [prog, "--out", "out", "--max", "100000", "--time", "20"]
        cmd += ["--allow-local", "--ca-file", "good.pem"]
        first = subprocess.Popen([*cmd, "https://localhost:%s/" % port], stderr=subprocess.PIPE)
        until = time.monotonic() + 15
        while contents("out.part") != BODY[:500] and time.monotonic() < until:
            time.sleep(0.02)
        server.stdin.write(b"k\n")  # s_server's command for a new key
        said = first.communicate()[1]
    finally:
        server.kill()
        server.communicate()
    kept = contents("out.part")
    check("a new key on the way: cut off", first.returncode == 9 and kept == BODY[:500], said)
    r = subprocess.run([*cmd, "--resume", small], stderr=subprocess.PIPE)
    check("and gone on from there", r.returncode == 0 and contents() == BODY, r)


def update():
    """qu_fetch_release: from the signature on the server to the checked archive"""
    env = dict(
        os.environ,
        QU_PASSPHRASE="a long pass phrase, for tests",
        ASAN_OPTIONS="detect_leaks=0:exitcode=99",
    )

    def do(*a):
        subprocess.run([tool, *a], env=env, check=True, stdout=subprocess.DEVNULL)

    archive = os.urandom(70000)
    with open("app", "wb") as f:
        f.write(archive)
    for k in "ours", "other":
        do("newkey", k)
        do("keys", k + ".keys", k + ".pub")
    with open("huge", "wb") as f:
        f.write(bytes((1 << 20) + 1))
    for f in "app", "huge":
        do("sign", "--key", "ours.key", "--release", "app", "1.1", "any", f)
    sig = contents("app.sig")
    s = serve("fine", ssl.TLSVersion.TLSv1_3, Store)
    changed = bytes([archive[0] ^ 1]) + archive[1:]
    good = {"/app.sig": sig, "/app": archive}
    huge = {"/app.sig": contents("huge.sig")}
    names = ("new", "new.part", "new.sig", "new.sig.part", "new.lock")

    def run(
        what,
        want,
        asked,
        files,
        *urls,
        version="1.1",
        keys="ours",
        part=None,
        how=None,
        resume=None,
    ):
        for f in names:
            if os.path.exists(f):
                os.unlink(f)
        if part is not None:
            with open("new.part", "wb") as f:
                f.write(part)
        Store.files, Store.asked, Store.cut, Store.hold, Store.always = files, [], {}, {}, {}
        at = "https://localhost:%d" % s.server_port
        r = subprocess.run(
            [release + ("-fault" if how else ""), "good.pem", keys + ".keys", version]
            + [
                str(int(part is not None) if resume is None else resume),
                *((at + u) for u in urls or ("/app",)),
            ],
            capture_output=True,
            env=dict(os.environ, **(how or {})),
        )
        # handed out is the right file or nothing, and nothing wrong is left lying there
        left = {f: contents(f) for f in names if os.path.exists(f)}
        if how and how.get("QU_FAULT_CALL") in ("flock", "fstat", "stat", "unlink"):
            left.pop("new.lock", None)  # (empty, and in nobody's way)
        ok = r.stdout == (b"" if r.returncode else archive)
        if r.returncode:
            ok = (
                ok and not {"new.sig", "new.lock"} & {*left} and left.get("new", archive) == archive
            )
        else:
            ok = ok and left == {"new": archive, "new.sig": files.get("/app.sig", sig)}
        if asked is not None:
            ok = ok and Store.asked == asked
        check("an update: " + what, ok and want in (None, r.returncode), (r, Store.asked, [*left]))
        return r

    both = ["/app.sig", "/app"]
    run("a good one", 0, both, good)
    run("a changed archive", 101, both, dict(good, **{"/app": changed}))
    run("one that is cut", 101, both, dict(good, **{"/app": archive[:-1]}))
    run("one that is too long", 6, both, dict(good, **{"/app": archive + b"x"}))
    run("no archive", 5, both, {"/app.sig": sig})
    # nothing of the archive is asked for before the signature is good
    run("no signature", 5, both[:1], {"/app": archive})
    run("a signature too large", 6, both[:1], dict(good, **{"/app.sig": sig + bytes(70000)}))
    run("a damaged one", 101, both[:1], dict(good, **{"/app.sig": sig[:-1]}))
    run("larger than we allow", 6, both[:1], huge)
    run("another version", 104, both[:1], good, version="1.2")
    run("another key", 102, both[:1], good, keys="other")
    run("no name of a file", 1, [], good, "/")
    run("only a query", 1, [], good, "/?a/b")
    query = {"/app.sig?t=/1": sig, "/app?t=/1": archive}
    run("an address with a query", 0, ["/app.sig?t=/1", "/app?t=/1"], query, "/app?t=/1")
    run("gone on from its start", 0, ["/app.sig", "/app+500"], good, part=archive[:500])
    run("from a wrong start", 0, ["/app.sig", "/app+500", "/app"], good, part=bytes(500))
    wrong = bytes([archive[0] ^ 2])  # (not the right one by chance)
    run("wrong with and without its start", 101, None, dict(good, **{"/app": changed}), part=wrong)
    r = subprocess.run([release, "good.pem", "ours.keys", "1.1", "0", "localhost/app"])
    check("an update: no address at all", r.returncode == 1 and not os.path.exists("new.lock"), r)
    # nothing came: what an earlier run left isn't ours to delete
    for what, want, files, url in (
        ("no such address", 1, good, "/"),
        ("nothing there", 5, {}, "/app"),
    ):
        run(what + ", for a start", want, None, files, url)
        for f in "new", "new.sig":
            with open(f, "wb") as old:
                old.write(b"of an earlier run")
        Store.files = files
        cmd = [
            release,
            "good.pem",
            "ours.keys",
            "1.1",
            "0",
            "https://localhost:%d%s" % (s.server_port, url),
        ]
        r = subprocess.run(cmd, capture_output=True)
        old = contents("new"), contents("new.sig")
        check(
            what + ": the old pair stays",
            r.returncode == want and old == (b"of an earlier run",) * 2,
            r,
        )
    # a second one for the same file, while the first is at it: gives up and touches nothing
    Store.files, Store.asked, Store.hold = good, [], {"/app": 500}
    Store.held.clear()
    for f in names:
        if os.path.exists(f):
            os.unlink(f)
    cmd = [release, "good.pem", "ours.keys", "1.1", "0", "https://localhost:%d/app" % s.server_port]
    quiet = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
    first = subprocess.Popen(cmd, umask=0o777, **quiet)  # (its lock stays, and must be of use)
    held = Store.held.wait(10)
    r = subprocess.run(cmd, capture_output=True)
    ok = held and r.returncode == 8 and Store.asked == both and contents("new.sig") == sig
    check("an update: a second one meanwhile", ok, (held, r, Store.asked, contents("new.sig")))
    first.kill()
    first.wait()
    Store.asked = []
    r = subprocess.run(cmd, capture_output=True)
    ok = r.returncode == 0 and r.stdout == archive and not os.path.exists("new.lock")
    check("an update: and once the first was killed", ok, r)
    for f in names:
        if os.path.exists(f):
            os.unlink(f)
    r = subprocess.run(cmd, capture_output=True, umask=0o777)
    ok = r.returncode == 0 and r.stdout == archive and os.stat("new").st_mode & 0o777 == 0o600
    check("an update: with a umask that takes everything", ok, r)
    # one left by a run that was killed before it could undo such a umask
    os.close(os.open("new.lock", os.O_CREAT | os.O_WRONLY, 0o600))
    os.chmod("new.lock", 0)
    who, mine = {}, cmd
    if not os.geteuid():  # (root can open it all the same)
        who = {"user": 65534, "group": 65534, "extra_groups": []}
        mine = [shutil.copy(release, os.path.abspath("release")), *cmd[1:]]
        for f in ".", "new.lock":
            os.chown(f, 65534, 65534)
        for f in "release", "good.pem", "ours.keys":  # (whatever root's folders and umask are)
            os.chmod(f, 0o755)
    r = subprocess.run(mine, capture_output=True, **who)
    if who:
        os.chown(".", 0, 0)
    ok = r.returncode == 0 and r.stdout == archive and not os.path.exists("new.lock")
    check("an update: a lock nobody can open", ok, r)
    if os.path.exists("new.lock"):
        os.unlink("new.lock")
    # a lock that is another file's second name: that file stays as it is
    with open("another", "w") as f:
        f.write("another")
    os.chmod("another", 0o644)
    os.link("another", "new.lock")
    r = subprocess.run(cmd, capture_output=True)
    with open("another") as f:
        ok = f.read() == "another" and os.stat("another").st_mode & 0o777 == 0o644
    check(
        "an update: its lock is another file", ok and r.returncode == 0 and r.stdout == archive, r
    )
    os.unlink("another")
    # the same, killed at the name lookup: its child, who lives on for a while, may not keep the lock
    first = subprocess.Popen([release + "-stuck", *cmd[1:]], stderr=subprocess.DEVNULL)
    until = time.monotonic() + 10
    while not os.path.exists("looking") and time.monotonic() < until:
        time.sleep(0.02)
    first.kill()
    first.wait()
    r = subprocess.run(cmd, capture_output=True)
    ok = os.path.exists("looking") and r.returncode == 0 and r.stdout == archive
    check("an update: killed at the name lookup", ok, r)
    # several addresses
    two = {"/b.sig": sig, "/b": archive}
    run("the second has it", 0, ["/a.sig", "/b.sig", "/a", "/b"], two, "/a", "/b")
    bad = dict(two, **{"/a.sig": sig[:-1], "/a": changed})
    run("the first has a wrong one", 0, ["/a.sig", "/b.sig", "/a", "/b"], bad, "/a", "/b")
    # a signature without a kind that is required can't be checked, and mustn't keep the next one out
    at = sig.index(b"QUS1")
    n = 14 + int.from_bytes(
        sig[at + 18 : at + 22], "big"
    )  # ML-DSA's part; SLH-DSA's comes after it
    part = sig[at + 8 : at + 8 + n]
    if os.environ.get("QU_REQUIRE") == "ml-dsa-87":
        part = sig[at + 8 + n :]
    half = sig[:at] + b"QUS1" + (8 + len(part)).to_bytes(4, "big") + part
    run("half a signature", 103, both[:1], dict(good, **{"/app.sig": half}))
    lacking = dict(two, **{"/a.sig": half})
    run("the first has half a one", 0, ["/a.sig", "/b.sig", "/a", "/b"], lacking, "/a", "/b")
    # whatever is wrong with the first one's signature, the second one is asked
    asked = ["/a.sig", "/b.sig", "/a", "/b"]
    for f, *how in (
        ("by.another", "--key", "other.key", "1.1"),
        ("of.another", "--key", "ours.key", "1.2"),
    ):
        shutil.copy("app", f)
        do("sign", *how[:2], "--release", "app", how[2], "any", f)
        run(
            "the first is signed " + f,
            0,
            asked,
            dict(two, **{"/a.sig": contents(f + ".sig")}),
            "/a",
            "/b",
        )
    run("the first is too large", 0, asked, dict(two, **{"/a.sig": huge["/app.sig"]}), "/a", "/b")
    strange = {"/a.sig": contents("by.another.sig"), "/b.sig": sig[:-1]}
    run("neither is good: the worse answer", 102, asked[:2], strange, "/a", "/b")
    run("and the other way round", 102, asked[1::-1], strange, "/b", "/a")
    run(
        "resume is yes or no",
        101,
        ["/app.sig", "/app", "/app"],
        dict(good, **{"/app": changed}),
        resume=9,
    )
    run(
        "also below 0",
        101,
        ["/app.sig", "/app", "/app"],
        dict(good, **{"/app": changed}),
        resume=-1,
    )
    halves = {"/a.sig": sig, "/b": archive}
    run("one has the signature", 0, ["/a.sig", "/a", "/b"], halves, "/a", "/b")
    run("wrong and gone", 101, None, {"/a.sig": sig, "/a": changed}, "/a", "/b")
    # each call of the library's own part fails once
    calls = run("counted", 0, None, good, how={"QU_FAULT": "-1"}).stderr.decode()
    calls = [c.split("]")[0] for c in calls.split("[calls: ")[1:]]
    seen, fine = 0, ("close", "fclose", "unlink", "fchmod", "stat")  # (fine: it goes well without)
    for call in sorted(set(calls)):
        for i in range(calls.count(call)):
            how = {"QU_FAULT": str(i + 1), "QU_FAULT_CALL": call}
            what = "%s number %d fails" % (call, i + 1)
            r = run(what, 0 if call in fine else None, None, good, how=how)
            check(what + ": it did", b"[fault: " in r.stderr, r)
            check(what + ": not good", call in fine or r.returncode in (8, 103), r)
            seen += 1
    for call in sorted(set(calls)):
        for how, many in ("error", 2), ("error", 10**9), ("access", 10**9), ("eintr", 30):
            env = dict(QU_FAULT="1", QU_FAULT_CALL=call, QU_FAULT_AS=how, QU_FAULT_FOR=str(many))
            run("%s fails %d times (%s)" % (call, many, how), None, None, good, how=env)
    one = {"QU_FAULT": "1", "QU_FAULT_CALL": "open", "QU_FAULT_AS": "eintr"}
    run("a signal at the lock", 0, None, good, how=one)
    r = run("one signal after another", 8, [], good, how=dict(one, QU_FAULT_FOR="30"))
    check("and that is said", b"can't be locked" in r.stderr, r)
    run("its lock isn't for us", 8, [], good, how=dict(one, QU_FAULT_AS="access"))
    check(
        "the calls that can fail",
        seen >= 10 and {"fopen", "fread", "fseek", "malloc", "open", "flock", "fstat"} <= {*calls},
        calls,
    )


class Store(http.server.BaseHTTPRequestHandler):
    """files, ranges too. cut: of this path only so many bytes, once. hold: the same, and then nothing"""

    files, asked, cut, hold, always = {}, [], {}, {}, {}  # (always: as cut, each time)
    held = threading.Event()

    def do_GET(self):
        body = self.files.get(self.path)  # (with its query, if there is one)
        m = re.match(r"bytes=(\d+)-", self.headers.get("Range", ""))
        k = int(m[1]) if m else 0
        self.asked.append(self.path + ("+%d" % k if k else ""))
        if body is None or k >= len(body):
            self.send_response(404 if body is None else 416)
            if body is not None:
                self.send_header("Content-Range", "bytes */%d" % len(body))
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(206 if k else 200)
        if k:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (k, len(body) - 1, len(body)))
        self.send_header("Content-Length", str(len(body) - k))
        self.end_headers()
        if self.path in self.hold:
            self.wfile.write(body[k : self.hold.pop(self.path)])
            self.held.set()
            time.sleep(15)
        else:
            self.wfile.write(body[k : self.cut.pop(self.path, self.always.get(self.path))])

    def log_message(self, *a):
        pass


def update_sequences(updater):
    """A program that updates itself (updater.c) over several releases. Whatever happens, the installed
    one is the old or the new one, whole, and the next try gets there."""
    env = dict(os.environ, QU_PASSPHRASE="a long pass phrase, for tests")
    env["ASAN_OPTIONS"] = "detect_leaks=0:exitcode=99"
    name = os.path.basename(updater) + ": "

    def do(*a):
        subprocess.run([tool, *a], env=env, check=True, stdout=subprocess.DEVNULL)

    for k in "ABCD":
        if not os.path.exists(k + ".key"):
            do("newkey", k)

    def release(version, trusts, by, product="app", platform="any", inside=None, keys=None):
        """The program and its .sig"""
        do("keys", "t.keys", *(k + ".pub" for k in trusts))
        program = (keys or contents("t.keys")).ljust(16384, b"\0") + (
            inside or version
        ).encode().ljust(32, b"\0")
        program += os.urandom(100000)
        with open("made", "wb") as f:
            f.write(program)
        if os.path.exists("made.sig"):
            os.unlink("made.sig")
        keys = [a for k in by for a in ("--key", k + ".key")]
        do("sign", *keys, "--release", product, version, platform, "made")
        return program, contents("made.sig")

    if not os.path.exists("half.key"):
        do("newkey", "half", "--only", "slh-dsa-sha2-128s")
        do("keys", "half.keys", "half.pub")
    s = serve("fine", ssl.TLSVersion.TLSv1_3, Store)
    at = "https://localhost:%d/" % s.server_port
    ca_file = os.path.abspath("good.pem")

    def install(program):
        shutil.rmtree("home", ignore_errors=True)
        os.mkdir("home", 0o700)
        with open("home/app", "wb") as f:
            f.write(program)

    def serve_files(**paths):  # a=(program, signature): /a and /a.sig
        Store.files = {"/" + p: r[0] for p, r in paths.items()}
        Store.files.update({"/" + p + ".sig": r[1] for p, r in paths.items()})
        Store.asked, Store.cut, Store.hold, Store.always = [], {}, {}, {}

    def go(version, *paths, stop=0, by=(), program=updater, **more):
        r = subprocess.run(
            [*by, program, "home", ca_file, version, *(at + p for p in paths)],
            env=dict(os.environ, QU_STOP=str(stop), **more),
            capture_output=True,
        )
        return r.returncode, r.stderr.decode()

    def expect(what, got, want, program, asked=None, left=()):
        ok = (
            got[0] == want
            and contents("home/app") == program
            and sorted(os.listdir("home")) == sorted(("app", *left))
        )
        if asked is not None:
            ok = ok and Store.asked == asked
        check(name + what, ok, (got, Store.asked, os.listdir("home")))

    one = release("1.9", "AB", "A")
    two = release("1.10", "BC", "B")
    three = release("2.0", "CD", "C")
    both = release("2.0", "CD", "CB")
    evil = os.urandom(len(two[0]))

    # broken off, and gone on from there
    install(one[0])
    serve_files(a=two)
    Store.cut["/a"] = 50000
    expect("the archive is cut off", go("1.10", "a"), 59, one[0], left=("new.part", "new.sig"))
    Store.asked = []
    expect("the next run goes on", go("1.10", "a"), 0, two[0], ["/a.sig", "/a+50000"])
    install(one[0])
    serve_files(a=(evil, two[1]))
    Store.cut["/a"] = 50000
    expect("a bad mirror's start", go("1.10", "a"), 59, one[0], left=("new.part", "new.sig"))
    serve_files(a=two)
    expect("doesn't fit: fetched afresh", go("1.10", "a"), 0, two[0], ["/a.sig", "/a+50000", "/a"])

    # asked about the installed one in between: what there is of the next one stays
    install(one[0])
    serve_files(a=two)
    Store.cut["/a"] = 50000
    go("1.10", "a")
    expect("the installed one again", go("1.9", "a"), 3, one[0], left=("new.part",))
    Store.asked = []
    expect("and on with the next", go("1.10", "a"), 0, two[0], ["/a.sig", "/a+50000"])

    # a second mirror
    install(one[0])
    serve_files(a=two, b=two)
    Store.cut["/a"] = 50000
    expect("a mirror breaks off", go("1.10", "a", "b"), 0, two[0], ["/a.sig", "/a", "/b+50000"])
    install(one[0])
    serve_files(a=two, b=(evil, two[1]))
    Store.cut["/a"] = 50000
    asked = ["/a.sig", "/a", "/b+50000", "/a"]
    expect("the second has another file", go("1.10", "a", "b"), 0, two[0], asked)
    install(one[0])
    serve_files(a=(evil, two[1]), b=two)
    expect("the first always does", go("1.10", "a", "b"), 0, two[0], ["/a.sig", "/a", "/b"])
    install(one[0])
    serve_files(a=(evil, two[1]), b=two)
    Store.always["/a"] = 50000
    asked = ["/a.sig", "/a", "/b+50000", "/a", "/b"]
    expect("... and always breaks off", go("1.10", "a", "b"), 0, two[0], asked)
    for what, bad in ("damaged", two[1][:-1]), ("of another release", one[1]):
        install(one[0])
        serve_files(a=(evil, bad), b=two)
        expect(
            "the first one's signature is " + what,
            go("1.10", "a", "b"),
            0,
            two[0],
            ["/a.sig", "/b.sig", "/a", "/b"],
        )
    install(one[0])
    serve_files(a=(evil, one[1]), b=(evil, two[1][:-1]))
    got = go("1.10", "a", "b")
    expect("none of them is good", got, 34, one[0], ["/a.sig", "/b.sig"], left=("new.sig",))
    install(one[0])
    serve_files(b=two)
    expect(
        "the first has nothing", go("1.10", "a", "b"), 0, two[0], ["/a.sig", "/b.sig", "/a", "/b"]
    )
    install(one[0])
    Store.files, Store.asked = {"/a?t=1/x": two[0], "/a.sig?t=1/x": two[1]}, []
    expect("a query", go("1.10", "a?t=1/x"), 0, two[0], ["/a.sig?t=1/x", "/a?t=1/x"])
    for bare in (
        at,
        at + "?t=1",
        at[:-1],
        at[:-1] + "?t=1/x",
        at + "a/",
        at + "a/?t=1",
    ):  # no name to put ".sig" behind
        install(one[0])
        Store.asked = []
        r = subprocess.run([updater, "home", ca_file, "1.10", bare], capture_output=True)
        expect("no name: " + bare[len(at) - 1 :], (r.returncode, r.stderr), 11, one[0], [])
    install(one[0])
    expect("one that is too long", go("1.10", "a" * 990), 11, one[0])
    versions = (
        "2.0 1.9, 1.10 1.9, 1.0 1, 01.2 1.1, 4294967296 1, 18446744073709551617 2",
        "2.beta 1.9, 2. 1.9, .2 1.9, 1..8 1, 2.0 1.x, 1 1.0, 1 1, 1.9 1.10, 1 4294967296, 2 -1, 2- 1, x 1",
    )
    for want, pairs in enumerate(versions):
        for pair in pairs.split(", "):
            r = subprocess.run([updater, "above", *pair.split()])
            check(name + "is it newer: " + pair, r.returncode == want, r)

    # an installed one whose version is none is damaged, and not "new enough"; nothing is asked for
    serve_files(a=two)
    for bad in b"1.x", b"1..9", b"", b"1.", b"9" * 32:
        damaged = one[0][:16384] + bad.ljust(32, b"\0") + one[0][16416:]
        install(damaged)
        expect("installed is version %r" % bad, go("2.0", "a"), 4, damaged, [])
    install(one[0][:16415])
    expect("the installed one is cut off", go("2.0", "a"), 4, one[0][:16415], [])
    install(one[0])
    for bad in "2.x", "", "2..0", "2" * 32, "2" * 129:
        expect("asked for version '%s'" % bad, go(bad, "a"), 2, one[0], [])

    longest = release("2" * 31, "BC", "B")
    serve_files(a=longest)
    expect("the longest version there can be", go("2" * 31, "a"), 0, longest[0])

    # nothing that fails touches the installed one, and it can still be updated
    other = {
        "another product": (release("1.10", "BC", "B", product="other"), 34),
        "another platform": (release("1.10", "BC", "B", platform="mars"), 34),
        "an old release under the new name": (one, 34),
        "by a key nobody trusts": (release("1.10", "BC", "D"), 32),
        "a damaged signature": ((two[0], two[1][:-1]), 31),
    }
    for what, (bad, want) in other.items():
        install(one[0])
        serve_files(a=bad)
        expect(what, go("1.10", "a"), want, one[0], ["/a.sig"], left=("new.sig",))
        serve_files(a=two)
        expect(what + ", then the right one", go("1.10", "a"), 0, two[0])
    install(one[0])
    serve_files(a=(evil, two[1]))
    expect(
        "another archive", go("1.10", "a"), 70, one[0], ["/a.sig", "/a", "/a"], left=("new.sig",)
    )
    for what, keys in (
        ("none", b"\0" * 16384),
        ("damaged", None),
        ("half a key", contents("half.keys")),
    ):
        bad = release("1.10", "BC", "B", keys=keys or one[0][:6] + b"x" + one[0][7:16384])
        serve_files(a=bad)
        expect("signed, and its trusted keys are " + what, go("1.10", "a"), 72, one[0])
    serve_files(a=release("1.10", "BC", "B", inside="1.8"))
    expect("signed as 1.10, and 1.8 inside", go("1.10", "a"), 71, one[0])
    Store.files = {}
    Store.asked = []
    expect("nothing there", go("1.10", "a"), 15, one[0], ["/a.sig"])
    serve_files(a=two)
    limit = """import os, resource, sys
resource.setrlimit(resource.RLIMIT_FSIZE, (30000, 30000))
os.environ["LLVM_PROFILE_FILE"] = "/dev/null"
os.execv(sys.argv[1], sys.argv[1:])"""
    got = go("1.10", "a", by=(sys.executable, "-c", limit))
    expect("no room, in a program that has the library in it", got, 58, one[0], left=("new.sig",))
    expect("and then there is", go("1.10", "a"), 0, two[0])
    # its own calls fail, one by one
    for call, want in {
        "malloc": [90, 90, 90],  # the program, the signature, the archive
        "fopen": [90, 90, 90, 80],  # ... and the new program
        "fread": [90, 90, 90],
        "fwrite": [80],
        "fflush": [80],
        "fsync": [80],
        "fclose": [0, 0, 0, 80],
        "rename": [80],
    }.items():
        for i, code in enumerate(want):
            install(one[0])
            serve_files(a=two)
            how = {"QU_FAULT": str(i + 1), "QU_FAULT_CALL": call}
            got = go("1.10", "a", program=updater + "-fault", **how)
            left = [(), ("new.sig",), ("new", "new.sig")][i] if code == 90 else ()
            asked = [["/a.sig", "/a"], [], ["/a.sig"]][(i + 1) % 3 if code == 90 else 0]
            what = "%s number %d fails" % (call, i + 1)
            expect(what, got, code, one[0] if code else two[0], asked, left)
            check(name + "... it did", "[fault: %s " % call in got[1])
            if code:
                expect("... and then it works", go("1.10", "a"), 0, two[0])
    for version in "1.9", "1.10", "1.2", "1":
        serve_files(a=one)
        expect("%s after 1.10: not asked for" % version, go(version, "a"), 3, two[0], [])

    # stopped anywhere
    for stop in range(1, 7):
        install(one[0])
        serve_files(a=two)
        code, said = go("1.10", "a", stop=stop)
        app = contents("home/app")
        check(
            name + "stopped at step %d" % stop,
            code == -9 and app == (two if stop == 6 else one)[0],
            (code, said),
        )
        if stop == 6:  # installed already
            for f in "new.sig.part", "staged":
                with open("home/" + f, "wb") as other:
                    other.write(b"left")
            expect("the same one again: tidied up", go("1.10", "a"), 3, two[0])
            install(one[0])
            serve_files(a=two)
            go("1.10", "a", stop=stop)
        serve_files(a=three if stop == 6 else two)  # (or the one after it)
        expect(
            "and started again",
            go("2.0" if stop == 6 else "1.10", "a"),
            0,
            (three if stop == 6 else two)[0],
        )
    install(one[0])
    serve_files(a=two)
    Store.hold["/a"] = 50000
    Store.held.clear()
    p = subprocess.Popen([updater, "home", ca_file, "1.10", at + "a"], stderr=subprocess.DEVNULL)
    held = Store.held.wait(15)
    until = time.monotonic() + 10
    while len(contents("home/new.part") or b"") < 50000 and time.monotonic() < until:
        time.sleep(0.02)
    p.kill()
    ok = p.wait() == -9 and held and contents("home/new.part") == two[0][:50000]
    check(name + "killed in the middle", ok and contents("home/app") == one[0], (p, held))
    Store.asked = []
    expect("and gone on", go("1.10", "a"), 0, two[0], ["/a.sig", "/a+50000"])

    # the keys move on with the releases
    serve_files(a=three)
    expect("the next key, one release later", go("2.0", "a"), 0, three[0])
    install(one[0])
    expect("a release was missed: unknown key", go("2.0", "a"), 32, one[0], left=("new.sig",))
    serve_files(a=two, b=three)
    got = go("1.10", "a")[0], go("2.0", "b")[0]
    check(name + "one after the other", got == (0, 0) and contents("home/app") == three[0], got)
    install(one[0])
    serve_files(a=both)
    expect(
        "signed with an old key too: no release is needed in between", go("2.0", "a"), 0, both[0]
    )


WAYS = {  # is there a .part, may anybody write to it, the addresses
    "new": (0, 0, ["whole"]),
    "--resume": (1, 0, ["whole"]),
    "--resume, open to all": (1, 1, ["whole"]),
    "--resume, no ranges": (1, 0, ["plain"]),
    "--resume, another range": (1, 0, ["odd"]),
    "a second mirror": (0, 0, ["cut", "whole"]),
}


def faults():
    """Each system call fails once, one run for each. Success is only said of the whole file, and
    what is left after a failure is one that --resume can finish."""
    s = serve("fine", ssl.TLSVersion.TLSv1_3, Mirror)
    at = "https://localhost:%d/" % s.server_port
    ca_file = os.path.abspath("good.pem")

    def attempt(job, count=False):
        way, how, call, n = job
        resume, open_to_all, urls = WAYS[way]
        urls = [at + u for u in urls]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "out")
            cmd = [
                "--out",
                p,
                "--max",
                "100000",
                "--time",
                "20",
                "--allow-local",
                "--ca-file",
                ca_file,
            ]
            begun = b"evil" if open_to_all else BODY[:500]
            if resume:
                with open(p + ".part", "wb") as f:
                    f.write(begun)
                os.chmod(p + ".part", 0o666 if open_to_all else 0o644)
                cmd.append("--resume")
            env = dict(os.environ, QU_FAULT=str(n), QU_FAULT_AS=how, QU_FAULT_CALL=call)
            r = subprocess.run([faulty, *cmd, *urls], capture_output=True, env=env, timeout=60)
            if count:  # nothing fails here
                if r.returncode or contents(p) != BODY:
                    sys.exit("can't begin: %s" % r)
                return [c.split("]")[0] for c in r.stderr.decode().split("[calls: ")[1:]]
            part, whole, wrong = contents(p + ".part"), contents(p), []
            fault = re.search(rb"\[fault: ([\w:]+)", r.stderr)
            fault = fault and fault[1].decode()
            if r.returncode == 0 and (whole != BODY or part is not None):
                wrong.append("said it was done, and it isn't")
            if whole is not None and os.stat(p).st_mode & 0o77:
                wrong.append("a file that others can read")
            if r.returncode and whole is not None:
                wrong.append("exit %d with a file" % r.returncode)
            if not 0 <= r.returncode < 10:
                wrong.append("exit %d" % r.returncode)
            told = b"cut off" in r.stderr and b"[fault: clock" in r.stderr  # (no time for the next)
            after = re.sub(rb".*\[fault: [^\n]*\n", b"", r.stderr, flags=re.S)
            if r.returncode and (r.stderr.count(b"\n") < 2 or fault and not after and not told):
                wrong.append("no word about it")
            cut = len(urls) > 1 and not (part or b"").strip(b"X")  # (nobody came to the second one)
            if part is not None and not BODY.startswith(part) and part != begun and not cut:
                wrong.append("a damaged .part")
            before = re.search(rb"\[fault: (open|fstat|lstat|flock) ", r.stderr)
            before = before and b" bytes\n" not in r.stderr  # (nothing was written yet)
            if resume and not open_to_all and before and r.returncode and part is None:
                wrong.append("what there was is gone")
            if r.returncode and how == "eintr":
                wrong.append("a signal ended it")
            if r.returncode:
                again = subprocess.run([prog, *cmd, *urls], capture_output=True, timeout=60)
                if again.returncode or contents(p) != BODY:
                    wrong.append("and it can't be tried again")
            return fault, "; ".join(wrong) and "%s: %s" % ("; ".join(wrong), r.stderr.decode())

    def in_a_row(job):
        way, how, n, row = job
        resume, open_to_all, urls = WAYS[way]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "out")
            cmd = [faulty, "--out", p, "--max", "100000", "--time", "20", "--allow-local"]
            cmd += ["--ca-file", ca_file] + ["--resume"] * resume
            if resume:
                with open(p + ".part", "wb") as f:
                    f.write(b"evil" if open_to_all else BODY[:500])
                os.chmod(p + ".part", 0o666 if open_to_all else 0o644)
            env = dict(
                os.environ,
                QU_FAULT=str(n),
                QU_FAULT_AS=how,
                QU_FAULT_FOR=str(row),
                QU_FAULT_CALL="",
            )
            r = subprocess.run(
                cmd + [at + u for u in urls], capture_output=True, env=env, timeout=60
            )
            good = r.returncode == 0
            if not 0 <= r.returncode < 10 or good != (contents(p) == BODY):
                return job, r
        return None

    calls = {way: attempt((way, "error", "", -1), True) for way in WAYS}
    with ThreadPoolExecutor(6) as pool:
        jobs = [
            (way, how, call, n)
            for way in WAYS
            for call in sorted(set(calls[way]))
            for n in range(1, calls[way].count(call) + 1)
            for how in ("error", "access", "gone", "eintr", "short")
            if how == "error" or not call.startswith("lib:")
            if how != "gone" or call in ("open", "stat", "lstat")
        ]
        done = list(zip(jobs, pool.map(attempt, jobs)))
    for (way, how, call, n), (_, wrong) in done:
        if wrong:
            check(
                "%s number %d fails (%s), %s" % (call, n, how, way),
                False,
                wrong,
            )
    # nearly every call there was did fail in one of the runs (the name lookup, a child, counts its
    # own from where we were, and their number varies a little)
    for way in WAYS:
        failed = [
            fault for (w, how, _, _), (fault, _) in done if (w, how) == (way, "error") and fault
        ]
        n, count = len(failed), len(calls[way])
        check("%d of %d system calls failed, %s" % (n, count, way), n >= 0.8 * count and count > 60)
        # a kind of call that never failed would be lost in that share
        missing = sorted(set(calls[way]) - set(failed))
        check("each kind of them did, %s" % way, not missing, missing)
    # a line that takes nothing any more: at the latest while the request is sent, its time runs out
    late = []
    for n in range(1, calls["new"].count("send") + 1):
        cmd = [faulty, "--out", "slow", "--max", "100000", "--idle", "1", "--allow-local"]
        env = dict(os.environ, QU_FAULT=str(n), QU_FAULT_AS="eintr", QU_FAULT_FOR=str(10**9))
        env["QU_FAULT_CALL"] = "send"
        r = subprocess.run(
            cmd + ["--ca-file", ca_file, at + "whole"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
            timeout=60,
        )
        late.append(r.returncode)
    check("nothing can be sent", late and set(late) <= {0, 7} and late[0] == 7, late)
    # from one of them on two, or many, fail: a disk or a network that is gone stays gone. Whatever is
    # said then, a wrong file is never called good, and it comes to an end
    many = [
        (way, how, n, row)
        for way in WAYS
        for n in range(1, len(calls[way]) + 1)
        for how, row in (("error", 2), ("error", 10**9), ("access", 10**9), ("eintr", 30))
    ]
    with ThreadPoolExecutor(6) as pool:
        bad = [w for w in pool.map(in_a_row, many) if w]
    check("%d times several failed in a row" % len(many), not bad, bad[:3])


def closed_streams():
    """Started without stdin, stdout or stderr, and nothing can be opened in their place"""
    for fd in "012":
        r = subprocess.run(
            ["sh", "-c", 'exec "$0" "$@" %s>&-' % fd, faulty, "--out", "none", "https://a.test/"],
            env=dict(os.environ, QU_FAULT="1", QU_FAULT_CALL="open"),
            capture_output=True,
            stdin=subprocess.DEVNULL,
        )
        told = fd == "2" or b"have to be open" in r.stderr
        check("without stream " + fd, r.returncode == 8 and told, r)


try:
    ca("good")
    ca("bad")
    past = ("-not_before", "20200101000000Z", "-not_after", "20210101000000Z")
    future = ("-not_before", "20600101000000Z", "-not_after", "20610101000000Z")
    if b"-not_after" not in subprocess.run([OPENSSL, "x509", "-help"], capture_output=True).stderr:
        past = future = None  # OpenSSL before 3.4 can't make these
    cert("fine", "good", "DNS:localhost,IP:127.0.0.1")
    cert("name", "good", "DNS:example.org,DNS:*.localhost")
    cert("address", "good", "DNS:localhost,IP:127.0.0.2")
    cert("unknown", "bad", "DNS:localhost,IP:127.0.0.1")
    cert("six", "good", "IP:::1")
    cert("not-six", "good", "DNS:localhost,DNS:::1,IP:::2,IP:127.0.0.1")
    cert("mail", "good", "DNS:localhost", extra="extendedKeyUsage=emailProtection\n")
    cert("leaf", "fine", "DNS:localhost")  # by a certificate that may sign none
    with open("leaf.pem", "a") as f:
        f.write(open("fine.pem").read())
    ca("only-names", extra="nameConstraints=permitted;DNS:example.org\n")
    ca("only-mail", extra="extendedKeyUsage=emailProtection\n")
    for kind in "only-names", "only-mail":
        cert("by-" + kind, kind, "DNS:localhost")
    for kind, extra in (
        ("between", ""),
        ("mailers", "extendedKeyUsage=emailProtection\n"),
        ("servers", "extendedKeyUsage=serverAuth\n"),
        ("names", "nameConstraints=permitted;DNS:example.org\n"),
    ):
        ca(kind + "-ca", "good", extra)
        cert(kind, kind + "-ca", "DNS:localhost")
        with open(kind + ".pem", "a") as f:
            f.write(open(kind + "-ca.pem").read())
    cert("no-alt", "good", None)
    if past:
        cert("past", "good", "DNS:localhost", past)
        cert("future", "good", "DNS:localhost", future)
    for tls in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        t = tls.name + ": "
        fine = serve("fine", tls)
        at = "localhost:%d" % fine.server_port
        case(t + "a good one", 0, "https://%s/" % at, "--ca-file", "good.pem")
        case(
            t + "a good one, by address",
            0,
            "https://127.0.0.1:%d/" % fine.server_port,
            "--ca-file",
            "good.pem",
        )
        for kind, why in (
            ("name", "for another name"),
            ("unknown", "by an unknown authority"),
            ("mail", "not for servers"),
            ("leaf", "by one that may not sign"),
            ("mailers", "by an authority for mail only"),
            ("names", "by an authority for some names only"),
            ("no-alt", "with the name in the old place only"),
            ("past", "expired"),
            ("future", "not valid yet"),
        ):
            if os.path.exists(kind + ".pem"):
                s = serve(kind, tls)
                case(
                    t + why,
                    3,
                    "https://localhost:%d/" % s.server_port,
                    "--ca-file",
                    "good.pem",
                    server=s,
                )
                case(
                    t + why + ", after a redirect",
                    3,
                    "https://%s/to/localhost:%d/" % (at, s.server_port),
                    "--ca-file",
                    "good.pem",
                    server=s,
                )
        for kind in ("between", "servers"):
            s = serve(kind, tls)
            case(
                t + "by an authority in between (%s)" % kind,
                0,
                "https://localhost:%d/" % s.server_port,
                "--ca-file",
                "good.pem",
            )
        for kind in "only-names", "only-mail":
            s = serve("by-" + kind, tls)
            url = "https://localhost:%d/" % s.server_port
            case(t + "a trusted authority, " + kind, 3, url, "--ca-file", kind + ".pem", server=s)
        s = serve("address", tls)
        case(
            t + "for another address",
            3,
            "https://127.0.0.1:%d/" % s.server_port,
            "--ca-file",
            "good.pem",
            server=s,
        )
        for kind, want in (("six", 0), ("not-six", 3)) if has_ipv6() else ():
            s = serve(kind, tls, six=True)
            url = "https://[::1]:%d/" % s.server_port
            case(t + "by IPv6 address: " + kind, want, url, "--ca-file", "good.pem", server=s)
        # Only when it is asked for. No case above may get through without it
        for kind in ("unknown", "name", "past", "no-alt"):
            if os.path.exists(kind + ".pem"):
                s = serve(kind, tls)
                url = "https://localhost:%d/" % s.server_port
                case(t + "any certificate: " + kind, 0, url, "--any-certificate")
                case(t + "the same, -k: " + kind, 0, url, "-k")
                case(t + "but not without the option: " + kind, 3, url, "--ca-file", "good.pem")
        s = serve("unknown", tls)
        url = "https://localhost:%d/" % s.server_port
        case(t + "both at once", 1, url, "--any-certificate", "--ca-file", "good.pem", server=s)
        s = serve("fine", tls)
        case(
            t + "the system's authorities don't know it",
            3,
            "https://localhost:%d/" % s.server_port,
            server=s,
        )
        case(
            t + "no such file of authorities",
            3,
            "https://localhost:%d/" % s.server_port,
            "--ca-file",
            "none.pem",
            server=s,
        )
        case(
            t + "a file with no authorities in it",
            3,
            "https://localhost:%d/" % s.server_port,
            "--ca-file",
            "good.key",
            server=s,
        )
    s = serve("unknown", ssl.TLSVersion.TLSv1_3)
    url = "https://localhost:%d/" % s.server_port
    r = subprocess.run([twice, url, "good.pem"], capture_output=True)
    check("any certificate, then checked again in the same process", r.returncode == 0, r)
    check("and it says so each time", r.stderr.count(b"told to accept any server") == 3, r)
    files()
    options()
    update()
    for updater in updaters:
        update_sequences(updater)
    large()
    faults()
    closed_streams()
    if not past:
        print("(no expired certificates: this OpenSSL can't make them)")
    if not has_ipv6():
        print("(no IPv6 on this machine: left out)")
finally:
    os.chdir("/")
    shutil.rmtree(work)
sys.stdout.flush()
os._exit(bool(failed))  # (the servers' threads still run: Python's own way out can crash then)
