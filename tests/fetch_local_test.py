#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
"""fetch_local_test.py QUPDATE-FETCH-TEST -- against servers on this machine: whose certificates qupdate-fetch takes,
and what other programs can do to its file."""
import http.server, os, re, shutil, ssl, subprocess, sys, tempfile, threading

prog = os.path.abspath(sys.argv[1])
work = tempfile.mkdtemp()
os.chdir(work)
BODY = b"the file" * 1000
failed = []


def openssl(*a):
    subprocess.run(("openssl",) + a, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def key(name):
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", name + ".key")


def ca(name, by=None, extra=""):
    key(name)
    with open(name + ".cnf", "w") as f:
        f.write("[req]\ndistinguished_name=d\n[d]\n[v]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n" + extra)
    signer = ("-CA", by + ".pem", "-CAkey", by + ".key") if by else ()
    openssl("req", "-x509", "-new", "-key", name + ".key", "-subj", "/CN=" + name, "-days", "30", "-config",
            name + ".cnf", "-extensions", "v", *signer, "-out", name + ".pem")


def cert(name, by, alt, dates=("-days", "10"), extra=""):
    key(name)
    with open(name + ".ext", "w") as f:
        f.write("%sbasicConstraints=critical,CA:FALSE\n%s" % ("subjectAltName=%s\n" % alt if alt else "", extra))
    with open(name + ".cnf", "w") as f:
        f.write("[req]\ndistinguished_name=d\n[d]\n")
    openssl("req", "-new", "-key", name + ".key", "-subj", "/CN=localhost", "-config", name + ".cnf", "-out", name + ".csr")
    openssl("x509", "-req", "-in", name + ".csr", "-CA", by + ".pem", "-CAkey", by + ".key", "-set_serial", "7", *dates,
            "-extfile", name + ".ext", "-out", name + ".pem")


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.asked += 1
        to = self.path[4:] if self.path.startswith("/to/") else None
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
    """/held: another file, sent once go is set. /cut: the start of another file. /whole: the real one, ranges too."""
    go, held = threading.Event(), threading.Event()

    def do_GET(self):
        m = re.match(r"bytes=(\d+)-", self.headers.get("Range", ""))
        k = int(m[1]) if m and self.path == "/whole" else 0
        self.send_response(206 if k else 200)
        if k:
            self.send_header("Content-Range", "bytes %d-%d/%d" % (k, len(BODY) - 1, len(BODY)))
        self.send_header("Content-Length", str(len(BODY) - k))
        self.end_headers()
        if self.path == "/held":
            self.wfile.flush()
            self.held.set()
            self.go.wait(15)
            self.wfile.write(b"X" * len(BODY))
        elif self.path == "/cut":
            self.wfile.write(b"X" * 1000)
        else:
            self.wfile.write(BODY[k:])

    def log_message(self, *a):
        pass


class Server(http.server.ThreadingHTTPServer):
    asked = 0

    def handle_error(self, *a):
        pass


def serve(name, tls, page=Page):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = c.maximum_version = tls
    c.load_cert_chain(name + ".pem", name + ".key")
    s = Server(("127.0.0.1", 0), page)
    s.socket = c.wrap_socket(s.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def case(name, want, url, *opts, server=None):
    if os.path.exists("out"):
        os.unlink("out")
    r = subprocess.run([prog, "--out", "out", "--max", "100000", "--time", "20", "--allow-local", *opts, url],
                       stderr=subprocess.PIPE, stdin=subprocess.DEVNULL)
    got = open("out", "rb").read() if os.path.exists("out") else None
    ok = r.returncode == want and got == (BODY if want == 0 else None)
    if want and server and server.asked:
        ok, r.stderr = False, b"it sent its request"
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else ": exit %d, %s" % (r.returncode, r.stderr)))
    if not ok:
        failed.append(name)


def check(name, ok, what=""):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else ": %s" % (what,)))
    if not ok:
        failed.append(name)


def contents(f="out"):
    return open(f, "rb").read() if os.path.exists(f) else None


def files():
    s = serve("fine", ssl.TLSVersion.TLSv1_3, Mirror)
    at = "https://localhost:%d" % s.server_port
    cmd = [prog, "--out", "out", "--max", "100000", "--time", "20", "--allow-local", "--ca-file", "good.pem"]

    def fresh():
        for f in ("out", "out.part"):
            if os.path.lexists(f):
                os.unlink(f)

    def run(*a):
        return subprocess.run(cmd + list(a), stderr=subprocess.PIPE)
    for opt in ((), ("--resume",)):
        o = " ".join(opt)
        # What was checked must not change under its name afterwards
        fresh()
        Mirror.go.clear()
        Mirror.held.clear()
        first = subprocess.Popen(cmd + [*opt, at + "/held"], stderr=subprocess.PIPE)
        Mirror.held.wait(15)
        second = run(*opt, at + "/whole")
        check("a second run on the same file gives up " + o, second.returncode == 8 and b"another download" in second.stderr
              and contents() is None, second)
        Mirror.go.set()
        check("and the first one ends as if alone " + o, first.wait() == 0 and contents() == b"X" * len(BODY), first.returncode)
        first.stderr.close()
        fresh()
        r = run(*opt, at + "/cut", at + "/whole")
        check("what a bad mirror began isn't gone on from " + o, r.returncode == 0 and contents() == BODY, r)
        # A file that anybody could open for writing
        fresh()
        fd = os.open("out.part", os.O_CREAT | os.O_RDWR)
        os.write(fd, BODY[:500])
        os.fchmod(fd, 0o666)
        r = run(*opt, at + "/whole")
        os.pwrite(fd, b"EVIL", 0)
        os.close(fd)
        check("one who had the old .part open can't write to the new one " + o, r.returncode == 0 and contents() == BODY, r)
        for what, make in (("a pipe", os.mkfifo), ("a link", lambda p: os.symlink("good.pem", p))):
            fresh()
            make("out.part")
            was = contents("good.pem")
            r = run(*opt, at + "/whole")
            check(what + " in the way is moved out of it " + o,
                  r.returncode == 0 and contents() == BODY and not os.path.islink("out") and contents("good.pem") == was, r)
    fresh()
    os.mkdir("out.part")
    check("a folder in the way stays", run(at + "/whole").returncode == 8 and os.path.isdir("out.part"))
    os.rmdir("out.part")
    with open("out.part", "wb") as f:
        f.write(BODY[:500])
    os.chmod("out.part", 0o600)
    r = run("--resume", at + "/whole")
    check("an own .part is gone on from", r.returncode == 0 and contents() == BODY, r)


try:
    ca("good")
    ca("bad")
    past = ("-not_before", "20200101000000Z", "-not_after", "20210101000000Z")
    future = ("-not_before", "20600101000000Z", "-not_after", "20610101000000Z")
    if b"-not_after" not in subprocess.run(["openssl", "x509", "-help"], capture_output=True).stderr:
        past = future = None                       # OpenSSL before 3.4 can't make these
    cert("fine", "good", "DNS:localhost,IP:127.0.0.1")
    cert("name", "good", "DNS:example.org,DNS:*.localhost")
    cert("address", "good", "DNS:localhost,IP:127.0.0.2")
    cert("unknown", "bad", "DNS:localhost,IP:127.0.0.1")
    cert("mail", "good", "DNS:localhost", extra="extendedKeyUsage=emailProtection\n")
    cert("leaf", "fine", "DNS:localhost")          # by a certificate that may sign none
    with open("leaf.pem", "a") as f:
        f.write(open("fine.pem").read())
    for kind, extra in (("between", ""), ("mailers", "extendedKeyUsage=emailProtection\n"),
                        ("servers", "extendedKeyUsage=serverAuth\n"), ("names", "nameConstraints=permitted;DNS:example.org\n")):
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
        case(t + "a good one, by address", 0, "https://127.0.0.1:%d/" % fine.server_port, "--ca-file", "good.pem")
        for kind, why in (("name", "for another name"), ("unknown", "by an unknown authority"), ("mail", "not for servers"),
                          ("leaf", "by one that may not sign"),
                          ("mailers", "by an authority for mail only"), ("names", "by an authority for some names only"),
                          ("no-alt", "with the name in the old place only"), ("past", "expired"), ("future", "not valid yet")):
            if os.path.exists(kind + ".pem"):
                s = serve(kind, tls)
                case(t + why, 3, "https://localhost:%d/" % s.server_port, "--ca-file", "good.pem", server=s)
                case(t + why + ", after a redirect", 3, "https://%s/to/localhost:%d/" % (at, s.server_port), "--ca-file",
                     "good.pem", server=s)
        for kind in ("between", "servers"):
            s = serve(kind, tls)
            case(t + "by an authority in between (%s)" % kind, 0, "https://localhost:%d/" % s.server_port, "--ca-file", "good.pem")
        s = serve("address", tls)
        case(t + "for another address", 3, "https://127.0.0.1:%d/" % s.server_port, "--ca-file", "good.pem", server=s)
        s = serve("fine", tls)
        case(t + "the system's authorities don't know it", 3, "https://localhost:%d/" % s.server_port, server=s)
        case(t + "no such file of authorities", 3, "https://localhost:%d/" % s.server_port, "--ca-file", "none.pem", server=s)
        case(t + "a file with no authorities in it", 3, "https://localhost:%d/" % s.server_port, "--ca-file", "good.key", server=s)
    files()
    if not past:
        print("(no expired certificates: this OpenSSL can't make them)")
finally:
    os.chdir("/")
    shutil.rmtree(work)
sys.exit(1 if failed else 0)
