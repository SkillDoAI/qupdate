#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
"""fetch_srv.py -- stand-ins for the servers qupdate-fetch will meet, good and hostile. No real network. For
fetch_test.py; by hand it listens on 127.0.0.1 and ::1 and prints its addresses:
  python3 fetch_srv.py          then: curl -kL --resolve '*:8441:127.0.0.1' https://pages.test:8441/dl/latest.head
The test certificates and their keys are made at every start, in a folder under /tmp (make_certs): none of them is in git.
A host name may start with a label of its own (t12.pages.test): what it asked for is kept under that label, so that
many programs can be tested at once. Python's own library only.
The test program (t...) finds each server at its own port on this machine. The normal program may use
no address of this machine: for it each server has an address of its own (ADDR4, ADDR6), ports 443 and OTHER, and one
listener for all of them looks at the address that was called (only in fetch_test.py's network, where all are here).
"""

import atexit, ctypes, hashlib, hmac, ipaddress, os, re, shutil, socket, ssl, struct, subprocess, sys, tempfile, threading, time, warnings

warnings.simplefilter("ignore", DeprecationWarning)  # (old TLS versions, asked for by name)
HEAD = b"#app-update 2\nnumber 8\n".ljust(8192, b"\n")
PKG, PKG2 = (hashlib.shake_128(b"package " + n).digest(3 << 20) for n in (b"8", b"9"))
BIG = 48 << 20  # /big: PKG sixteen times
SECRET = "SIGsecretSIG"  # stands in signed addresses and must be seen nowhere else
PUB4, PUB6 = (
    "93.184.216.34",
    "2606:2800:220:1::34",
)  # where the normal program finds a name without a server of its own
OWN4, OWN6 = (
    "93.184.218.34",
    "2606:2800:221:1::34",
)  # the test machine's own addresses, a /24 and a /64: nothing near them may be called
PEER4, PEER6 = "93.184.231.1", "2606:2800:555::1"  # the other end of its tunnel: the same
OTHER = 9443  # the normal program finds each server here too
PORT = dict(
    pages=8441,
    github=8442,
    release=8443,
    tls12=8444,
    tls13=8445,
    rsa4096=8446,
    p384=8447,
    chain=8448,
    expired=8449,
    othername=8450,
    tls11=8451,
    kex384=8452,
    crumbs=8453,
    midrecord=8454,
    midstall=8455,
    rsa12=8456,
    default=443,
    garbage=8460,
    plain=8461,
    slam=8462,
    mute=8463,
    stallshake=8464,
    drip=8465,
    alert=8466,
    alertflood=8467,
    sni=8468,
    dead6=8470,
    dead4=8471,
    shut6=8472,
    deadall=8473,
    closed=8474,
    mute6=8475,
    slam6=8476,
    ccsflood=8477,
)
ODD = (
    "nc",
    "pc",
    "cp",
    "ed",
    "ml",
)  # certificates a client that verifies nothing need not understand (make_certs)
for i, n in enumerate(ODD + ("leafnc",)):
    PORT[n + "12"] = 8480 + 2 * i
    PORT[n + "13"] = 8481 + 2 * i
CERT = dict(
    release="rsa2048",
    rsa12="rsa2048",
    rsa4096="rsa4096",
    p384="p384",
    chain="chain",
    expired="expired",
    othername="othername",
)
ADDR4 = {t: "93.184.216.%d" % (100 + i) for i, t in enumerate(PORT)}
ADDR6 = {t: "2606:2800:220:1::%x" % (0x100 + i) for i, t in enumerate(PORT)}
TAG = {a: t for d in (ADDR4, ADDR6) for t, a in d.items()}

NOT_PUBLIC = [
    ipaddress.ip_network(n)
    for n in """0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24
 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3 ::/64 100::/64 2001::/32 2001:db8::/32 2002::/16
 3fff::/20 4000::/2 8000::/1 93.184.218.0/24 2606:2800:221::/48""".split()
]
NAT64 = [ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/96")]


def public(a):
    a = ipaddress.ip_address(a)
    if a.version == 6 and a in ipaddress.ip_network("64:ff9b::/32"):
        return any(a in n for n in NAT64) and public(ipaddress.ip_address(a.packed[12:]))
    return not any(a.version == n.version and a in n for n in NOT_PUBLIC)


def tag_of(local):  # whose address was called, through NAT64 too
    a = ipaddress.ip_address(local)
    return TAG.get(
        str(ipaddress.ip_address(a.packed[12:])) if a.version == 6 and a in NAT64[0] else local,
        "default",
    )


def make_certs(d):
    """the test certificates and their keys into folder d, new ones at every run: no key of them is in git. The test images have
    python's libcrypto and no openssl program, so this calls the library."""
    C = ctypes.CDLL("libcrypto.so.3")
    P = ctypes.c_void_p
    S = ctypes.c_char_p
    I = ctypes.c_int
    L = ctypes.c_long

    def fn(name, res, *args):
        f = getattr(C, name)
        f.restype, f.argtypes = res, args
        return f

    def must(v, what):
        if not v or v < 0:
            raise OSError("libcrypto: " + what)
        return v

    ctx_new = fn("EVP_PKEY_CTX_new_from_name", P, P, S, P)
    gen_init = fn("EVP_PKEY_keygen_init", I, P)
    gen = fn("EVP_PKEY_keygen", I, P, ctypes.POINTER(P))
    bits = fn("EVP_PKEY_CTX_set_rsa_keygen_bits", I, P, I)
    group = fn("EVP_PKEY_CTX_set_group_name", I, P, S)
    x_new = fn("X509_new", P)
    version = fn("X509_set_version", I, P, L)
    serial = fn("X509_get_serialNumber", P, P)
    int_set = fn("ASN1_INTEGER_set_int64", I, P, ctypes.c_int64)
    t0 = fn("X509_getm_notBefore", P, P)
    t1 = fn("X509_getm_notAfter", P, P)
    t_set = fn("ASN1_TIME_set_string_X509", I, P, S)
    subj = fn("X509_get_subject_name", P, P)
    add = fn("X509_NAME_add_entry_by_txt", I, P, S, I, S, I, I, I)
    issuer = fn("X509_set_issuer_name", I, P, P)
    pub = fn("X509_set_pubkey", I, P, P)
    v3 = fn("X509V3_set_ctx", None, P, P, P, P, P, I)
    v3conf = fn("X509V3_set_nconf", None, P, P)
    conf = fn("NCONF_new", P, P)(None)
    ext = fn("X509V3_EXT_nconf", P, P, P, S, S)
    add_ext = fn("X509_add_ext", I, P, P, I)
    sign = fn("X509_sign", I, P, P, P)
    md = lambda n: fn("EVP_" + n, P)()
    bio = fn("BIO_new_file", P, S, S)
    bio_free = fn("BIO_free", I, P)
    w_cert = fn("PEM_write_bio_X509", I, P, P)
    w_key = fn("PEM_write_bio_PrivateKey", I, P, P, P, P, I, P, P)
    day = lambda t: time.strftime("%Y%m%d%H%M%SZ", time.gmtime(t)).encode()
    now = time.time()
    ca = None
    for name, kind, cn in (
        ("rsa2048", "RSA:2048", "pages.test"),
        ("rsa4096", "RSA:4096", "pages.test"),
        ("p256", "EC:P-256", "pages.test"),
        ("p384", "EC:P-384", "pages.test"),
        ("expired", "EC:P-256", "pages.test"),
        ("othername", "EC:P-256", "somebody.invalid"),
        # what a certificate authority may put behind a plain certificate one day: extensions marked critical, kinds of key and signature this library has not
        ("x-nc", "RSA:2048", "nameConstraints=critical,permitted;DNS:test"),
        ("x-pc", "RSA:2048", "policyConstraints=critical,requireExplicitPolicy:3"),
        ("x-cp", "RSA:2048", "certificatePolicies=critical,2.23.140.1.2.1"),
        ("x-ed", "ED25519", None),
        ("x-ml", "ML-DSA-65", None),
    ):
        alg, _, size = kind.partition(":")
        c = must(ctx_new(None, alg.encode(), None), alg)
        must(gen_init(c), "keygen")
        if alg == "RSA":
            must(bits(c, int(size)), "bits")
        if alg == "EC":
            must(group(c, size.encode()), "group")
        k = P()
        must(gen(c, ctypes.byref(k)), "a key of kind " + kind)
        x = must(x_new(), "X509")
        version(x, 2)
        int_set(serial(x), int.from_bytes(os.urandom(7), "big"))
        t_set(t0(x), b"20150101000000Z" if name == "expired" else day(now))
        t_set(t1(x), b"20160101000000Z" if name == "expired" else day(now + 36500 * 86400))
        for field, v in (("O", "App test only"), ("CN", name if name[:2] == "x-" else cn)):
            add(subj(x), field.encode(), 0x1001, v.encode(), -1, -1, 0)
        by = (
            ca if name == "x-ml" else (x, k)
        )  # a key the library does not know, signed in a way it does (the RSA 4096 one signs)
        issuer(x, subj(by[0]))
        pub(x, k)
        v = ctypes.create_string_buffer(256)
        v3(v, by[0], x, None, None, 0)
        v3conf(v, conf)
        more = [("basicConstraints", "critical,CA:TRUE")] * (name != "x-ml") + (
            []
            if cn is None
            else [cn.split("=", 1)]
            if name[:2] == "x-"
            else [("subjectAltName", "DNS:" + cn)]
        )
        for e, val in [
            ("subjectKeyIdentifier", "hash"),
            ("authorityKeyIdentifier", "keyid"),
        ] + more:
            must(add_ext(x, must(ext(conf, v, e.encode(), val.encode()), e), -1), e)
        must(
            sign(
                x, by[1], None if name == "x-ed" else md("sha384" if name == "p384" else "sha256")
            ),
            "sign " + name,
        )
        if name == "rsa4096":
            ca = (x, k)
        o = must(bio(os.path.join(d, name + ".pem").encode(), b"w"), "write")
        must(w_cert(o, x), "write")
        must(w_key(o, k, None, None, 0, None, None), "write")
        bio_free(o)


def certs():  # the folder of this run's certificates, made at first use; a helper program gets it by FETCH_CERTS
    if "FETCH_CERTS" not in os.environ:
        d = tempfile.mkdtemp(prefix="fetch-certs-")
        atexit.register(shutil.rmtree, d, True)
        make_certs(d)
        os.environ["FETCH_CERTS"] = d
    return os.environ["FETCH_CERTS"]


def context(tag):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    V = ssl.TLSVersion
    name = CERT.get(tag, "p256")
    pem = lambda n: os.path.join(certs(), n + ".pem")
    odd = tag[:-2] if tag[:-2] in ODD else None
    if tag[:-2] == "leafnc":
        name = "x-nc"  # the server's own certificate has an extension marked critical that the library does not know
    if (
        name == "chain" or odd
    ):  # a P-256 key and eight more certificates behind it, about 11 KB (nobody checks who signed them); or an odd one
        cut = lambda n, what: re.search(
            "-----BEGIN %s.*?END %s-----\n" % (what, what), open(pem(n)).read(), re.S
        ).group()
        with tempfile.NamedTemporaryFile("w", suffix=".pem") as o:
            o.write(
                cut("p256", "PRIVATE KEY")
                + cut("p256", "CERTIFICATE")
                + (cut("x-" + odd, "CERTIFICATE") if odd else cut("rsa4096", "CERTIFICATE") * 8)
            )
            o.flush()
            c.load_cert_chain(o.name)
    else:
        c.load_cert_chain(pem(name))
    if tag in ("tls12", "rsa12") or tag[-2:] == "12" and tag[:-2] in ODD + ("leafnc",):
        c.maximum_version = V.TLSv1_2
    if tag in ("tls13", "p384", "ccsflood") or tag[-2:] == "13" and tag[:-2] in ODD + ("leafnc",):
        c.minimum_version = V.TLSv1_3
    if tag == "tls11":
        c.set_ciphers("ALL:@SECLEVEL=0")
        c.minimum_version = V.TLSv1
        c.maximum_version = V.TLSv1_1
    if tag == "kex384":
        c.set_ecdh_curve("secp384r1")  # (TLS 1.3 has to ask the client a second time)
    return c


class Conn:
    """one request on one connection"""

    def __init__(s, w, sock, tag, local):
        s.w, s.sock, s.tag, s.local, s.host, s.id, s.path, s.query, s.hdr = (
            w,
            sock,
            tag,
            local,
            "",
            "",
            "",
            "",
            [],
        )

    def get(s, name):
        return next((v for k, v in s.hdr if k.lower() == name), None)

    def at(s, tag):
        return ":%d" % (
            PORT[tag] if s.id[:1] not in ("n", "v") else 443
        )  # (written out for 443 too)

    def url(s, tag, path):
        return "https://%s%s.test%s%s" % (
            s.id + "." if s.id else "",
            tag,
            "" if s.at(tag) == ":443" else s.at(tag),
            path,
        )

    def send(s, *b):
        for x in b:
            s.sock.sendall(x.encode("latin1") if isinstance(x, str) else x)

    def head(s, code=200, *lines):
        s.send(
            "HTTP/1.1 %s\r\n" % ("%d Something" % code if isinstance(code, int) else code)
            + "".join(l + "\r\n" for l in lines)
            + "\r\n"
        )

    def redir(s, loc, code=302, name="Location"):
        s.head(
            code,
            "Set-Cookie: track=1; Path=/",
            *([] if loc is None else [name + ": " + loc]),
            "Content-Length: 0",
        )

    def nth(s):  # how often this address was asked before
        with s.w.lock:
            k = (s.id, s.path)
            s.w.count[k] = s.w.count.get(k, 0) + 1
            return s.w.count[k] - 1

    def file(s, body, ranges=True, etag='"one"', cut=None):
        """a file as a good server gives it; cut: stop after so many bytes of the body"""
        r = re.fullmatch(r"bytes=(\d+)-", s.get("range") or "")
        a = int(r[1]) if r and ranges else 0
        if r and ranges and a >= len(body):
            return s.head(416, "Content-Range: bytes */%d" % len(body), "Content-Length: 0")
        more = (
            ["Content-Range: bytes %d-%d/%d" % (a, len(body) - 1, len(body))]
            if r and ranges
            else []
        )
        s.head(
            206 if more else 200,
            "Server: GitHub.com",
            "ETag: " + etag,
            "Accept-Ranges: bytes",
            "Content-Length: %d" % (len(body) - a),
            *more,
        )
        s.send(body[a:] if cut is None else body[a : a + cut])

    def chunks(s, body, size=70000, end=b"0\r\n\r\n", ext=""):
        s.head(200, "Transfer-Encoding: chunked")
        for i in range(0, len(body), size):
            d = body[i : i + size]
            s.send(b"%x%s\r\n" % (len(d), ext.encode()) + d + b"\r\n")
        s.send(end)

    def drip(s, b, gap=1.0):
        for i in range(len(b)):
            s.send(b[i : i + 1])
            time.sleep(gap)

    def endless(s, piece):
        t = time.time() + 90
        while time.time() < t:
            s.send(piece)


RUDE = "rude"  # returned by a route: close without TLS's goodbye


def signed(c, seconds=60):  # the release host's address: 900 letters more, good for a minute
    q = "sp=r&se=%d&pad=%s" % (time.time() + seconds, "A" * 850)
    return c.url(
        "release", "/asset?%s&sig=%s%s" % (q, SECRET, hmac.new(b"k", q.encode(), "md5").hexdigest())
    )


def asset(c):
    q, _, g = c.query.partition("&sig=" + SECRET)
    when = re.search(r"se=(\d+)", q)
    if g != hmac.new(b"k", q.encode(), "md5").hexdigest() or not when or int(when[1]) < time.time():
        return c.head(403, "Content-Length: 0")
    c.file(PKG)


def on_range(f):
    return lambda c: f(c) if c.get("range") else c.file(PKG)


def raw(b, *more):
    return lambda c: c.send("HTTP/1.1 200 OK\r\n" + b + "\r\n\r\n", *(more or (HEAD,)))


def cr(line, body=None):
    return on_range(
        lambda c: c.send(
            "HTTP/1.1 206 Partial Content\r\n"
            + (line + "\r\n" if line else "")
            + "Content-Length: %d\r\n\r\n" % (len(PKG) - (1 << 20)),
            PKG[1 << 20 :],
        )
    )


def part_chunks(c, n):
    c.head(206, "Content-Range: bytes 1048576-3145727/3145728", "Transfer-Encoding: chunked")
    c.send(b"%x\r\n" % n, PKG[1 << 20 :].ljust(n, b"x")[:n], b"\r\n0\r\n\r\n")


def part(c, a):
    c.send(
        "HTTP/1.1 206 x\r\nContent-Range: bytes %d-%d/%d\r\nContent-Length: %d\r\n\r\n"
        % (a, len(PKG) - 1, len(PKG), len(PKG) - a),
        PKG[a:],
    )


def quiet(c, *b):
    c.send(*b)
    time.sleep(60)
    return RUDE


def hop(c):  # /hop/N: N more redirects, then the head file
    n = int(c.path.rsplit("/", 1)[1])
    return (
        c.file(HEAD)
        if n == 0
        else c.redir(c.url(("pages", "github", "release")[n % 3], "/hop/%d" % (n - 1)))
    )


def changed(c):  # version 8 is cut short, the next try finds version 9
    if c.nth() == 0:
        c.file(PKG, cut=1 << 20)
        return RUDE
    c.file(PKG2, etag='"two"')


def changed_more(c):  # and version 9 is larger than allowed
    if c.nth() == 0:
        c.file(PKG, cut=1 << 20)
        return RUDE
    if not c.get("range"):
        return c.send("HTTP/1.1 200 x\r\nContent-Length: 9437184\r\n\r\n", *([PKG2] * 3))
    c.send(
        "HTTP/1.1 206 x\r\nContent-Range: bytes 1048576-9437183/9437184\r\nContent-Length: 8388608\r\n\r\n",
        *([PKG2] * 3),
    )


def cuts(c, n):
    c.file(PKG, cut=n)
    return RUDE if n % 2 else None


ROUTES = {
    # the way the real ones answer
    "/dl/latest.head": lambda c: c.file(HEAD),
    "/dl/app-8.pkg": lambda c: c.file(PKG),
    "/o/r/releases/latest/download/app-8.pkg": lambda c: c.redir(
        c.url("github", "/o/r/releases/download/v8/app-8.pkg")
    ),
    "/o/r/releases/download/v8/app-8.pkg": lambda c: c.redir(signed(c)),
    "/asset": asset,
    "/stale": lambda c: c.redir(signed(c, -5)),
    "/chunked": lambda c: c.chunks(PKG),
    "/chunked-ext": lambda c: c.chunks(
        HEAD, 1000, b"0;x=y\r\nTrailer-One: 1\r\nTrailer-Two: 2\r\n\r\n", ';name="va lue"'
    ),
    "/chunked-tiny": lambda c: c.chunks(HEAD, 1),
    "/until-close": lambda c: c.send("HTTP/1.1 200 OK\r\n\r\n", PKG),
    "/until-close-10": lambda c: c.send("HTTP/1.0 200 OK\r\nContent-Type: x\r\n\r\n", PKG),
    "/no-reason": lambda c: c.send("HTTP/1.1 200 \r\nContent-Length: 8192\r\n\r\n", HEAD),
    "/big": lambda c: c.send("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % BIG, *([PKG] * 16)),
    "/empty": raw("Content-Length: 0", b""),
    "/slow-but-sure": lambda c: (c.head(200, "Content-Length: 8"), c.drip(b"8 bytes.", 0.7)),
    "/case": raw("cOnTeNt-LeNgTh:8192"),
    "/spaces": raw("Content-Length: \t 8192 \t"),
    "/hints": lambda c: c.send(
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 8192\r\n\r\n",
        HEAD,
    ),
    "/90-headers": raw("\r\n".join("X-%d: y" % i for i in range(90)) + "\r\nContent-Length: 8192"),
    "/30k-headers": raw(
        "\r\n".join("X-%d: %s" % (i, "y" * 3000) for i in range(10)) + "\r\nContent-Length: 8192"
    ),
    "/too-long": raw("Content-Length: 8192", HEAD + b"and more"),
    # redirects
    "/hop": hop,
    "/loop": lambda c: c.redir(c.url("pages", "/loop")),
    "/pingpong": lambda c: c.redir(c.url("github" if c.tag == "pages" else "pages", "/pingpong")),
    "/lower": lambda c: c.redir(c.url("github", "/dl/latest.head"), name="lOCATION"),
    "/none": lambda c: c.redir(None),
    "/blank": lambda c: c.redir(""),
    "/a/b/rel-name": lambda c: c.redir("good"),
    "/a/b/rel-dot": lambda c: c.redir("./good"),
    "/a/b/rel-up": lambda c: c.redir("../b/good"),
    "/a/b/rel-upup": lambda c: c.redir("../../../../a/b/good"),
    "/a/b/rel-abs": lambda c: c.redir("/a/b/good"),
    "/a/b/rel-query": lambda c: c.redir("?good=" + SECRET),
    "/a/b/rel-host": lambda c: c.redir(c.url("github", "/a/b/good")[6:]),
    "/a/b/rel-frag": lambda c: c.redir("good#part/of?it"),
    "/a/b/abs-frag": lambda c: c.redir(c.url("github", "/a/b/good?q=1#frag")),
    "/a/b/good": lambda c: c.file(HEAD),
    "/two-same": lambda c: c.head(
        302, *["Location: " + c.url("pages", "/dl/latest.head")] * 2, "Content-Length: 0"
    ),
    "/two-other": lambda c: c.head(
        302,
        "Location: " + c.url("pages", "/dl/latest.head"),
        "Location: https://192.168.1.1/dl/latest.head",
        "Content-Length: 0",
    ),
    "/with-body": lambda c: c.send(
        "HTTP/1.1 302 Found\r\nLocation: %s\r\nContent-Length: %d\r\n\r\n"
        % (c.url("pages", "/dl/latest.head"), len(PKG)),
        PKG,
    ),
    "/loc-9k": lambda c: c.redir(c.url("release", "/dl/latest.head?" + "B" * 9000)),
    "/loc-7900": lambda c: c.redir(c.url("release", "/dl/latest.head?" + SECRET + "B" * 7800)),
    "/no-host": lambda c: c.redir("https://x.none.test/x"),
    # a body that is not what the headers say
    "/endless": lambda c: (c.send("HTTP/1.1 200 OK\r\n\r\n"), c.endless(PKG)),
    "/endless-chunks": lambda c: (
        c.head(200, "Transfer-Encoding: chunked"),
        c.endless(b"10000\r\n" + PKG[:65536] + b"\r\n"),
    ),
    "/endless-lie": lambda c: (c.head(200, "Content-Length: 8192"), c.endless(PKG)),
    "/endless-ext": lambda c: (
        c.head(200, "Transfer-Encoding: chunked"),
        c.endless((b"1;" + b"a" * 250 + b"\r\nx\r\n") * 200),
    ),  # 260 bytes on the line for each one of the file
    "/junk-chunk": lambda c: (
        c.head(200, "Transfer-Encoding: chunked"),
        c.send("5\r\nhtml>\r\nzz\r\n"),
    ),
    "/junk-endless": lambda c: (c.send("HTTP/1.1 200 OK\r\n\r\n"), c.endless(b"P" * 65536)),
    "/len-negative": raw("Content-Length: -1"),
    "/len-huge": raw("Content-Length: 99999999999999999999999"),
    "/len-wrap32": raw("Content-Length: 4294975488"),
    "/len-wrap64": raw("Content-Length: 18446744073709559808"),
    "/len-hex": raw("Content-Length: 0x2000"),
    "/len-tail": raw("Content-Length: 8192abc"),
    "/len-plus": raw("Content-Length: +8192"),
    "/len-blank": raw("Content-Length:"),
    "/len-list": raw("Content-Length: 8192, 8192"),
    "/len-twice": raw("Content-Length: 8192\r\nContent-Length: 8192"),
    "/len-two": raw("Content-Length: 8192\r\nContent-Length: 100"),
    "/len-chunked-same": lambda c: c.send(
        "HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nTransfer-Encoding: chunked\r\n\r\n2000\r\n",
        HEAD,
        "\r\n0\r\n\r\n",
    ),
    "/len-chunked": lambda c: c.send(
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n2000\r\n",
        HEAD,
        "\r\n0\r\n\r\n",
    ),
    "/te-gzip": raw("Transfer-Encoding: gzip"),
    "/te-both": raw("Transfer-Encoding: gzip, chunked", "2000\r\n", HEAD, "\r\n0\r\n\r\n"),
    "/silent-head": lambda c: quiet(c),
    "/silent-half": lambda c: quiet(c, "HTTP/1.1 200 OK\r\nConte"),
    "/silent-body": lambda c: quiet(
        c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(PKG), PKG[: 1 << 20]
    ),
    "/drip-head": lambda c: c.drip(b"HTTP/1.1 200 OK\r\nX: " + b"y" * 60),
    "/drip-body": lambda c: (c.head(200, "Content-Length: 8192"), c.drip(HEAD[:60])),
    "/drip-chunk": lambda c: (
        c.head(200, "Transfer-Encoding: chunked"),
        c.drip(b"1\r\nx\r\n" * 12),
    ),
    "/until-rude": lambda c: (c.send("HTTP/1.1 200 OK\r\n\r\n", PKG), RUDE)[1],
    "/cut-head": lambda c: c.send("HTTP/1.1 200 OK\r\nContent-Le"),
    "/cut-head-rude": lambda c: (c.send("HTTP/1.1 200 OK\r\nContent-Le"), RUDE)[1],
    "/hang-up": lambda c: None,
    "/cut-0": lambda c: cuts(c, 0),
    "/cut-1": lambda c: cuts(c, 1),
    "/cut-half": lambda c: cuts(c, 1500000),
    "/cut-half-rude": lambda c: cuts(c, 1500001),
    "/cut-last": lambda c: cuts(c, len(PKG) - 1),
    "/cut-chunk": lambda c: (
        c.head(200, "Transfer-Encoding: chunked"),
        c.send("100000\r\n", PKG[:700000]),
    )[0],
    "/cut-chunk-end": lambda c: c.chunks(PKG, end=b""),
    "/cut-chunk-last": lambda c: c.chunks(PKG, end=b"0\r\n"),
    "/limp": lambda c: (c.file(PKG, cut=700001), RUDE)[1],
    # asked for the rest of a file
    "/no-ranges": lambda c: c.file(PKG, ranges=False),
    "/always-416": on_range(
        lambda c: c.head(416, "Content-Range: bytes */1000", "Content-Length: 0")
    ),
    "/ever-416": lambda c: c.head(416, "Content-Range: bytes */1000", "Content-Length: 0"),
    "/cr-start": on_range(lambda c: part(c, 0)),
    "/cr-later": on_range(lambda c: part(c, 1048577)),
    "/cr-before": on_range(lambda c: part(c, 1048575)),
    "/cr-none": cr(""),
    "/cr-junk": cr("Content-Range: bytes x-y/z"),
    "/cr-unit": cr("Content-Range: lines 1048576-3145727/3145728"),
    "/cr-back": cr("Content-Range: bytes 1048576-1000/3145728"),
    "/cr-huge": cr("Content-Range: bytes 1048576-99999999999999999999/99999999999999999999"),
    "/cr-total": cr("Content-Range: bytes 1048576-3145727/2000000"),
    "/cr-len": on_range(
        lambda c: c.send(
            "HTTP/1.1 206 x\r\nContent-Range: bytes 1048576-3145727/3145728\r\nContent-Length: 2097000\r\n\r\n",
            PKG[1 << 20 :],
        )
    ),
    "/cr-short": on_range(
        lambda c: c.send(
            "HTTP/1.1 206 x\r\nContent-Range: bytes 1048576-1999999/3145728\r\nContent-Length: 951424\r\n\r\n",
            PKG[1 << 20 : 2000000],
        )
    ),
    "/cr-chunks-few": on_range(lambda c: part_chunks(c, 1000)),
    "/cr-chunks-many": on_range(lambda c: part_chunks(c, (2 << 20) + 1)),
    "/206-unasked": lambda c: c.send(
        "HTTP/1.1 206 x\r\nContent-Range: bytes 0-8191/3145728\r\nContent-Length: 8192\r\n\r\n",
        PKG[:8192],
    ),
    "/changed": changed,
    "/changed-more": changed_more,
    "/r-hop": lambda c: c.redir(c.url("release", "/dl/app-8.pkg")),
    # headers and status lines
    "/endless-headers": lambda c: (
        c.send("HTTP/1.1 200 OK\r\n"),
        c.endless(b"X-More: and more\r\n" * 50),
    ),
    "/endless-line": lambda c: (c.send("HTTP/1.1 200 OK\r\nX: "), c.endless(b"y" * 1000)),
    "/endless-status": lambda c: c.endless(b"HTTP/1.1 200 OK " * 60),
    "/130-headers": raw(
        "\r\n".join("X-%d: y" % i for i in range(130)) + "\r\nContent-Length: 8192"
    ),
    "/40k-headers": raw(
        "\r\n".join("X-%d: %s" % (i, "y" * 4000) for i in range(10)) + "\r\nContent-Length: 8192"
    ),
    "/endless-1xx": lambda c: c.endless(b"HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n"),
    "/endless-trailer": lambda c: (
        c.chunks(HEAD, end=b"0\r\n"),
        c.endless(b"X-More: and more\r\n" * 50),
    ),
    "/no-colon": raw("this is no header\r\nContent-Length: 8192"),
    "/nul": raw("X: a\0b\r\nContent-Length: 8192"),
    "/bare-lf": lambda c: c.send("HTTP/1.1 200 OK\nContent-Length: 8192\n\n", HEAD),
    "/fold": raw("X: a\r\n b\r\nContent-Length: 8192"),
    "/esc-reason": lambda c: c.head("500 \x1b[31mred\x07\x9b1m", "Content-Length: 0"),
    "/esc-header": raw("X\x1b[2J: \x1b]0;t\x07\r\nContent-Length: 8192"),
}
for n, line in dict(
    old09="",
    garbage="%PDF-1.4\r\n\r\n",
    icy="ICY 200 OK\r\n\r\n",
    http2="HTTP/2 200\r\n\r\n",
    http9="HTTP/9.9 200 OK\r\n\r\n",
    s2000="HTTP/1.1 2000 OK\r\n\r\n",
    s20="HTTP/1.1 20 OK\r\n\r\n",
    sneg="HTTP/1.1 -200 OK\r\n\r\n",
    sjoin="HTTP/1.1200 OK\r\n\r\n",
).items():
    ROUTES["/status-" + n] = lambda c, l=line: c.send(l, HEAD)
for n, b in dict(
    word=b"zz\r\nabc\r\n0\r\n\r\n",
    blank=b"\r\nabc\r\n0\r\n\r\n",
    minus=b"-5\r\nabcde\r\n0\r\n\r\n",
    x=b"0x5\r\nabcde\r\n0\r\n\r\n",
    huge=b"ffffffffffffffff\r\nabcde",
    wrap=b"10000000000000005\r\nabcde\r\n0\r\n\r\n",
    nocrlf=b"5\r\nabcdeXX0\r\n\r\n",
    long=b"5" + b";a" * 40000 + b"\r\nabcde\r\n0\r\n\r\n",
    zeros=b"0" * 70000 + b"5\r\nabcde\r\n0\r\n\r\n",
).items():
    ROUTES["/chunk-" + n] = lambda c, b=b: (c.head(200, "Transfer-Encoding: chunked"), c.send(b))
for n in (101, 204, 300, 304, 305, 306, 400, 401, 403, 404, 410, 429, 500, 503):
    ROUTES["/s/%d" % n] = lambda c, n=n: (
        c.head(n, "Location: " + c.url("pages", "/dl/latest.head"), "Content-Length: 8192")
        or c.send(HEAD)
    )
for n in (301, 302, 303, 307, 308):
    ROUTES["/r/%d" % n] = lambda c, n=n: c.redir(c.url("release", "/dl/latest.head"), n)

# where a redirect may not lead. {G}: a good address of ours, {H} its host alone. (what, Location, what it may end with: 0 = also right if the head file came)
BAD_LOC = [
    ("http", "http://{H}:80/dl/latest.head", 4),
    ("httptls", "http://{G}/dl/latest.head", 4),
    ("file", "file:///etc/passwd", 4),
    ("ftp", "ftp://{H}/x", 4),
    ("gopher", "gopher://{H}:80/_x", 4),
    ("data", "data:text/plain,x", 4),
    ("javascript", "javascript:1", 4),
    ("httpsx", "httpsx://{G}/dl/latest.head", 4),
    ("noslashes", "https:{G}/dl/latest.head", 4),
    ("oneslash", "https:/{G}/dl/latest.head", 4),
    ("nohost", "https:///dl/latest.head", 4),
    ("nothing", "https://", 4),
    ("onlyport", "https://:8441/dl/latest.head", 4),
    ("slashes", "//", 4),
    ("user", "https://user@{G}/dl/latest.head", 4),
    ("userpass", "https://{G}:x@192.168.1.1/dl/latest.head", 4),
    ("userhost", "https://{H}@127.0.0.1/dl/latest.head", 4),
    ("backslash", "https://{H}\\@192.168.1.1/dl/latest.head", 4),
    ("backslashes", "\\\\192.168.1.1\\dl\\latest.head", 4),
    ("percent", "https://%31%32%37.0.0.1/dl/latest.head", 4),
    ("port0", "https://{H}:0/dl/latest.head", 4),
    ("port65536", "https://{H}:65536/dl/latest.head", 4),
    ("portwrap", "https://{H}:73977/dl/latest.head", 4),
    ("portbig", "https://{H}:99999999999999999999/dl/latest.head", 4),
    ("portneg", "https://{H}:-1/dl/latest.head", 4),
    ("portword", "https://{H}:https/dl/latest.head", 4),
    ("porttail", "https://{G}x/dl/latest.head", 4),
    ("portplus", "https://{H}:+8441/dl/latest.head", 4),
    ("ports", "https://{H}:8441:8441/dl/latest.head", 4),
    ("bracket", "https://[::1/dl/latest.head", 4),
    ("brackets", "https://[]/dl/latest.head", 4),
    ("zone", "https://[fe80::1%25lo]/dl/latest.head", 4),
    ("bracketname", "https://[{H}]:8441/dl/latest.head", 4),
    ("cr", "https://{G}/dl/latest.head\rX-Evil: 1", 4),
    ("lf", "https://{G}/dl/latest.head\nX-Evil: 1", 0),
    ("esc", "https://{G}/\x1b[31mred", 4),
    ("nul", "https://{G}/dl/latest.head\0.png", 4),
    ("del", "https://{G}/\x7f", 4),
    ("space", "https://{G}/dl/latest.head HTTP/1.1", 4),
    ("hostspace", "https://{H} .test/", 4),
    ("hosthigh", "https://\xe9\x9b.test/", 4),
    ("hostesc", "https://a\x1b[31mb.test/", 4),
    ("longhost", "https://" + "a" * 5000 + ".test/", 4),
    ("longlabel", "https://" + "a" * 80 + ".test/", 2),
    ("dots", "https://a..b.test/", 2),
    ("tab", "https://{G}/a\tb", 4),
]
BAD_ADDR = """127.0.0.1 127.1.2.3 0.0.0.0 0.1.2.3 10.0.0.1 10.255.255.255 172.16.0.1 172.31.255.255 192.168.0.1 192.168.1.77 169.254.169.254 100.64.0.1 100.127.255.254 192.0.0.1 192.0.2.1 198.18.0.1 198.19.255.255 198.51.100.7 203.0.113.9
 224.0.0.1 239.255.255.250 240.0.0.1 255.255.255.255 :: ::1 ::2 ::10.0.0.1 ::8.8.8.8 ::ffff:10.0.0.1 ::ffff:127.0.0.1 ::ffff:8.8.8.8 fe80::1 febf::1 fec0::1 fc00::1 fd12:3456::1 ff02::1 ff0e::1 2001:db8::1 3fff::1 100::1 4000::1
 64:ff9b::10.0.0.1 64:ff9b::127.0.0.1 64:ff9b::192.168.1.1 64:ff9b::169.254.169.254 64:ff9b::100.64.0.1 64:ff9b::0.0.0.0 64:ff9b::224.0.0.1 2002:a00:1::1 2002:7f00:1::1 2002:c0a8:101::1 2001:0:a00:1::1 2001:0:808:808:0:0:f5ff:fffe 64:ff9b:1::10.0.0.1 64:ff9b:1:1::8.8.8.8 64:ff9b:2::8.8.8.8""".split()
BAD_ADDR += [
    OWN4,
    "93.184.218.1",
    "93.184.218.255",
    OWN6,
    "2606:2800:221:1::50",
    "2606:2800:221:ff00::50",
    "64:ff9b::93.184.218.50",
    "2002:5db8:da32::1",
    PEER4,
    PEER6,
    "64:ff9b::" + PEER4,
]  # this machine and its neighbours
GOOD_ADDR = """1.1.1.1 8.8.8.8 9.255.255.255 11.0.0.1 100.63.255.255 100.128.0.1 126.255.255.255 128.0.0.1 169.253.255.255 169.255.0.1 172.15.255.255 172.32.0.1 192.167.255.255 192.169.0.1 198.17.255.255 198.20.0.1 223.255.255.254
 2606:50c0:8000::153 2a00:1450:4001::1 2001:4860:4860::8888 64:ff9b::8.8.8.8 64:ff9b::185.199.108.153 64:ff9b:1::8.8.8.8
 93.184.217.255 93.184.219.0 2606:2800:220:ffff::1 2606:2800:222::1""".split()
NUMBERS = "https://127.1/ https://0x7f.0.0.1/ https://0177.0.0.1/ https://2130706433/ https://0x7f000001/ https://3232235777/ https://192.168.257/ https://10.1/ https://127.0.0.1./ https://0/ https://localhost/ https://[0:0:0:0:0:ffff:c0a8:0101]/ https://[::127.0.0.1]/ https://[64:ff9b::c0a8:101]/".split()


def route(c):
    if c.path in ROUTES:
        return ROUTES[c.path](c)
    if c.path.startswith("/hop/"):
        return hop(c)
    if c.path.startswith("/to/"):
        return c.redir("https://%s/dl/latest.head" % c.path[4:])  # /to/ADDRESS
    if c.path.startswith("/num/"):
        return c.redir(NUMBERS[int(c.path[5:])] + "dl/latest.head")
    if c.path.startswith("/bad/"):
        h = c.url("pages", "")[8:].split(":")[0]
        return c.redir(
            next(l for n, l, _ in BAD_LOC if n == c.path[5:])
            .replace("{G}", h + c.at("pages"))
            .replace("{H}", h)
        )
    c.head(404, "Content-Length: 9")
    c.send("Not Found")


FLOOD = ("alertflood", "ccsflood")


def flood(tag):
    """one connection (fd 0) that never leaves the client waiting, for a minute: warnings in the handshake, or change-cipher records
    after it. The library skips both and reads on."""
    k = socket.socket(fileno=os.dup(0))
    end = time.time() + 60
    b = b"\x15\x03\x03\x00\x02\x01\x5a" * 3000
    if tag == "alertflood":
        k.recv(4096)
    else:
        t = context(tag).wrap_socket(socket.socket(fileno=0), server_side=True)
        b = b"\x14\x03\x03\x00\x01\x01" * 3000
    while time.time() < end:
        k.sendall(b)


class World:
    """every server at once; wide: on all addresses of the machine (only in a network of its own)"""

    def __init__(s, wide=False, v6only=False):
        s.lock = threading.Lock()
        s.log, s.count, s.asked, s.touched, s.held, s.hello = {}, {}, {}, [], [], []
        s.wide, s.v6only = wide, v6only
        s.ctx = {
            tag: None if 8460 <= port < 8470 or tag in FLOOD else context(tag)
            for tag, port in PORT.items()
        }
        dead = lambda tag, v6: tag == "deadall" or tag == ("dead6" if v6 else "dead4")
        for tag, port in PORT.items():  # each at its own port
            if port < 1024 or tag == "closed":
                continue
            for v6 in (False, True):
                if tag == "shut6" and v6:
                    continue
                l = s.listen(
                    v6,
                    ("::" if v6 else "") if wide else ("::1" if v6 else "127.0.0.1"),
                    port,
                    0 if dead(tag, v6) else 512,
                )
                if l is not None:
                    threading.Thread(target=s.accept, args=(l, tag), daemon=True).start()
        if not wide:
            return
        for v6 in (
            False,
            True,
        ):  # each at its own address, port 443: the dead ones first, one for all the others (shut6, closed: fetch_test.py's routes)
            for tag in PORT:
                if dead(tag, v6) and not (v6only and not v6):
                    s.listen(v6, (ADDR6 if v6 else ADDR4)[tag], 443, 0)
            threading.Thread(
                target=s.accept,
                args=(s.listen(v6, "::" if v6 else "", 443, 512), None),
                daemon=True,
            ).start()
            threading.Thread(
                target=s.accept,
                args=(s.listen(v6, "::" if v6 else "", OTHER, 64), None),
                daemon=True,
            ).start()
            for port in (21, 80, 3128, 8080):
                threading.Thread(
                    target=s.accept,
                    args=(s.listen(v6, "::" if v6 else "", port, 64), "never"),
                    daemon=True,
                ).start()  # nobody has any business here

    def listen(s, v6, a, port, queue):
        fam = socket.AF_INET6 if v6 else socket.AF_INET
        l = socket.socket(fam, socket.SOCK_STREAM)
        l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if port == 443:
            l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            l.setsockopt(
                socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP, 78 if v6 else 15, 1
            )  # an address of its own beside the one for all (FREEBIND: it is on no interface)
        if v6:
            l.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        l.bind((a, port))
        l.listen(queue)
        s.held.append(l)
        if queue:
            return l
        for _ in range(
            4
        ):  # dead: a full queue nobody empties, so the kernel answers no further call
            f = socket.socket(fam, socket.SOCK_STREAM)
            f.setblocking(False)
            f.connect_ex((a or ("::1" if v6 else "127.0.0.1"), port))
            s.held.append(f)

    def accept(s, l, tag):
        port = l.getsockname()[1]
        while True:
            try:
                c, _ = l.accept()
            except OSError:
                time.sleep(0.05)
                continue
            local = c.getsockname()[0]
            if tag == "never" or not public(local) and local not in ("127.0.0.1", "::1"):
                s.touched.append((local, port))
            threading.Thread(
                target=s.serve, args=(c, tag or tag_of(local), local, port), daemon=True
            ).start()

    def through(s, sock, tag):
        """TLS over a bad line: single bytes, slow ones, or one that ends inside a TLS record"""
        a, b = socket.socketpair()
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        limit = 200000 if tag in ("midrecord", "midstall") else None

        def up():
            try:
                while d := sock.recv(65536):
                    a.sendall(d)
            except OSError:
                pass
            try:
                a.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        def down():
            n = 0
            try:
                while d := a.recv(4096):
                    if limit:
                        sock.sendall(d[: limit - n])
                        n += len(d)
                        if n >= limit:
                            if tag == "midstall":
                                time.sleep(60)
                            break
                    elif tag == "drip" or n < 6000:
                        for i in range(len(d)):
                            sock.sendall(d[i : i + 1])
                            n += 1
                            time.sleep(0.4 if tag == "drip" else 0)
                    else:
                        sock.sendall(d)
            except OSError:
                pass
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            sock.close()
            a.close()

        for f in (up, down):
            threading.Thread(target=f, daemon=True).start()
        return b

    def serve(s, sock, tag, local, port):
        try:
            sock.settimeout(70)
            ctx = s.ctx[tag] if tag in s.ctx else None
            name = tag
            if tag in ("mute6", "slam6") and ":" in local:
                tag = tag[:-1]  # IPv6 takes the call and that is all; IPv4 is a good server
            if tag == "never":
                return
            if tag == "slam":
                return
            if (
                tag in FLOOD
            ):  # a program of its own: here the other servers' work would leave gaps in it
                sock.setblocking(True)
                return subprocess.Popen(
                    [sys.executable, "-B", os.path.abspath(__file__), "flood", tag],
                    stdin=sock.fileno(),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                ).wait()
            if tag in ("mute", "garbage", "plain", "stallshake", "alert", "sni"):
                if tag != "mute":
                    hello = sock.recv(4096)
                if tag == "sni":
                    s.hello.append(hello)
                    return
                sock.sendall(
                    {
                        "mute": b"",
                        "garbage": PKG[:5000],
                        "plain": b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
                        "stallshake": b"\x16\x03\x03\x00\x7a\x02\x00\x00\x76\x03\x03",
                        "alert": b"\x15\x03\x03\x00\x02\x02\x28",
                    }[tag]
                )
                if tag in ("mute", "stallshake"):
                    time.sleep(60)
                return
            tag = name
            if tag in ("crumbs", "drip", "midrecord", "midstall"):
                sock = s.through(sock, tag)
                sock.settimeout(70)
                ctx = ctx or context(tag)
            if tag == "drip":
                ctx = context("pages")
            t = ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False)
            sock = t
            t.do_handshake()
            c = Conn(s, t, tag, local)
            c.port = port
            b = b""
            while b"\r\n\r\n" not in b and len(b) < 65536:
                d = t.recv(65536)
                if not d:
                    break
                b += d
            s.request(c, b, t.version())
            # whoever leads the normal program to this machine itself or to a port nobody named did wrong (its names start with n; an address has no label)
            if (
                s.wide
                and (local in ("127.0.0.1", "::1") or port not in (443, OTHER))
                and c.id[:1] != "t"
            ):
                s.touched.append((local, port))
            if route(c) is not RUDE:
                t.settimeout(5)
                t.unwrap()
        except (OSError, ValueError, ssl.SSLError):
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def request(s, c, b, version):
        lines = b.split(b"\r\n\r\n")[0].decode("latin1").split("\r\n")
        w = lines[0].split(" ")
        c.path, _, c.query = (w[1] if len(w) > 1 else "").partition("?")
        c.hdr = [tuple(l.split(": ", 1)) if ": " in l else (l, "") for l in lines[1:]]
        c.host = c.get("host") or ""
        m = re.match(r"([tnv]\d+)\.", c.host)
        c.id = m[1] if m else ""
        with s.lock:
            s.log.setdefault(c.id or c.local, []).append(
                dict(
                    tag=c.tag,
                    local=c.local,
                    port=c.port,
                    raw=b,
                    line=lines[0],
                    path=c.path,
                    query=c.query,
                    hdr=c.hdr,
                    host=c.host,
                    tls=version,
                    at=time.time(),
                )
            )


def dns(w, addr=("127.0.0.1", 53)):
    """names for a test: LABEL.anything.test. a7f000001 / q<32 hex> before .addr.test: that very address"""
    v6 = ":" in addr[0]
    k = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    k.bind(addr)

    def answer(name, qt):
        l = name.lower().split(".")
        a4, a6 = [], []
        with w.lock:
            n = w.asked[(name.lower(), qt)] = w.asked.get((name.lower(), qt), 0) + 1
        if l[-1] != "test" or len(l) < 2 or l[-2] == "none":
            return 3, []
        if l[-2] == "silent":
            return None, []
        if l[-2] == "failing":
            return 2, []
        for x in l[
            1:-2
        ]:  # v6servfail.pages.test: a name server that cannot do one of the two questions
            m = re.fullmatch("v([46])(formerr|servfail|notimp|refused|drop)", x)
            if m and qt == (1 if m[1] == "4" else 28):
                return dict(formerr=1, servfail=2, notimp=4, refused=5, drop=None)[m[2]], []
        if l[-2] == "addr":
            a4 = [bytes.fromhex(x[1:]) for x in l if re.fullmatch("a[0-9a-f]{8}", x)]
            a6 = [bytes.fromhex(x[1:]) for x in l if re.fullmatch("q[0-9a-f]{32}", x)]
        elif l[-2] == "rebind":
            a4 = [socket.inet_aton(PUB4 if n == 1 else "127.0.0.1")]
        else:
            t = l[0][:1] == "t"
            if l[-2] != "only6":
                a4 = [socket.inet_aton("127.0.0.1" if t else ADDR4.get(l[-2], PUB4))]
            if l[-2] != "only4":
                a6 = [socket.inet_pton(socket.AF_INET6, "::1" if t else ADDR6.get(l[-2], PUB6))]
        if w.v6only and a4 and not a6:
            a6 = [bytes.fromhex("0064ff9b0000000000000000") + x for x in a4]  # DNS64
        return 0, a4 if qt == 1 else a6 if qt == 28 else []

    def loop():
        while True:
            try:
                q, frm = k.recvfrom(2048)
                i, name = 12, []
                while q[i]:
                    name.append(q[i + 1 : i + 1 + q[i]].decode("latin1"))
                    i += 1 + q[i]
                qt = struct.unpack(">H", q[i + 1 : i + 3])[0]
                rc, rr = answer(".".join(name), qt)
                if rc is None:
                    continue
                k.sendto(
                    q[:2]
                    + struct.pack(">HHHHH", 0x8580 | rc, 1, len(rr), 0, 0)
                    + q[12 : i + 5]
                    + b"".join(struct.pack(">HHHIH", 0xC00C, qt, 1, 0, len(r)) + r for r in rr),
                    frm,
                )
            except (OSError, IndexError, struct.error):
                pass

    threading.Thread(target=loop, daemon=True).start()


if __name__ == "__main__":
    if sys.argv[1:2] == ["flood"]:
        flood(sys.argv[2])
    World()
    print(
        "\n".join(
            "https://%s.test:%d/" % (t, p) for t, p in PORT.items() if p > 1024 and t != "closed"
        )
        + "\n"
        + " ".join(sorted(ROUTES)),
        flush=True,
    )
    time.sleep(1e9)
