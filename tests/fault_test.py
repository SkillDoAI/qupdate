#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
"""fault_test.py QUPDATE QUPDATE-FAULT QUPDATE-NOMEM QUPDATE-DEEP [QUPDATE-DEEP_OPENSSL] -- each system call the program makes fails once,
one run for each, and in QUPDATE-DEEP each step of the library. Whatever it is: success is only said when the result is whole, no file is left half written,
what was there before is still there, and no scraps stay behind."""

import base64, fcntl, hashlib, os, re, shutil, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor, TimeoutError

good, faulty, nomem, deep, *deep_openssl = (os.path.abspath(p) for p in sys.argv[1:])
os.environ["QU_PASSPHRASE"] = "a long pass phrase, for tests"
os.environ["ASAN_OPTIONS"] = "detect_leaks=0:exitcode=99"  # (1 is "refused")
os.environ["UBSAN_OPTIONS"] = "exitcode=99"
REL = ["--release", "app", "1.0", "any"]


def run(prog, args, cwd, **env):
    return subprocess.run(
        [prog] + args,
        cwd=cwd,
        env=dict(os.environ, **env),
        capture_output=True,
        stdin=subprocess.DEVNULL,
        timeout=180,
    )


def read(*path):
    with open(os.path.join(*path), "rb") as f:
        return f.read()


def must(ok, what):
    if not ok:
        sys.exit("fault_test: can't begin: %s" % (what,))


def do(args, cwd, prog=good):
    r = run(prog, args, cwd)
    must(r.returncode == 0, r)


base = tempfile.mkdtemp()
for name in "one", "two":  # (its keys open fast)
    do(["newkey", name], base, deep)
do(["keys", "keys", "one.pub"], base)
for name, data in (("app", b"x" * 100000), ("note", b"hello\n")):
    with open(os.path.join(base, name), "wb") as f:
        f.write(data)
do(["sign", "--key", "one.key"] + REL + ["app"], base)
os.rename(base + "/app.sig", base + "/signed.sig")
shutil.copy(base + "/app", base + "/signed")
shutil.copy(base + "/note", base + "/noted")
do(["sign", "--key", "one.key", "noted"], base)


def records(blob, at, head):
    """what a signature (QUS1) or key (QUK1) holds: {kind: data}"""
    found = {}
    while at < len(blob):
        kind = int.from_bytes(blob[at : at + 2], "big")
        n = int.from_bytes(blob[at + head - 4 : at + head], "big")
        found[kind] = blob[at + head : at + head + n]
        at += head + n
    return found


# as a key service would give them: raw signatures, and public keys in DER
sig = read(base, "signed.sig")
raw = records(sig[sig.index(b"QUS1") :], 8, 14)
pub = records(base64.b64decode(b"".join(read(base, "one.pub").splitlines()[1:-1])), 12, 6)
der = {
    2: "308207b2300b0609608648016503040312038207a100",
    3: "3076301006072a8648ce3d020106052b81040022036200",
}
must(sorted(raw) == sorted(pub) == [2, 3], (raw.keys(), pub.keys()))
for kind in raw:
    with open(base + "/raw%d" % kind, "wb") as f:
        f.write(raw[kind])
    with open(base + "/der%d" % kind, "wb") as f:
        f.write(bytes.fromhex(der[kind]) + pub[kind])
# and what an earlier tosign left
shutil.copy(base + "/app", base + "/old")
do(["tosign", "--pub", "one.pub", "--release", "app", "0.9", "any", "old"], base)
# and half a signature, for attach --add
shutil.copy(base + "/app", base + "/half")
do(["attach", "--pub", "one.pub"] + REL + ["half", "p-384=raw3"], base)
BEFORE = {n: read(base, n) for n in os.listdir(base)}

with tempfile.TemporaryDirectory() as d:  # what there is to sign is the same every time
    shutil.copytree(base, d, dirs_exist_ok=True)
    do(["tosign", "--pub", "one.pub"] + REL + ["app"], d)
    TO_SIGN = {f: read(d, f) for f in os.listdir(d) if f not in BEFORE}
must(
    len(TO_SIGN) == 4
    and [len(TO_SIGN[f]) for f in ("app.p-384.digest", "app.ml-dsa-65.digest")] == [48, 64],
    TO_SIGN.keys(),
)
SHA384 = hashlib.sha384(TO_SIGN["app.p-384.message"]).digest()
must(TO_SIGN["app.p-384.digest"] == SHA384, "the digest for P-384 is another one")
# ML-DSA's "external mu", as FIPS 204 has it (no context), worked out by somebody else
MU = hashlib.shake_256(
    hashlib.shake_256(pub[2]).digest(64) + b"\0\0" + TO_SIGN["app.ml-dsa-65.message"]
).digest(64)
must(TO_SIGN["app.ml-dsa-65.digest"] == MU, "the digest for ML-DSA is another one")


def is_ok(d, args):
    return run(good, args, d).returncode == 0


# name: arguments, the files it writes, is the result whole?
WORK = {
    "newkey": (
        ["newkey", "new"],
        ["new.key", "new.pub"],
        lambda d: is_ok(d, ["checkkey", "new.key", "new.pub"]),
    ),
    "checkkey": (["checkkey", "one.key", "one.pub"], [], None),
    "sign a release": (
        ["sign", "--key", "one.key"] + REL + ["app"],
        ["app.sig"],
        lambda d: is_ok(d, ["verify", "--pub", "one.pub"] + REL + ["app"]),
    ),
    "sign a file": (
        ["sign", "--key", "one.key", "note"],
        ["note.sig"],
        lambda d: is_ok(d, ["verify", "--pub", "one.pub", "note"]),
    ),
    "add a signature": (
        ["sign", "--add", "--key", "two.key"] + REL + ["signed"],
        ["signed.sig"],
        lambda d: all(
            is_ok(d, ["verify", "--pub", p] + REL + ["signed"]) for p in ("one.pub", "two.pub")
        ),
    ),
    "add to a file's": (
        ["sign", "--add", "--pub", "one.pub", "--key", "two.key", "noted"],
        ["noted.sig"],
        lambda d: all(is_ok(d, ["verify", "--pub", p, "noted"]) for p in ("one.pub", "two.pub")),
    ),
    "show a key": (["show", "one.pub"], [], None),
    "verify": (["verify", "--keys", "keys"] + REL + ["signed"], [], None),
    "keys": (
        ["keys", "keys", "one.pub", "two.pub"],
        ["keys"],
        lambda d: is_ok(d, ["show", "keys"]) and len(read(d, "keys")) > 4000,
    ),
    "keys --c-array": (
        ["keys", "keys.h", "--c-array", "k", "one.pub"],
        ["keys.h"],
        lambda d: read(d, "keys.h").endswith(b"\n};\n#endif\n"),
    ),
    "show": (["show", "signed.sig"], [], None),
    "tosign": (
        ["tosign", "--pub", "one.pub"] + REL + ["app"],
        ["app.%s.%s" % (k, w) for k in ("p-384", "ml-dsa-65") for w in ("digest", "message")],
        lambda d: all(read(d, f) == data for f, data in TO_SIGN.items()),
    ),
    "tosign again": (
        ["tosign", "--pub", "one.pub"] + REL + ["old"],
        [f.replace("app", "old") for f in TO_SIGN],
        lambda d: all(
            os.path.exists(d + "/" + f.replace("app", "old"))
            and read(d, f.replace("app", "old")) == data
            for f, data in TO_SIGN.items()
        ),
    ),
    "attach": (
        ["attach", "--pub", "one.pub"] + REL + ["app", "p-384=raw3", "ml-dsa-65=raw2"],
        ["app.sig"],
        lambda d: is_ok(d, ["verify", "--pub", "one.pub"] + REL + ["app"]),
    ),
    "add with attach": (
        ["attach", "--add", "--pub", "one.pub"] + REL + ["half", "ml-dsa-65=raw2"],
        ["half.sig"],
        lambda d: is_ok(d, ["verify", "--pub", "one.pub"] + REL + ["half"]),
    ),
    "makepub": (
        ["makepub", "new.pub", "p-384=der3", "ml-dsa-65=der2"],
        ["new.pub"],
        lambda d: read(d, "new.pub") == BEFORE["one.pub"],
    ),
}
failed, faults, hidden, CALLS = [], 0, 0, {}
LIB = {"QU_FAULT_CALL": "lib:"}
OPENSSL = dict(LIB, WITH="openssl")  # (each step of ours with OpenSSL instead)
OLD = {"QU_FAULT_OLD": "1"}  # an old kernel: random numbers come from a file


def program(env):
    return faulty if env is None else deep_openssl[0] if "WITH" in env else deep


def attempt(what, how, n, env=None):
    """The fault's name, and what is wrong with the outcome."""
    args, writes, whole = WORK[what]
    d = tempfile.mkdtemp()
    try:
        for name, data in BEFORE.items():
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
        r = run(program(env), args, d, QU_FAULT=str(n), QU_FAULT_AS=how, **env or {})
        err = r.stderr.decode(errors="replace")
        said = r.stdout.decode(errors="replace") + err
        if r.returncode not in (0, 1):  # a crash, whether it got as far as the fault or not
            return "no fault yet", "exit %d: %s" % (r.returncode, err[-300:]), 0
        if "[fault: " not in err:
            return None, None, 0
        fault = err.split("[fault: ")[1].split("]")[0]
        now = {f: read(d, f) for f in os.listdir(d)}
        wrong = []
        blamed = re.search("damaged|doesn't (sign|belong)|not signed|pass phrase", said)
        # (a text that can't be decoded does mean a bad file)
        if env is not None and r.returncode and blamed and "base64_decode" not in fault:
            wrong.append("blames a file or a key: " + said)
        if r.returncode == 1 and said.count("\n") < 2:
            wrong.append("no word about it")
        if r.returncode == 0 and whole and not whole(d):
            wrong.append("said it was done, and it isn't")
        if fault.startswith("flock") and what.startswith(("add ", "tosign")):
            if not r.returncode or "can't be locked" not in err:
                wrong.append("went on without the lock")
            if now != BEFORE:
                wrong.append("and changed something")
        if (
            env is None  # (where a call stands is known of this build only)
            and what.startswith(("sign", "attach"))
            and re.match("open|flock", fault)
            and not r.returncode
        ):
            # (1: whether 0, 1 and 2 are open. After the renaming: the folder, to have that on the disk)
            if 1 < n <= CALLS[what].index("rename") and "can't be locked" not in err:
                wrong.append("no word that it isn't locked")
        if what == "tosign again":  # some may be missing, but old and new are never side by side
            new = [now[f] == TO_SIGN[f.replace("old", "app")] for f in writes if f in now]
            if any(new) and not all(new):
                wrong.append("files of two runs: %s" % sorted(now))
            for f in writes:
                # (they go right before the renaming, when all the new ones are there)
                if n > CALLS[what].index("rename") - len(writes):
                    now.setdefault(f, BEFORE[f])
                if now.get(f) == TO_SIGN[f.replace("old", "app")]:
                    now[f] = BEFORE[f]
        if fault.startswith("fsync") and "fsync" not in CALLS[what][n:]:  # the last: the folder
            if r.returncode or "the disk failed" not in err:
                wrong.append("no word that the disk failed")
        if fault.startswith("fflush") and whole and not whole(d):
            wrong.append("finished files are gone")
        for f in set(now) | set(BEFORE):
            if f not in BEFORE and f not in writes:
                wrong.append("left behind: " + f)
            elif f in BEFORE and now.get(f) != BEFORE[f] and not (f in writes and whole(d)):
                wrong.append("harmed: " + f)
        if r.returncode and what != "tosign":  # (some may be missing: its exit code tells)
            new = [f for f in writes if f in now and f not in BEFORE]
            if new and not whole(d):
                wrong.append("half of it is there: " + ", ".join(new))
        return fault, "; ".join(wrong), r.returncode == 0
    finally:
        shutil.rmtree(d)


def calls(what, env=None):
    with tempfile.TemporaryDirectory() as d:
        shutil.copytree(base, d, dirs_exist_ok=True)
        args, _, whole = WORK[what]
        r = run(program(env), args, d, QU_FAULT="-1", **env or {})
        names = r.stderr.decode().split("[calls: ")[1:]
        must(r.returncode == 0 and (len(names) > 5 or env) and (not whole or whole(d)), (what, r))
        names = [c.split("]")[0] for c in names]
        if env is None:
            CALLS[what] = names
        return names


def in_a_row(job):
    """Whatever is said then: it is never "done" when it isn't, and never a crash"""
    what, env, n, how, row = job
    args, _, whole = WORK[what]
    with tempfile.TemporaryDirectory() as d:
        shutil.copytree(base, d, dirs_exist_ok=True)
        more = dict(env or {}, QU_FAULT=str(n), QU_FAULT_AS=how, QU_FAULT_FOR=str(row))
        r = run(program(env), args, d, **more)
        if r.returncode not in (0, 1) or not r.returncode and whole and not whole(d):
            return job, r
    return None


def odd_signatures():
    """--add to a .sig that is no good: refused, and it stays as it is"""
    sig, wrong = BEFORE["noted.sig"], []
    first = 14 + int.from_bytes(sig[18:22], "big")  # its first record, now with 3 bytes in it
    short = sig[8:18] + (3).to_bytes(4, "big") + sig[22:25] + sig[8 + first :]
    for what, odd in (
        ("damaged", b"QUS1" + (8 + len(short)).to_bytes(4, "big") + short),
        ("too large", b"x" * 65600),
    ):
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(base, d, dirs_exist_ok=True)
            with open(d + "/noted.sig", "wb") as f:
                f.write(odd)
            r = run(good, WORK["add to a file's"][0], d)
            if r.returncode != 1 or what not in r.stderr.decode() or read(d, "noted.sig") != odd:
                wrong.append((what, r))
    return wrong


def closed_streams():
    """Started without stdin, stdout or stderr, and nothing can be opened in their place"""
    wrong = []
    for fd in "012":
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run(
                ["sh", "-c", 'exec "$0" "$@" %s>&-' % fd, faulty, "newkey", "k"],
                cwd=d,
                env=dict(os.environ, QU_FAULT="1", QU_FAULT_CALL="open"),
                capture_output=True,
                stdin=subprocess.DEVNULL,
            )
            told = fd == "2" or b"have to be open" in r.stderr
            if r.returncode != 1 or not told or os.listdir(d):
                wrong.append((fd, r))
    return wrong


def tosign_waits():
    """tosign while another program has the lock on FILE: two at once would mix their files"""
    with tempfile.TemporaryDirectory() as d:
        shutil.copytree(base, d, dirs_exist_ok=True)
        with open(d + "/old", "rb") as f, ThreadPoolExecutor(1) as one:
            fcntl.flock(f, fcntl.LOCK_EX)
            r = one.submit(run, good, WORK["tosign again"][0], d)
            try:
                r.result(2)
            except TimeoutError:
                pass
            early = r.done()
            fcntl.flock(f, fcntl.LOCK_UN)
            code = r.result().returncode
        return not early and code == 0 and WORK["tosign again"][2](d)


def changed_while_held(args):
    """FILE changes while we wait for the lock on it: what is signed is what it holds then"""
    with tempfile.TemporaryDirectory() as d:
        shutil.copytree(base, d, dirs_exist_ok=True)
        with open(d + "/signed", "rb+") as f, ThreadPoolExecutor(1) as one:
            fcntl.flock(f, fcntl.LOCK_EX)
            r = one.submit(run, good, args, d)
            time.sleep(1)
            f.write(b"another one")
            f.flush()
            fcntl.flock(f, fcntl.LOCK_UN)
            r = r.result()
        return (r.returncode == 1 and b"something else" in r.stderr) or r


def held(seconds):
    """--add while another program has the lock on FILE for so long"""
    with tempfile.TemporaryDirectory() as d:
        shutil.copytree(base, d, dirs_exist_ok=True)
        with open(d + "/signed", "rb") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            with ThreadPoolExecutor(1) as one:
                r = one.submit(run, good, WORK["add a signature"][0], d)
                try:
                    r.result(seconds)
                except TimeoutError:
                    pass
                early, same = r.done(), read(d, "signed.sig") == BEFORE["signed.sig"]
                fcntl.flock(f, fcntl.LOCK_UN)
                r = r.result()
        if seconds > 30:  # it gave up
            ok = early and same and r.returncode == 1 and b"signed by another run" in r.stderr
        else:
            ok = not early and same and not r.returncode and WORK["add a signature"][2](d)
        return ok or (seconds, early, same, r)


NO_MEMORY = {  # what is asked for, each how many-th allocation fails, how often at least
    "show": (["show", "one.pub"], 1, 5),
    "show a secret key": (["show", "one.key"], 1, 2),
    "verify": (["verify", "--pub", "one.pub"] + REL + ["signed"], 1, 15),
    "checkkey": (["checkkey", "one.key", "one.pub"], 13, 5),
    "add": (["sign", "--add", "--pub", "one.pub", "--key", "two.key", "noted"], 13, 5),
}


def no_memory(what):
    """The library has no memory once: no success, and nothing is blamed on the files or the keys"""
    args, step, least = NO_MEMORY[what]
    hit, wrong = 0, []
    for n in range(1, 100000, step):
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(base, d, dirs_exist_ok=True)
            r = run(nomem, args, d, QU_NOMEM=str(n))
            said = (r.stdout + r.stderr).decode()
            if "[no memory]" not in said:
                if r.returncode:
                    wrong.append("%s: %s" % (what, r))
                break
            hit += 1
            honest = re.search("it failed .memory|out of memory|can't be checked here", said)
            if r.returncode != 1 or not honest or re.search("damaged|doesn't|belongs", said):
                wrong.append("%s, allocation %d: exit %d, %s" % (what, n, r.returncode, said))
    if hit < least:
        wrong.append("%s: only %d allocations failed, not %d" % (what, hit, least))
    return hit, wrong


waits = ThreadPoolExecutor(2)
waiting = [waits.submit(held, seconds) for seconds in (1, 150)] + [
    waits.submit(tosign_waits),
    waits.submit(changed_while_held, WORK["add a signature"][0]),
    waits.submit(
        changed_while_held,
        WORK["attach"][0][:1] + ["--add"] + WORK["attach"][0][1:-3] + ["signed", "p-384=raw3"],
    ),
]  # (it gives up after 30 or, on a busy machine, more)
with ThreadPoolExecutor(max(4, (os.cpu_count() or 4) // 2)) as pool:
    memory = pool.map(no_memory, NO_MEMORY)
    jobs = [
        (what, how, n)
        for what, count in zip(WORK, pool.map(calls, WORK))
        for n, call in enumerate(count, 1)
        for how in (
            ("error", "eintr", "short")
            if call.startswith(("write", "read"))
            else ("error", "access")
            if call.startswith(("open", "fopen", "fstat", "flock", "rename", "unlink"))
            else ("error",)
        )
    ]
    kinds = {}
    for env in (LIB, OLD, OPENSSL)[: 2 + len(deep_openssl)]:
        some = ("verify", "checkkey", "sign a release") if env is OPENSSL else WORK
        for what, count in zip(some, pool.map(lambda w: calls(w, env), some)):
            for n, call in enumerate(count, 1):
                if env is OLD and not call.startswith(("open", "read", "close")):
                    continue
                both = call.startswith(("read", "lib:getrandom"))
                jobs += [
                    (what, how, n, env) for how in ("error", "eintr", "short")[: 3 if both else 1]
                ]
    for (what, how, n, *_), (fault, wrong, went_on) in zip(
        jobs, pool.map(lambda j: attempt(*j), jobs)
    ):
        kinds[how] = kinds.get(how, 0) + bool(fault)
        faults += fault is not None
        hidden += bool(went_on)
        if fault is None and how == "error":
            wrong = "it was counted, and didn't fail"
        if wrong:
            failed.append(wrong)
            print("FAIL %s, call %d (%s): %s" % (what, n, fault, wrong))
    # from one of them on two, or all, fail; or a signal comes again and again
    many = [
        (what, env, n, how, row)
        for env in (None, LIB)
        for what, count in zip(WORK, pool.map(lambda w: calls(w, env), WORK))
        for n, call in enumerate(count, 1)
        for how, row in (("error", 2), ("error", 10**9), ("eintr", 30))
        if how == "error" or call.startswith(("write", "read", "open", "lib:getrandom"))
    ]
    bad = [w for w in pool.map(in_a_row, many) if w]
    failed += bad
    for w in bad[:9]:
        print("FAIL several in a row:", w)
    print("%d times several failed in a row" % len(many))
memory = list(memory)
for hit, wrong in memory:
    failed += wrong
    for w in wrong[:3]:
        print("FAIL no memory,", w)
print("no memory in the library: %d times" % sum(hit for hit, _ in memory))
for w in closed_streams() + odd_signatures():
    failed.append(w)
    print("FAIL without a stream, or with an odd signature:", w)
for w in waiting:
    if w.result() is not True:
        failed.append(w)
        print("FAIL another run has the lock:", w.result())
shutil.rmtree(base)
print("%d faults, %d wrong; the program got round %d of them" % (faults, len(failed), hidden))
print("  ".join("%s: %d" % k for k in sorted(kinds.items())))
# none of them may go missing unseen
least = {"error": 2000, "access": 100, "eintr": 30, "short": 30}
sys.exit(bool(failed) or any(kinds.get(k, 0) < n for k, n in least.items()))
