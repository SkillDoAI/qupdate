#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
"""terminal_test.py QUPDATE [QUPDATE-FAULT] -- pass phrases typed at a terminal: it has to hide them, take
them whole or not at all, and be as it was afterwards, whichever system call fails."""

import os, pty, re, select, signal, subprocess, sys, tempfile, time

prog, *faulty = (os.path.abspath(p) for p in sys.argv[1:3])
os.environ.pop("QU_PASSPHRASE", None)
PASS = b"a long enough pass phrase"
failed = []


def run(args, answers, prog=prog, prompt=b": "):
    """Runs the program at a terminal of its own; (exit code, what was on the screen, echo is on)."""
    pid, fd = pty.fork()
    if not pid:
        os.execv("/bin/sh", ["sh", "-c", '"$0" "$@"; r=$?; echo; stty -a; exit $r', prog] + args)
    screen, end = b"", time.time() + 60
    answers = list(answers)
    status = None
    while time.time() < end:
        if select.select([fd], [], [], 0.05)[0]:
            try:
                screen += os.read(fd, 4096)
            except OSError:
                pass
        if answers and screen.count(prompt) >= answers[0][0]:
            time.sleep(0.05)
            os.write(fd, answers.pop(0)[1])
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            break
    else:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        status = 99 << 8
    while select.select([fd], [], [], 0.05)[0]:
        try:
            more = os.read(fd, 4096)
        except OSError:
            break
        if not more:
            break
        screen += more
    os.close(fd)
    return os.waitstatus_to_exitcode(status), screen, bool(re.search(rb"[ \n]echo[ ;]", screen))


def check(what, ok, more=""):
    print("PASS" if ok else "FAIL", what, "" if ok else more)
    if not ok:
        failed.append(what)


with tempfile.TemporaryDirectory() as d:
    os.chdir(d)
    code, screen, echo = run(["newkey", "a"], [(1, PASS + b"\n"), (2, PASS + b"\n")])
    check("a key is made", code == 0 and os.path.exists("a.key"), (code, screen))
    check("nothing typed is shown", PASS not in screen, screen)
    check("echo is back", echo)
    code, screen, echo = run(["checkkey", "a.key"], [(1, PASS + b"\n")])
    check("and opens", code == 0, (code, screen))
    code, screen, echo = run(["checkkey", "a.key"], [(1, b"another pass phrase, wrong\n")])
    check("not with another one", code == 1 and echo, (code, screen))
    code, screen, echo = run(["newkey", "b"], [(1, PASS + b"\n"), (2, PASS + b"!\n")])
    check("two that differ", code == 1 and echo and not os.path.exists("b.key"), (code, screen))
    code, screen, echo = run(["newkey", "b"], [(1, b"half of\x03")])
    check("Ctrl-C", code == 1 and echo and not os.path.exists("b.key"), (code, screen))
    code, screen, echo = run(["newkey", "b"], [(1, b"short\n")])
    check("a short one", code == 1 and echo and b"too short" in screen, (code, screen))
    os.environ["QU_PASSPHRASE"] = ""  # empty: as if it weren't set
    code, screen, echo = run(["checkkey", "a.key"], [(1, PASS + b"\n")])
    check("an empty variable doesn't count", code == 0, (code, screen))
    hit = 0
    for n in range(1, 60) if faulty else ():
        os.environ["QU_FAULT"], os.environ["QU_FAULT_AS"] = str(n), "error"
        code, screen, echo = run(
            ["checkkey", "a.key"], [(1, PASS + b"\n")], *faulty, prompt=b"for a.key: "
        )
        if b"[fault: " not in screen:
            break
        hit += b"tcsetattr" in screen
        said = b"may still hide" in screen
        check("call %d fails" % n, code in (0, 1) and (echo or said), screen)
    check("the terminal's too", hit == 2 or not faulty, hit)
    r = subprocess.run([prog, "checkkey", "a.key"], capture_output=True, start_new_session=True)
    check("no terminal", r.returncode == 1 and b"there is no terminal" in r.stderr, r)
    if sys.platform == "linux":  # (others take no line this long)
        long = b"0123456789abcdef" * 80
        code, screen, echo = run(["newkey", "c"], [(1, long + b"\n"), (2, long + b"\n")])
        check(
            "one that is too long is refused, not cut",
            code == 1 and echo and b"too long" in screen and not os.path.exists("c.key"),
            (code, screen),
        )
    os.chdir("/")
sys.exit(bool(failed))
