#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
"""must_check.py CC [FLAG]... -- does the compiler complain wherever the answer of a public function is
ignored, and at a policy macro that would mean something else than it says?"""

import os, re, subprocess, sys

include = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "include")
HEADERS = ("qupdate.h", "qupdate_sign.h", "qupdate_fetch.h")
FLAGS = ["-std=c11", "-I" + include, "-c", "-o", os.devnull, "-Werror=unused-result", "-xc", "-"]
failed = 0


def compiles(body):
    code = (
        "".join('#include "%s"\n' % h for h in HEADERS)
        + "void f(void);\nvoid f(void) { %s; }\n" % body
    )
    r = subprocess.run(sys.argv[1:] + FLAGS, input=code, capture_output=True, text=True)
    return r.returncode == 0, "unused" in r.stderr, r.stderr


calls = []
for h in HEADERS:
    with open(os.path.join(include, h)) as f:
        text = re.sub(r"/\*.*?\*/", "", f.read(), flags=re.S)
    for kind, name, args in re.findall(r"([\w *]+?)\b(qu_\w+)\(([^;{]*)\);", text):
        if "void" not in kind.split() and "char" not in kind.split():
            calls.append(
                (name, "%s(%s)" % (name, ", ".join("0" for a in args.split(",") if a != "void")))
            )
for name, call in calls:
    ok, _, err = compiles("if (%s) {}" % call)
    ignored, complained, _ = compiles(call)
    if not ok or ignored or not complained:
        print("FAIL", name, err)
        failed += 1
check_c = [os.path.join(include, "..", "src", "check.c"), "-I" + include, "-std=c11"]
for macros, wanted in (
    ("", True),
    ("-DQU_REQUIRE_MLDSA87_ONLY", True),
    ("-DQU_REQUIRE_SLHDSA_ONLY=1", True),
    ("-DQU_REQUIRE_BOTH", True),
    ("-DQU_REQUIRE_BOTH=0", False),
    ("-DQU_REQUIRE_MLDSA87_ONLY=0", False),
    ("-DQU_REQUIRE_SLHDSA_ONLY=0", False),
    ("-DQU_REQUIRE_P256_ONLY", False),  # 0.1 and 0.2
    ("-DQU_REQUIRE_MLDSA65_ONLY", False),
    ("-DQU_REQUIRE_MLDSA87_ONLY -DQU_REQUIRE_SLHDSA_ONLY", False),
):
    r = subprocess.run(
        sys.argv[1:] + macros.split() + ["-fsyntax-only"] + check_c, capture_output=True, text=True
    )
    if (r.returncode == 0) != wanted or not wanted and "QU_" not in r.stderr:
        print("FAIL", macros, r.stderr)
        failed += 1
print("%d functions, %d failed" % (len(calls), failed))
sys.exit(bool(failed) or len(calls) < 15)
