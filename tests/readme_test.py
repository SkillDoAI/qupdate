"""readme_test.py SOURCE BUILD MBEDTLS MLDSA [CMAKE-OPTION...] - the README's quick start, done as it is
written, in a new folder. Only what comes from the network is there already.

SPDX-License-Identifier: MIT
Copyright (c) 2026 SkillDoAI
"""

import os, re, shlex, shutil, subprocess, sys, tempfile

source, build, mbedtls, mldsa = map(os.path.abspath, sys.argv[1:5])
options = [o for o in sys.argv[5:] if not o.startswith("-DPOINTER")]
with open(os.path.join(source, "README.md")) as f:
    text = f.read()
with open(os.path.join(source, "include/qupdate.h")) as f:
    version = re.search(r'QU_VERSION "(.*?)"', f.read()).group(1)
with open(os.path.join(source, "skills/qupdate/SKILL.md")) as f:
    skill = f.read()
for name, t in ("README", text), ("skill", skill):
    if set(re.findall(r"(?:qupdate-|v)(\d+\.\d+\.\d+)", t)) != {version}:
        sys.exit("the %s names another version than %s" % (name, version))
text = text.split("## Quick start")[1].split("\n## ")[0]
blocks = re.findall(r"```(\w+)\n(.*?)```", text, re.S)
sh = [b for kind, b in blocks if kind == "sh"]
c = [b for kind, b in blocks if kind == "c"]
cmake = [b for kind, b in blocks if kind == "cmake"]
if [len(sh), len(c), len(cmake)] != [4, 2, 1]:
    sys.exit("the quick start has other parts now")
work = tempfile.mkdtemp()
os.mkdir(work + "/qupdate")
here = work + "/teapot"
env = dict(
    os.environ,
    PATH=build + ":" + os.environ["PATH"],
    QU_PASSPHRASE="a pass phrase for tests",  # (otherwise it asks)
    ASAN_OPTIONS="detect_leaks=0",
)


def run(script, cwd, want=0, say=""):
    r = subprocess.run(["sh", "-ec", script], cwd=cwd, env=env, capture_output=True, text=True)
    if r.returncode != want or say not in r.stdout + r.stderr:
        sys.exit("%s\nexit %d, and not %r:\n%s%s" % (script, r.returncode, say, r.stdout, r.stderr))
    return r.stdout + r.stderr


def put(name, what):
    with open(os.path.join(here, name), "w") as f:
        f.write(what)


def build_and_run(program, say):
    put("teapot.c", program)
    for made in "teapot", "CMakeFiles/teapot.dir/teapot.c.o":
        os.unlink(here + "/build/" + made)  # (some makes don't see a change in the same second)
    run("cmake --build build -j4", here)
    run("./build/teapot", here, 1, say)


try:
    lines = sh[0].splitlines()
    if lines[1] != "sh examples/release.sh build" or not lines[0].endswith("&& make"):
        sys.exit("step 1 is another one now")
    run("sh examples/release.sh " + shlex.quote(build), source)
    run(sh[1], work + "/qupdate")
    run(sh[2], here)
    put("teapot.c", c[0])
    put("CMakeLists.txt", cmake[0])
    configure, make = sh[3].splitlines()[0].split(" && ")
    more = ["-DFETCHCONTENT_SOURCE_DIR_QUPDATE=" + source, "-DQU_MBEDTLS_DIR=" + mbedtls]
    more += ["-DQU_MLDSA_DIR=" + mldsa, *options]
    configure += "".join(" " + shlex.quote(o) for o in more)
    said = run(configure + " && " + make + " -j4", here)
    if re.search(r"^ld: warning|teapot.*warning:", said, re.M):
        sys.exit("a newcomer would see warnings:\n" + said)
    run(sh[3].splitlines()[1], here, 0, "good: 19 bytes")
    put("teapot-1.4.tar.gz", "imagine an Archive\n")
    run("./build/teapot", here, 1, "refused")
    # step 5; the keys' header twice, as happens in larger programs, and with a name like one of ours
    run("qupdate keys max.h --c-array MAX teapot-1.pub", here)
    whole = c[0].replace(
        '"qupdate.h"', '"qupdate.h"\n#include "qupdate_fetch.h"\n#include "teapot_keys.h"'
    )
    whole = re.sub(
        r"    int result = qu_release_open.*?\n    }\n", lambda _: c[1], whole, flags=re.S
    )
    if "qu_fetch_release" not in whole or "qu_release_open" in whole:
        sys.exit("step 5 doesn't fit into step 4")
    whole = whole.replace("https:", "http:")  # refused, and nobody is asked
    use = "\nint uses_max[sizeof MAX > 1000 ? 1 : -1];\n"
    for program in ('#include "max.h"\n' + whole + use, whole + '\n#include "max.h"' + use):
        build_and_run(program, "no update: options or an address")
    # the code for coding agents
    run("qupdate keys app_keys.h --c-array APP_KEYS teapot-1.pub", here)
    main = 'int main(void)\n{\n    FILE *f;\n    return get_update("http://a/b", "1.5", "new", &f) != 0;\n}\n'
    build_and_run(
        re.search(r"```c\n(.*?)```", skill, re.S).group(1) + main, "no update: options or"
    )
    print("the quick start works")
finally:
    shutil.rmtree(work)
