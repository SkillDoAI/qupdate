#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
"""coverage.py LINES BRANCHES WHOLE BUILD... -- how much of our own code did the tests in these build folders
run? (Not of mbedTLS, mldsa-native and slhdsa-c.) The programs there were built for it by `make coverage`, and
left what they saw in BUILD/runs since BUILD/begin was written. Prints the lines nobody came by, the
lines with a way not taken, and the shares: of all together, and of each crypto library and policy by
its own test_check alone. WHOLE is what Codecov shows: lines with every
way taken. Fails if that is less than LINES, BRANCHES or WHOLE percent of all, or less than EACH
for one library and policy. Code for another
system or compiler is in none of the numbers; it is listed as "not built here"."""

import glob, os, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

EACH = 97, 70  # of a library's file, by its own test_check: percent of lines, of branches
least, builds = [float(a) for a in sys.argv[1:4]], sys.argv[4:]
top = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sources = sorted(glob.glob(top + "/src/*.[ch]") + glob.glob(top + "/tool/*.c"))


def llvm(name, *args):
    tool = shutil.which(name) or shutil.which(name, path="/opt/homebrew/opt/llvm/bin")
    if not tool:
        sys.exit("coverage.py: no " + name)
    r = subprocess.run([tool, *args], capture_output=True, text=True)
    if r.returncode:
        sys.exit("%s: %s" % (name, r.stderr[-2000:]))
    return r.stdout


def is_program(path):
    if not os.path.isfile(path) or not os.access(path, os.X_OK):
        return False
    with open(path, "rb") as f:
        return f.read(4) in (b"\x7fELF", b"\xcf\xfa\xed\xfe")


runs, programs = [], []
for b in builds:
    begin = os.path.getmtime(b + "/begin")
    new = [r for r in glob.glob(b + "/runs/*.profraw") if os.path.getmtime(r) >= begin]
    if not new:
        sys.exit("coverage.py: nothing was run in " + b)
    runs += new
    for d in (b, b + "/tests", b + "/examples"):
        programs += [p for p in sorted(glob.glob(d + "/*")) if is_program(p)]


def measure(runs, programs, sources, folder):
    """file: {line: times}, file: {branch: times}; the best of all programs"""
    with open(folder + "/runs.txt", "w") as f:
        f.write("\n".join(runs))
    data = folder + "/all.profdata"
    # (all: a program that was killed on purpose may leave half a file)
    llvm("llvm-profdata", "merge", "-sparse", "-failure-mode=all", "-f", f.name, "-o", data)
    # (Each program alone: of a function that is there in several versions llvm-cov would only take the first)
    export = "llvm-cov", "export", "-format=lcov", "-instr-profile=" + data
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        reports = list(pool.map(lambda p: llvm(*export, p, *sources), programs))
    # (one that an earlier build left is no witness for sources that have changed since)
    for i, p in enumerate(programs):
        its = [row[3:] for row in reports[i].splitlines() if row.startswith("SF:")]
        if any(os.path.getmtime(s) > os.path.getmtime(p) for s in its):
            print("%s: older than its sources, not counted" % p)
            reports[i] = ""
    lines, ways = {}, {}
    for row in "\n".join(reports).splitlines():
        what, _, rest = row.partition(":")
        if what == "SF":
            name = os.path.relpath(rest, top)
            lines.setdefault(name, {})
            ways.setdefault(name, {})
        elif what == "DA":
            n, count = (int(x) for x in rest.split(",")[:2])
            lines[name][n] = max(lines[name].get(n, 0), count)
        elif what == "BRDA":
            n, branch, count = rest.partition(",")[0], *rest.rpartition(",")[::2]
            key = (int(n), branch)
            ways[name][key] = max(ways[name].get(key, 0), 0 if count == "-" else int(count))
    lines = {n: lines[n] for n in sorted(lines) if lines[n]}
    for s in sources:  # (a header may be for another processor)
        if s.endswith(".c") and not (lines.get(s[len(top) + 1 :]) and ways.get(s[len(top) + 1 :])):
            sys.exit("coverage.py: nothing was measured in " + s)
    return lines, ways


def share(files):
    counts = [c for f in files for c in f.values()]
    return 100 * sum(c > 0 for c in counts) / len(counts) if counts else None


def absent(name, text):
    """What stands between #if, #else and #endif and is in none of the programs: (first line, last line, the #if)"""
    stack, found = [], []
    for n, line in enumerate(text, 1):
        word = "".join(line.split())
        if word.startswith(("#el", "#endif")) and stack:
            begin, why = stack.pop()
            inside = range(begin + 1, n)
            if any(";" in text[i - 1] for i in inside) and not any(
                i in lines[name] for i in inside
            ):
                found.append((begin + 1, n - 1, why))
            if word.startswith("#el"):
                stack.append(
                    (
                        n,
                        "%s (of %s)" % (line.strip(), why)
                        if word.startswith("#else")
                        else line.strip(),
                    )
                )
        elif word.startswith("#if"):
            stack.append((n, line.strip()))
    return found


lines, ways = measure(runs, programs, sources, builds[0])
with open(builds[0] + "/lcov.info", "w") as f:  # for Codecov
    for name in lines:
        print("SF:" + name, file=f)
        for n, c in sorted(lines[name].items()):
            print("DA:%d,%d" % (n, c), file=f)
        for (_, branch), c in sorted(ways[name].items()):
            print("BRDA:%s,%d" % (branch, c), file=f)
        print("end_of_record", file=f)
for name in lines:
    with open(os.path.join(top, name)) as f:
        text = f.read().splitlines()
    for n in sorted(n for n, c in lines[name].items() if not c):
        print("%s:%d: %s" % (name, n, text[n - 1].strip()))
    half = sorted({n for (n, _), c in ways[name].items() if not c and lines[name].get(n)})
    if half:
        print("%s: a way not taken: %s" % (name, " ".join(map(str, half))))
    for begin, end, why in absent(name, text):
        print("%s: not built here: %d-%d, %s" % (name, begin, end, why))


for s in sources:
    if s[len(top) + 1 :] not in lines:
        print("%s: nothing of it was built here, or it has no code" % s[len(top) + 1 :])


def row(name, *shares):
    print("%-36s" % name + "".join("%8s" % ("-" if s is None else "%.1f%%" % s) for s in shares))


print(
    "\n%d runs of %d programs\n%-36s   lines  branches  whole lines"
    % (len(runs), len(programs), "")
)
for name in lines:
    row(name, share([lines[name]]), share([ways[name]]))
missed = {(name, n) for name in ways for (n, _), c in ways[name].items() if not c}
whole = [{n: c > 0 and (name, n) not in missed for n, c in lines[name].items()} for name in lines]
total = share(lines.values()), share(ways.values()), share(whole)
row("all", *total)

print("\nby test_check alone")
thin = []
for library in "small", "openssl":
    for policy in "", "_slhdsa", "_mldsa87":
        test = "test_check_" + library + policy
        path = os.path.abspath(builds[0] + "/tests/" + test)
        if not os.path.exists(path):
            thin.append(test + " (it isn't there: is there no OpenSSL 3.5?)")
        else:
            with tempfile.TemporaryDirectory() as d:
                env = dict(os.environ, LLVM_PROFILE_FILE=d + "/run.profraw")
                if subprocess.run([path], env=env, stdout=subprocess.DEVNULL).returncode:
                    sys.exit(test + " failed")
                files = [top + "/src/" + n for n in ("blob.h", "check.c", "crypto_%s.c" % library)]
                one = measure([d + "/run.profraw"], [path], files, d)
            for f in files:
                if f[len(top) + 1 :] not in one[0]:
                    thin.append(test[11:] + " " + f[len(top) + 1 :] + " (nothing measured)")
            for name in one[0]:
                shares = share([one[0][name]]), share([one[1][name]])
                row(test[11:] + " " + name, *shares)
                if None in shares or shares[0] < EACH[0] or shares[1] < EACH[1]:
                    thin.append(test[11:] + " " + name)
if thin:
    sys.exit("coverage.py: too little of " + ", ".join(thin))

if any(t < l for t, l in zip(total, least)):
    sys.exit(
        "coverage.py: it should be %g%% of the lines, %g%% of the branches, %g%% whole"
        % tuple(least)
    )
