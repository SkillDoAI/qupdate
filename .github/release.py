"""release.py title TEXT [BODY] | version | tag | stamp | notes ARCHIVE | self-test - versions from the commit subjects

title: is TEXT a conventional commit (https://www.conventionalcommits.org), and does BODY, the text of a breaking one, say
what its users have to do? stamp: writes the version after the last tag's into the header and the guide, and prints it; nothing if no fix or feat came since. tag: the last one. notes: the text of
the release page. The release job in workflows/tests.yml runs them.

SPDX-License-Identifier: MIT
Copyright (c) 2026 SkillDoAI
"""

import hashlib, os, re, subprocess, sys

KINDS = "feat fix perf docs test build ci refactor style chore revert".split()
SUBJECT = re.compile(r"(%s)(\([a-z0-9-]+\))?(!)?: (\S.*)" % "|".join(KINDS))
REPO = "https://github.com/SkillDoAI/qupdate"
GUIDE = "skills/qupdate/SKILL.md"
HEADER = "include/qupdate.h"


def git(*a):
    return subprocess.run(("git",) + a, check=True, capture_output=True, text=True).stdout


def current():
    with open(HEADER) as f:
        n = re.findall(r"^#define QU_VERSION_(?:MAJOR|MINOR|PATCH) (\d+) ", f.read(), re.M)
    return ".".join(n) if len(n) == 3 else sys.exit("no version in " + HEADER)


def last_tag():  # not --merged: a tag's own commit, with the version in it, is beside main and not on it
    tags = git("tag", "--list", "v*", "--sort=-v:refname").split()
    tags = [t for t in tags if re.fullmatch(r"v\d+\.\d+\.\d+", t)]
    return tags[0] if tags else sys.exit("no tag of a release: git fetch --tags")


def commits(since):  # [(subject, body)], the newest first
    log = git("log", "--format=%s%x1f%b%x1e", since + "..HEAD")
    return [tuple(c.strip("\n").split("\x1f")) for c in log.split("\x1e") if c.strip()]


def breaks(subject, body):
    m = SUBJECT.fullmatch(subject)
    return bool(m and m[3]) or bool(re.search(r"^BREAKING[ -]CHANGE: ", body, re.M))


def steps(body):  # what users have to do, from "BREAKING CHANGE: " to the next empty line
    body = body.replace("\r\n", "\n")
    return re.findall(r"^BREAKING[ -]CHANGE: (.*?)(?=\n[ \t]*\n|\Z)", body, re.M | re.S)


def number(version):
    return tuple(map(int, version.split(".")))


def after(version, header, log):  # None: nothing to release
    if log and number(header) > number(version):  # set by hand, such as 1.0.0
        return max(header, after(version, version, log) or header, key=number)
    major, minor, patch = number(version)
    broken = any(breaks(*c) for c in log)
    kinds = {m[1] for s, _ in log if (m := SUBJECT.fullmatch(s))}
    if broken and major:
        return "%d.0.0" % (major + 1)
    if broken or "feat" in kinds:
        return "%d.%d.0" % (major, minor + 1)
    return "%d.%d.%d" % (major, minor, patch + 1) if "fix" in kinds else None


def sections(log):
    parts = {"Breaking": [], "New": [], "Fixed": [], "Faster": [], "Other changes": []}
    for subject, body in log:
        m = SUBJECT.fullmatch(subject)
        where = {"feat": "New", "fix": "Fixed", "perf": "Faster"}.get(m and m[1], "Other changes")
        if breaks(subject, body):
            where = "Breaking"
        text = [line and "  " + line for s in steps(body) for line in ["", *s.strip().split("\n")]]
        parts[where].append("\n".join(["- " + (m[4] if m else subject), *text]))
    return parts


def stamp():
    tag = last_tag()
    new = after(tag[1:], current(), commits(tag))
    if not new:
        return
    with open(HEADER) as f:
        text = f.read()
    for name, n in zip(("MAJOR", "MINOR", "PATCH"), new.split(".")):
        text = re.sub(r"(define QU_VERSION_%s )\d+" % name, r"\g<1>" + n, text)
    with open(HEADER, "w") as f:
        f.write(text)
    with open(GUIDE) as f:
        text = f.read()
    for before in "GIT_TAG v", "--branch v":
        if text.count(before + "...") != 1:
            sys.exit("no %s... in %s" % (before, GUIDE))
        text = text.replace(before + "...", before + new)
    with open(GUIDE, "w") as f:
        f.write(text)
    print(new)


def notes(archive):
    version = current()
    with open(archive, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    tag = last_tag()
    log = [c for c in commits(tag) if c[0] != "qupdate " + version]
    for name, lines in sections(log).items():
        if lines:
            print("## %s\n\n%s\n" % (name, "\n".join(lines)))
    print("[All changes](%s/compare/%s...v%s)\n" % (REPO, tag, version))
    print(
        'Take the archive below by its hash, not GitHub\'s "Source code" files, whose bytes may change:\n'
    )
    print("```cmake\ninclude(FetchContent)\nFetchContent_Declare(qupdate")
    print("    URL %s/releases/download/v%s/qupdate-%s.tar.gz" % (REPO, version, version))
    print("    URL_HASH SHA256=%s)\nFetchContent_MakeAvailable(qupdate)\n```" % sha)


def self_test():
    for t in "fix: a", "feat(fetch)!: b c", "chore(release): 0.1.1":
        assert SUBJECT.fullmatch(t), t
    for t in "Fix: a", "fix:a", "fix : a", "fix: ", "wip: a", "a fix: b", "fix: a\nb", "":
        assert not SUBJECT.fullmatch(t), t
    fix, feat, docs = ("fix: a", ""), ("feat: a", ""), ("docs: a", "")
    words = ("words", "x\n\nBREAKING CHANGE: b")
    for version, header, log, want in (
        ("0.1.1", "0.1.1", [], None),
        ("0.1.1", "0.1.1", [docs, ("not one", ""), ("perf: a", "")], None),
        ("0.1.9", "0.1.1", [docs, fix], "0.1.10"),
        ("0.1.1", "0.1.1", [fix, feat], "0.2.0"),
        ("0.1.1", "0.1.1", [("feat(fetch): a", "")], "0.2.0"),
        ("0.9.1", "0.1.1", [("fix!: a", "")], "0.10.0"),
        ("0.1.1", "0.1.1", [words], "0.2.0"),
        ("1.2.3", "1.0.0", [fix], "1.2.4"),
        ("1.2.3", "1.0.0", [feat, fix], "1.3.0"),
        ("1.2.3", "1.0.0", [("feat!: a", "")], "2.0.0"),
        ("1.2.3", "1.0.0", [words], "2.0.0"),
        ("0.1.0", "0.1.1", [docs], "0.1.1"),  # by hand
        ("0.10.2", "1.0.0", [fix], "1.0.0"),
        ("0.1.1", "0.1.2", [words, fix], "0.2.0"),  # not less than the commits ask for
        ("0.1.1", "0.2.0", [], None),
    ):
        assert after(version, header, log) == want, (version, header, log)
    assert steps("a\r\n\r\nBREAKING CHANGE: b\r\nc\r\n\r\nd") == ["b\nc"] and not steps(
        "a BREAKING CHANGE: b"
    )
    parts = {
        k: v for k, v in sections([words, ("fix(a): b", ""), docs, ("perf!: c", "")]).items() if v
    }
    assert parts == {
        "Breaking": ["- words\n\n  b", "- c"],
        "Fixed": ["- b"],
        "Other changes": ["- a"],
    }, parts


os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if sys.argv[1:2] == ["title"] and len(sys.argv) in (3, 4):
    if not SUBJECT.fullmatch(sys.argv[2]):
        sys.exit('a title looks like "fix: what it mends", with one of: ' + ", ".join(KINDS))
    if (
        len(sys.argv) == 4
        and breaks(sys.argv[2], sys.argv[3])
        and not "".join(steps(sys.argv[3])).strip()
    ):
        sys.exit(
            'a breaking change says in its text, after "BREAKING CHANGE: ", what its users have to do'
        )
elif sys.argv[1:] == ["version"]:
    print(current())
elif sys.argv[1:] == ["tag"]:
    print(last_tag())
elif sys.argv[1:] == ["stamp"]:
    stamp()
elif sys.argv[1:2] == ["notes"] and len(sys.argv) == 3:
    notes(sys.argv[2])
elif sys.argv[1:] == ["self-test"]:
    self_test()
else:
    sys.exit(__doc__)
