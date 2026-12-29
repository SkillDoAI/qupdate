"""release.py title TEXT | bump | notes ARCHIVE | self-test - versions from the commit subjects

title: is TEXT a conventional commit (https://www.conventionalcommits.org)? bump: writes the version that the
commits since the last tag ask for into the header, README, guide and skill. notes: the text of the release page.

SPDX-License-Identifier: MIT
Copyright (c) 2026 SkillDoAI
"""

import hashlib, os, re, subprocess, sys

KINDS = "feat fix perf docs test build ci refactor style chore revert".split()
SUBJECT = re.compile(r"(%s)(\([a-z0-9-]+\))?(!)?: (\S.*)" % "|".join(KINDS))
REPO = "https://github.com/SkillDoAI/qupdate"
FILES = "README.md", "docs/SIGNING.md", "skills/qupdate/SKILL.md"
HEADER = "include/qupdate.h"


def git(*a):
    return subprocess.run(("git",) + a, check=True, capture_output=True, text=True).stdout


def current():
    with open(HEADER) as f:
        return re.search(r'define QU_VERSION "(\d+\.\d+\.\d+)"', f.read()).group(1)


def last_tag():
    tags = git("tag", "--list", "v*", "--merged", "HEAD", "--sort=-v:refname").split()
    tags = [t for t in tags if re.fullmatch(r"v\d+\.\d+\.\d+", t)]
    return tags[0] if tags else sys.exit("no tag of a release: git fetch --tags")


def commits(since):  # [(subject, body)], the newest first
    log = git("log", "--format=%s%x1f%b%x1e", since + "..HEAD")
    return [tuple(c.strip("\n").split("\x1f")) for c in log.split("\x1e") if c.strip()]


def breaks(subject, body):
    m = SUBJECT.fullmatch(subject)
    return bool(m and m[3]) or bool(re.search(r"^BREAKING[ -]CHANGE: ", body, re.M))


def after(version, log):  # None: nothing in it that a program would notice
    major, minor, patch = map(int, version.split("."))
    kinds = {m[1] for s, _ in log if (m := SUBJECT.fullmatch(s))}
    if any(breaks(*c) for c in log):
        return "%d.0.0" % (major + 1) if major else "0.%d.0" % (minor + 1)
    if "feat" in kinds:
        return "%d.%d.0" % (major, minor + 1)
    if kinds & {"fix", "perf"}:
        return "%d.%d.%d" % (major, minor, patch + 1)


def bump():
    old, tag = current(), last_tag()
    if "v" + old != tag:
        sys.exit("the header says %s already, the last release is %s" % (old, tag))
    new = after(old, commits(tag))
    if not new:
        sys.exit("no feat, fix or perf since %s: nothing to release" % tag)
    with open(HEADER) as f:
        text = f.read()
    for name, n in zip(("MAJOR", "MINOR", "PATCH"), new.split(".")):
        text = re.sub(r"(define QU_VERSION_%s )\d+" % name, r"\g<1>" + n, text)
    text = text.replace('QU_VERSION "%s"' % old, 'QU_VERSION "%s"' % new)
    with open(HEADER, "w") as f:
        f.write(text)
    for name in FILES:
        with open(name) as f:
            text = f.read()
        with open(name, "w") as f:
            f.write(re.sub(r"(qupdate-|\bv)" + re.escape(old) + r"\b", r"\g<1>" + new, text))
    print(new)


def notes(archive):
    version = current()
    with open(archive, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    tag, parts = last_tag(), {"Breaking": [], "New": [], "Fixed": [], "Faster": []}
    for subject, body in commits(tag):
        m = SUBJECT.fullmatch(subject)
        if m and (breaks(subject, body) or m[1] in ("feat", "fix", "perf")):
            where = {"feat": "New", "fix": "Fixed", "perf": "Faster"}.get(m[1])
            parts["Breaking" if breaks(subject, body) else where].append("- " + m[4])
    for name, lines in parts.items():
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
    for version, log, want in (
        ("0.1.1", [docs], None),
        ("0.1.1", [("not one", "")], None),
        ("0.1.9", [docs, fix], "0.1.10"),
        ("0.1.1", [fix, feat], "0.2.0"),
        ("0.1.1", [("fix!: a", "")], "0.2.0"),
        ("1.2.3", [fix], "1.2.4"),
        ("1.2.3", [feat, fix], "1.3.0"),
        ("1.2.3", [("feat!: a", "")], "2.0.0"),
        ("1.2.3", [("fix: a", "x\n\nBREAKING CHANGE: b")], "2.0.0"),
    ):
        assert after(version, log) == want, (version, log)


os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
if sys.argv[1:2] == ["title"] and len(sys.argv) == 3:
    if not SUBJECT.fullmatch(sys.argv[2]):
        sys.exit('a title looks like "fix: what it mends", with one of: ' + ", ".join(KINDS))
elif sys.argv[1:] == ["bump"]:
    bump()
elif sys.argv[1:2] == ["notes"] and len(sys.argv) == 3:
    notes(sys.argv[2])
elif sys.argv[1:] == ["self-test"]:
    self_test()
else:
    sys.exit(__doc__)
