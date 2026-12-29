#!/bin/sh
# release.sh [BUILD [CHECK]] - a release from the first key to the check on the user's machine, in a
# scratch folder. BUILD: where qupdate was built. CHECK: the whole path of check_release.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
set -eu
build=$(cd "${1:-build}" && pwd)
program=${2:-$build/examples/check_release}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
export QU_PASSPHRASE="only for this example, never like this" # your own: let the program ask

echo "== once: two keys, and the list your program trusts"
"$build/qupdate" newkey teapot-1
"$build/qupdate" newkey teapot-2
"$build/qupdate" keys trusted.bin teapot-1.pub teapot-2.pub

echo "== each release: sign it and look at the result"
echo "imagine an archive" >teapot-1.4.tar.gz
"$build/qupdate" sign --key teapot-1.key --release teapot 1.4 linux-x64 teapot-1.4.tar.gz
"$build/qupdate" verify --pub teapot-1.pub --release teapot 1.4 linux-x64 teapot-1.4.tar.gz

check() { "$program" teapot "$1" linux-x64 "$2" "$3" trusted.bin; }

# 1 is "refused"; anything else would be a crash, or a mistake in this script
refused() {
    result=0
    check "$@" || result=$?
    [ $result = 1 ]
}
echo "something else" >bad.tar.gz
cat teapot-1.4.tar.gz bad.tar.gz >longer.tar.gz
echo "== on the user's machine"
check 1.4 teapot-1.4.tar.gz teapot-1.4.tar.gz.sig
echo "== and what is refused: another version, a changed archive, a longer one"
refused 1.5 teapot-1.4.tar.gz teapot-1.4.tar.gz.sig
refused 1.4 bad.tar.gz teapot-1.4.tar.gz.sig
refused 1.4 longer.tar.gz teapot-1.4.tar.gz.sig
echo "== all as it should be"
