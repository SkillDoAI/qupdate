#!/bin/sh
# large_test.sh QUPDATE CHECK-RELEASE - a file of 4 GB and one byte, nearly all of it a hole that takes no
# room on the disk: a size cut to 32 bits would be 1.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
T=$1
C=${2:?QUPDATE CHECK-RELEASE}
D=$(mktemp -d) || exit 2
trap 'rm -rf "$D"' EXIT
cd "$D" || exit 2
export QU_PASSPHRASE="a pass phrase for tests"
bad() {
    echo "FAIL: $*"
    cat said* 2>/dev/null
    exit 1
}
# The examples leave nothing behind, also when they refuse (the qupdate program leaves it to the system)
example() { ASAN_OPTIONS=exitcode=99 "$@"; }
large() { printf %s "$2" | dd of="$1" bs=1 seek=4294967296 2>/dev/null; }
large app x && large other y && printf x >short || bad "can't make the files"
"$T" newkey k >said 2>&1 && "$T" keys trusted k.pub >>said 2>&1 || bad "no keys"
"$T" sign --key k.key --release app 1 any app >said 2>&1 || bad "not signed"
grep -aqx "size 4294967297" app.sig || bad "another size"
grep -aqx "sha256 07d357bda5c988a206bb478ade5af844c26eaf242e951e5ac4d4f85b417ed69f" app.sig || bad "another hash"
cp app.sig other.sig || bad "can't copy the signature"
{ cat app.sig && head -c 70000 /dev/zero; } >long.sig
example "$C" app 1 any app long.sig trusted >said.long 2>&1
[ $? = 1 ] && grep -q "too large" said.long || bad "a signature with too much behind it"
example "$C" app 1 any app app.sig trusted >said.good 2>&1 &
good=$!
"$T" verify --pub k.pub --release app 1 any other >said.other 2>&1 &
other=$!
example "$C" app 1 any short app.sig trusted >said.short 2>&1
[ $? = 1 ] && grep -q "not what was signed" said.short || bad "one byte taken for all of it"
wait $good || bad "the right file refused"
grep -q "4294967297 bytes" said.good || bad "another size read"
wait $other
[ $? = 1 ] || bad "another last byte not seen"
refused() { # what it says, the arguments
    why=$1
    shift
    example "$C" "$@" >said 2>&1
    [ $? = 1 ] && grep -q "$why" said || bad "not \"$why\""
}
refused "another release" app 2 any app app.sig trusted
refused "can't be read" app 1 any app missing trusted
head -c 100 trusted >cut
{ cat trusted && head -c 20000 /dev/zero; } >more
head -c 16384 more >longest
head -c 16385 more >longer
example "$C" app 1 any app app.sig longest >said 2>&1 || bad "trusted keys with zeros behind them"
# a next key that couldn't replace anything doesn't matter to the one in use
{ "$T" newkey half --only slh-dsa-sha2-128s && "$T" keys whole-half k.pub half.pub; } >said 2>&1 || bad "no keys"
example "$C" app 1 any app app.sig whole-half >said 2>&1 || bad "refused for the next key"
for keys in missing k.pub app.sig cut longer; do
    example "$C" app 1 any app app.sig $keys >said 2>&1
    [ $? = 2 ] && grep -q "$keys" said && grep -q "trusted keys" said || bad "$keys as trusted keys: no word about it"
done
refused "can't be read" app 1 any missing app.sig trusted
refused "can't be read" app 1 any . app.sig trusted
