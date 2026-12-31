#!/bin/sh
# tool_test.sh QUPDATE - the program from a release job's point of view: no terminal.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
T=$1
G=$(cd "$(dirname "$0")/golden" && pwd) || exit 2
D=$(mktemp -d) || exit 2
trap 'rm -rf "$D"' EXIT
cd "$D" || exit 2
fails=0
n=0
case $(uname) in MINGW* | MSYS*) windows=1 ;; *) windows= ;; esac # Git's shell: files have no mode there
ok() {
    n=$((n + 1))
    "$@" >out 2>&1 || {
        echo "FAIL (should work): $*"
        cat out
        fails=$((fails + 1))
    }
}
no() {
    n=$((n + 1))
    "$@" >out 2>&1
    r=$?
    [ $r = 1 ] || {
        echo "FAIL (exit $r, not 1): $*"
        cat out
        fails=$((fails + 1))
    }
}
said() {
    n=$((n + 1))
    grep -q -- "$1" out || {
        echo "FAIL: no \"$1\" in:"
        cat out
        fails=$((fails + 1))
    }
}

unset QU_PASSPHRASE
# the program ends after one command and leaves the rest to the system. A memory error isn't exit code 1
export ASAN_OPTIONS=detect_leaks=0:exitcode=99 UBSAN_OPTIONS=exitcode=99
echo "pass phrase number one" >one.txt
TWO="pass phrase number two"
export TWO
echo wrong wrong wrong wrong >wrong.txt
REL="--release app 1.0 linux-arm64"
echo download >app.tgz

ok "$T" newkey one --pass-file one.txt
ok "$T" newkey two --pass-env TWO
ok "$T" newkey only --only ml-dsa-87 --pass-env TWO
no "$T" newkey one --pass-file one.txt
said "is there already"
echo short >short.txt
no "$T" newkey three --pass-file short.txt
said "needs 20 bytes"
no "$T" newkey three --pass-env NOT_SET
said "NOT_SET isn't set"
echo abababababababababababababab >plain.txt
no "$T" newkey three --pass-file plain.txt
said "6 of them different"
[ ! -e three.key ] || {
    echo "FAIL: three.key was written"
    fails=$((fails + 1))
}
[ "$windows" ] || { # no room, here by the shell's limit: an error, not the end by a signal, and no scraps
    # (LLVM_PROFILE_FILE: make coverage couldn't write either)
    no sh -c 'ulimit -f 0 && LLVM_PROFILE_FILE=/dev/null "$0" newkey full --pass-env TWO >/dev/null 2>&1' "$T"
    ok sh -c '[ ! -e full.key ] && [ ! -e full.pub ]'
}
case $windows$(ls -l one.key) in 1* | -rw-------*) ;; *)
    echo "FAIL: others can read one.key"
    fails=$((fails + 1))
    ;;
esac
grep -q "number one" one.key one.pub && {
    echo "FAIL: the pass phrase is in the file"
    fails=$((fails + 1))
}

# a line end after it doesn't count, wherever it comes from
ONE=$(cat one.txt && echo x)
ONE=${ONE%x}
export ONE
ok "$T" checkkey one.key --pass-env ONE
# an option that would do nothing
no "$T" newkey three --pass-env TWO --pub one.pub
said "isn't for this command"
no "$T" checkkey one.key --only slh-dsa-sha2-128s --pass-file one.txt
said "isn't for this command"
no "$T" sign --key one.key --pass-file one.txt --only slh-dsa-sha2-128s $REL app.tgz
said "isn't for this command"
no "$T" sign --key one.key --pass-file one.txt --trusted-keys $REL app.tgz
said "not both"
no "$T" keys keys.new --pub one.pub two.pub one.pub
said "isn't for this command"
no "$T" show one.pub $REL
said "isn't for this command"
[ ! -e app.tgz.sig ] || no echo "app.tgz.sig was written"
# several at once, into the same file: each one ends well, and it is whole
i=0
pids=
while [ $i -lt 60 ]; do
    "$T" keys same.keys one.pub two.pub >/dev/null 2>>same.said &
    pids="$pids $!"
    i=$((i + 1))
done
[ "$windows" ] || for p in $pids; do ok wait "$p"; done # (Windows may refuse to replace a file in use)
wait
ok "$T" keys alone.keys one.pub two.pub
ok cmp same.keys alone.keys
[ "$windows" ] || ok cmp same.said /dev/null
# several that add to the same signatures: none is lost
i=0
pids=
echo several >several
while [ $i -lt 5 ]; do
    ok "$T" newkey add$i --pass-env TWO
    i=$((i + 1))
done
ok "$T" sign --key add0.key --pass-env TWO $REL several
for i in 1 2 3 4; do
    "$T" sign --add --key add$i.key --pass-env TWO $REL several >/dev/null &
    pids="$pids $!"
done
for p in $pids; do ok wait "$p"; done
for i in 0 1 2 3 4; do ok "$T" verify --pub add$i.pub $REL several; done
# twice the same option, or one that isn't looked at
no "$T" verify --pub one.pub $REL $REL several
said "only once"
no "$T" verify --keys same.keys --keys alone.keys $REL several
said "only once"
no "$T" newkey three --pass-env TWO --only slh-dsa-sha2-128s --only ml-dsa-87
said "only once"
no "$T" keys three.h --c-array A --c-array B one.pub
said "only once"
no "$T" sign --key one.key --pass-file one.txt --pub one.pub $REL app.tgz
said "--pub is for --add"
no "$T" sign --add --key one.key --pass-file one.txt --pub two.pub $REL several
said "--pub is for --add"
for i in for static bool class char8_t char16_t char32_t _x __x; do
    no "$T" keys three.h --c-array $i one.pub
    said "is a word of C"
done
ok "$T" keys fort.h --c-array fort one.pub
# the longest pass phrase, with and without a line end, from a file and a variable
LONG=$(printf 'abcdefghijklmnop%.0s' 1 2 3 4 5 6 7 8)
LONG=$LONG$LONG$LONG$LONG$LONG$LONG$LONG$LONG
export LONG
printf %s "$LONG" >long.txt
printf '%s\r\n' "$LONG" >long-line.txt
printf '%sx\n' "$LONG" >longer.txt
LONGER=${LONG}x
export LONGER
ok "$T" newkey long --pass-env LONG
ok "$T" checkkey long.key --pass-file long.txt
ok "$T" checkkey long.key --pass-file long-line.txt
no "$T" checkkey long.key --pass-file longer.txt
said "too long"
no "$T" checkkey long.key --pass-env LONGER
said "too long"

ok "$T" checkkey one.key one.pub --pass-file one.txt
no "$T" checkkey one.key two.pub --pass-file one.txt
said "belongs to another key"
no "$T" checkkey one.key --pass-file wrong.txt
said "wrong pass phrase"
no "$T" sign --key one.key --pass-file wrong.txt $REL app.tgz
said "wrong pass phrase"
[ ! -e app.tgz.sig ] || {
    echo "FAIL: signed with a wrong pass phrase"
    fails=$((fails + 1))
}

# one key, then a second one behind it; the first signature stays as it is
ok "$T" sign --key one.key --pass-file one.txt $REL app.tgz
cp app.tgz.sig first.sig
ok "$T" verify --pub one.pub $REL app.tgz
no "$T" verify --pub two.pub $REL app.tgz
said "not signed by a trusted key"
no "$T" sign --key two.key --pass-env TWO $REL app.tgz
said "is there already"
ok "$T" sign --add --key two.key --pass-env TWO $REL app.tgz
ok "$T" verify --pub one.pub $REL app.tgz
ok "$T" verify --pub two.pub $REL app.tgz
no "$T" sign --add --key two.key --pass-env TWO $REL app.tgz
said "has signed it already"
no "$T" sign --add --key only.key --pass-env TWO --release app 1.1 linux-arm64 app.tgz
said "something else"
ok "$T" show app.tgz.sig
said "ml-dsa-87, 4627 bytes"
[ "$(grep -c '^signature' out)" = 4 ] || {
    echo "FAIL: not four signatures"
    fails=$((fails + 1))
}
size=$(($(wc -c <first.sig)))
tail -c +$((size - 3300)) first.sig >end
dd if=app.tgz.sig bs=1 skip=$((size - 3301)) count=3301 2>/dev/null | cmp -s - end || {
    echo "FAIL: --add changed the first signature"
    fails=$((fails + 1))
}

# both keys at once
rm app.tgz.sig
ok "$T" sign --key one.key --pass-file one.txt --key two.key --pass-env TWO $REL app.tgz
no "$T" sign --key one.key --key two.key --pass-file one.txt --pass-env TWO $REL app.tgz
said "two pass phrases for one key"
ok "$T" verify --pub one.pub $REL app.tgz
ok "$T" verify --pub two.pub $REL app.tgz
ok "$T" keys both.bin one.pub two.pub
ok "$T" verify --keys both.bin $REL app.tgz
no "$T" keys twice.bin one.pub one.pub
said "the same key"
no "$T" keys one.key one.pub
said "not overwritten"
no "$T" keys one.pub two.pub
said "not overwritten"
ok "$T" checkkey one.key one.pub --pass-file one.txt
ok "$T" keys both.bin one.pub two.pub
if [ ! "$windows" ] && [ "$(id -u)" != 0 ]; then
    cp one.key shut.key
    chmod 0 shut.key
    no "$T" keys shut.key one.pub
    said "Permission denied"
    chmod 600 shut.key
    cmp -s one.key shut.key || {
        echo "FAIL: shut.key was replaced"
        fails=$((fails + 1))
    }
fi
# a list of trusted keys is signed only by one who says so
cp both.bin notes.txt
no "$T" sign --key two.key --pass-env TWO notes.txt
said "list of trusted keys"
no "$T" tosign --pub two.pub notes.txt
said "list of trusted keys"
[ ! -e notes.txt.sig ] || {
    echo "FAIL: notes.txt was signed"
    fails=$((fails + 1))
}
no "$T" sign --key two.key --pass-env TWO --trusted-keys app.tgz
said "holds no trusted keys"
ok "$T" sign --key two.key --pass-env TWO --trusted-keys notes.txt
said "in use"
said "next"
ok "$T" verify --pub two.pub notes.txt
# two files would be one release, and one could stand in for the other
cp app.tgz debug.tgz
no "$T" sign --key one.key --pass-file one.txt $REL debug.tgz app.tgz
said "one FILE"
[ ! -e debug.tgz.sig ] || {
    echo "FAIL: debug.tgz was signed"
    fails=$((fails + 1))
}
no "$T" verify --pub one.pub $REL debug.tgz app.tgz
said "one FILE"
ok "$T" keys only.bin only.pub
said "has no slh-dsa-sha2-128s part"
no "$T" verify --keys both.bin --pub one.pub $REL app.tgz
said "not both"
cp app.tgz.sig keep.sig
ok "$T" sign --add --key only.key --pass-env TWO $REL app.tgz
ok "$T" keys part.bin one.pub only.pub
ok "$T" verify --keys part.bin $REL app.tgz
said "the next key in part.bin has no slh-dsa-sha2-128s part"
ok "$T" verify --pub only.pub $REL app.tgz
said "has no slh-dsa-sha2-128s part"
ok "$T" verify --pub one.pub $REL app.tgz
if grep -q "has no" out; then
    echo "FAIL: a note for a key with both"
    fails=$((fails + 1))
fi
cp keep.sig app.tgz.sig
ok "$T" keys both.h --c-array trusted_keys one.pub two.pub
no "$T" keys bad.h --c-array "x[] = {}; int y" one.pub
said "no name for a C array"
no "$T" keys bad.h --c-array "" one.pub
said "no name for a C array"
no "$T" keys bad.h --c-array 1st one.pub
said "no name for a C array"
no "$T" sign --key one.key --pass-file one.txt --release app 1.0
said "release PRODUCT VERSION PLATFORM"
if [ ! "$windows" ]; then # a file that opens and can't be read, and pipes that nobody writes to
    mkfifo pipe.key
    no "$T" newkey pipe --pass-env TWO
    said "is there already"
    no "$T" keys pipe.key one.pub
    said "not overwritten"
    # what comes out of a pipe is signed
    mkfifo pipe
    cat app.tgz >pipe &
    ok "$T" sign --key one.key --pass-file one.txt pipe
    cp app.tgz piped
    cp pipe.sig piped.sig
    ok "$T" verify --pub one.pub piped
    mkdir folder
    no "$T" keys folder one.pub
    said "can't be read"
fi
[ "$(grep -o '0x..' both.h | wc -l)" -eq "$(wc -c <both.bin)" ] || {
    echo "FAIL: both.h"
    fails=$((fails + 1))
}

# another version, platform, file
no "$T" verify --keys both.bin --release app 1.1 linux-arm64 app.tgz
said "something else"
no "$T" verify --keys both.bin --release app 1.0 linux app.tgz
said "something else"
no "$T" verify --keys both.bin app.tgz
said "not what was signed"
echo Download >app.tgz
no "$T" verify --keys both.bin $REL app.tgz
said "something else"

# a file signed as it is, several at once, odd names
echo a >"a b"
echo b >./-b
ok "$T" sign --key one.key --pass-file one.txt "a b" ./-b
ok "$T" verify --pub one.pub "a b" -- -b
ok "$T" keys both.bin one.pub two.pub
no "$T" sign --add --key two.key --pass-env TWO "a b"
said "is needed"
no "$T" sign --add --key two.key --pass-env TWO --pub two.pub "a b"
said "is needed"
ok "$T" sign --add --key two.key --pass-env TWO --pub one.pub "a b"
ok "$T" verify --keys both.bin "a b"
head -6 app.tgz.sig >lines
no "$T" sign --key one.key --pass-file one.txt lines
said "looks like the lines of a release"
echo c >"a b"
no "$T" sign --add --key only.key --pass-env TWO --pub one.pub "a b"
said "before the file changed"
no "$T" verify --pub one.pub "a b" ./-b
said "a b: "
head -c 70000 /dev/zero >big
no "$T" sign --key one.key --pass-file one.txt big
said "too large"
: >empty
no "$T" sign --key one.key --pass-file one.txt $REL empty
said "is empty"

# files of the first version: the formats stay as they are
cp "$G"/* .
ok "$T" verify --keys trusted.bin --release app 1.0 any app.txt
ok "$T" verify --pub test-2.pub --release app 1.0 any app.txt
ok "$T" verify --keys trusted.bin message.txt
echo "this key is public, for tests" >golden.txt
ok "$T" checkkey test-1.key test-1.pub --pass-file golden.txt
ok "$T" keys again.bin test-1.pub test-2.pub
cmp trusted.bin again.bin || {
    echo "FAIL: trusted keys are written in another way"
    fails=$((fails + 1))
}
[ "$(head -c 4 trusted.bin)$(head -c 4 message.txt.sig)" = QUK1QUS1 ] || {
    echo "FAIL: the first bytes"
    fails=$((fails + 1))
}

# what 0.1 and 0.2 made, with P-256 and ML-DSA-65: read, and no longer good
mkdir old && cp "${G}_0_2"/* old/
no "$T" verify --keys old/trusted.bin --release app 1.0 any old/app.txt
said "can't be checked here"
no "$T" verify --pub old/test-1.pub old/message.txt
said "can't be checked here"
no "$T" checkkey old/test-1.key old/test-1.pub --pass-file golden.txt
said "no such kind of signature"
no "$T" sign --key old/test-1.key --pass-file golden.txt app.txt
said "no such kind of signature"
# moving on from them: --add to a release; a file signed by itself needs its old signature checked
ok "$T" sign --add --key one.key --pass-file one.txt --release app 1.0 any old/app.txt
ok "$T" verify --pub one.pub --release app 1.0 any old/app.txt
ok "$T" keys mixed.bin old/test-1.pub one.pub
no "$T" verify --keys mixed.bin --release app 1.0 any old/app.txt
said "the key in use in mixed.bin has a part of a kind not known here"
if grep -q "the next key in" out || grep -q "has no" out; then
    echo "FAIL: a note for the key that has both"
    fails=$((fails + 1))
fi
no "$T" sign --add --key one.key --pass-file one.txt --pub old/test-1.pub old/message.txt
said "only of kinds not known here"
ok "$T" show old/test-1.pub
said "kind 1, not known here"
said "kind 2, not known here"
ok "$T" show old/test-1.key
said "a kind not known here"

# no stdout or stderr, and a full disk
if [ ! "$windows" ]; then
    n=$((n + 1))
    rm -f app.tgz.sig
    "$T" sign --key one.key --pass-file one.txt $REL app.tgz >&- 2>&- <&- || {
        echo "FAIL: without stdout and stderr"
        fails=$((fails + 1))
    }
    ok "$T" verify --pub one.pub $REL app.tgz
fi
if [ ! "$windows" ] && [ -c /dev/full ]; then
    n=$((n + 1))
    "$T" show one.pub >/dev/full 2>out && {
        echo "FAIL: show with a full disk"
        fails=$((fails + 1))
    }
    said "can't be written"
fi

# damaged files
printf x | cat app.tgz.sig - >app2.sig
no "$T" show empty
said "none of our files"
no "$T" show app2.sig
said "none of our files"
no "$T" show missing
said "no missing"
for text in "-----BEGIN QUPDATE SECRET KEY-----" "$(cat "$G/../../docs/FORMAT.md")" "$(head -4 one.key)" \
    "-----BEGIN QUPDATE SECRET KEY-----
rot13
-----END QUPDATE SECRET KEY-----"; do
    echo "$text" >talks # about such a key, or the start of one
    no "$T" show talks
    said "none of our files"
done
{ echo "Kept by me:" && sed 's/^/  /' one.key; } >pasted.key
{ echo "-----BEGIN QUPDATE SECRET KEY-----" && sed '1d;$d' one.key | fold -w 3 && echo "-----END QUPDATE SECRET KEY-----"; } >narrow.key
sed 3d one.key >gap.key
{ sed 5q one.key && tail -1 one.key; } >torn.key
for key in one pasted narrow gap torn; do # show and checkkey take the same ones for keys
    case $key in
        gap | torn)
            no "$T" show $key.key
            said "none of our files"
            no "$T" checkkey $key.key --pass-file one.txt
            ;;
        *)
            ok "$T" show $key.key
            said "secret key, encrypted"
            ok "$T" checkkey $key.key --pass-file one.txt
            ;;
    esac
done
ok "$T" show both.bin
ok "$T" show one.pub
ok "$T" show one.key
said "secret key"
head -c 70000 /dev/zero >zeros
: >empty.txt
echo hello >hello
ok "$T" sign --key one.key --pass-file one.txt hello
no "$T" checkkey one.pub --pass-file one.txt
said "not a file of this kind"
no "$T" checkkey zeros --pass-file one.txt
said "too large"
no "$T" verify --pub hello hello
said "not a file of this kind"
no "$T" verify --pub missing hello
said "no missing"
no "$T" verify --keys hello hello
said "public keys are damaged"
no "$T" verify --keys zeros hello
said "too large"
no "$T" makepub bad.pub slh-dsa-sha2-128s=missing
said "no missing"
no "$T" keys nowhere/bad.keys one.pub
said "nowhere/bad.keys: "
no "$T" keys bad.keys one.pub hello
said "not a file of this kind"
cp hello bare
no "$T" sign --add --key two.key --pass-env TWO --pub missing hello
said "no missing"
no "$T" sign --add --key two.key --pass-env TWO --pub hello hello
said "not a file of this kind"
no "$T" sign --add --key two.key --pass-env TWO hello
said "is needed"
for i in empty.txt hello zeros both.bin; do
    cp $i bare.sig
    case $i in empty.txt) why="holds no signature" ;; zeros) why="too large" ;; *) why="damaged" ;; esac
    no "$T" sign --add --key two.key --pass-env TWO --pub one.pub bare
    said "bare.sig.*$why"
    no "$T" verify --pub one.pub bare
    said "$why"
done
rm bare.sig
{ printf QUK1 && head -c 20 /dev/zero; } >torn.keys
no "$T" sign --trusted-keys --key one.key --pass-file one.txt torn.keys
said "is damaged"
no "$T" sign --trusted-keys --key one.key --pass-file one.txt hello
said "holds no trusted keys"
no "$T" show torn.keys
said "damaged"
# a part of a kind of later, longer than any now
{ printf 'QUK1\000\000\013\312\000\000\013\276\177\000\000\000\013\270' && head -c 3000 zeros; } >long.keys
ok "$T" show long.keys
said "without an id     kind 32512, not known here"
ok "$T" show app.tgz.sig
# what nobody has checked is shown so that a terminal can't take it for a command
printf 'signed-release 1\nproduct a\302\2332J\342\200\256b\033[2J\n' >odd.sig
no "$T" show odd.sig
said 'product a.xc2.x9b2J.xe2.x80.xaeb.x1b.2J$'
{
    # the lines and nothing behind them, or too much
    ok "$T" tosign --pub one.pub $REL app.tgz
    cp app.tgz.slh-dsa-sha2-128s.message app.tgz.old
    rm -f app.tgz.sig # (app.tgz was changed above)
    ok "$T" sign --key one.key --pass-file one.txt $REL app.tgz
    cp app.tgz.sig app.tgz.whole
    cp app.tgz.old app.tgz.sig
    no "$T" sign --add --key one.key --pass-file one.txt $REL app.tgz
    said "holds no signature"
    cat app.tgz.old zeros | head -c 66561 >app.tgz.sig
    no "$T" verify --pub one.pub $REL app.tgz
    said "too large"
    # zero bytes behind it, up to the longest file: with a release, without one, and to add to
    cat app.tgz.whole zeros | head -c 66560 >app.tgz.sig
    ok "$T" verify --pub one.pub $REL app.tgz
    ok "$T" show app.tgz.sig
    cat app.tgz.whole zeros | head -c 66561 >app.tgz.sig
    no "$T" verify --pub one.pub $REL app.tgz
    said "too large"
    no "$T" show app.tgz.sig
    said "too large"
    echo text >padded
    ok "$T" sign --key one.key --pass-file one.txt padded
    cat padded.sig zeros | head -c 66560 >more && mv more padded.sig
    ok "$T" verify --pub one.pub padded
    ok "$T" sign --add --key only.key --pass-env TWO --pub one.pub padded
    ok "$T" verify --pub only.pub padded
    # signatures by many keys: over 32 KB
    cp app.tgz.whole app.tgz.sig
    for i in 1 2 3 4 5 6 7 8 9 10; do # (16 parts at most)
        ok "$T" newkey many$i --only ml-dsa-87 --pass-env TWO
        ok "$T" sign --add --key many$i.key --pass-env TWO $REL app.tgz
    done
    [ "$(wc -c <app.tgz.sig)" -gt 32768 ] || {
        echo "FAIL: not that long"
        fails=$((fails + 1))
    }
    ok "$T" show app.tgz.sig
    ok "$T" verify --pub many10.pub $REL app.tgz
    cp app.tgz.whole app.tgz.sig
}
no "$T" sign --key one.key --pass-file one.txt --release app 1.0 any empty.txt
said "is empty"
cp hello spaced
ok "$T" sign --key one.key --pass-file one.txt --release "a b" 1.0 any spaced
ok "$T" verify --pub one.pub --release "a b" 1.0 any spaced
rm spaced.sig
no "$T" sign --key one.key --pass-file one.txt --release "a
b" 1.0 any spaced
said "can't be used"
[ ! -e spaced.sig ] || {
    echo "FAIL: signed with a line end in the product"
    fails=$((fails + 1))
}
no "$T" sign --key one.key --pass-file one.txt --release app 1.0 any missing
said "missing: "
# a key with a part of a kind of later only: nothing to sign for it
{
    echo "-----BEGIN QUPDATE PUBLIC KEY-----"
    printf 'QUK1\000\000\000\026\000\000\000\012\177\000\000\000\000\004new!' | base64
    echo "-----END QUPDATE PUBLIC KEY-----"
} >later.pub
ok "$T" show later.pub
said "not known here"
no "$T" tosign --pub later.pub hello
said "nothing to sign"

# wrong usage: said, and nothing is done
usage() {
    n=$((n + 1))
    "$@" >out 2>&1
    r=$?
    [ $r = 2 ] && grep -q "^usage:" out || {
        echo "FAIL (exit $r, not the usage): $*"
        fails=$((fails + 1))
    }
}
usage "$T"
usage "$T" newkey
usage "$T" nothing x
no "$T" newkey a b
said "one NAME"
no "$T" newkey new --only rot13 --pass-env TWO
said "no such kind"
for kinds in "" + slh-dsa-sha2-128s+ +slh-dsa-sha2-128s slh-dsa-sha2-128s+rot13 slh-dsa-sha2-128s+slh-dsa-sha2-128s slh-dsa-sha2-128s,ml-dsa-87 slh-dsa-sha2-128 slh-dsa-sha2-128s4 p-256 ml-dsa-65 "ml-dsa-87 "; do
    no "$T" newkey new --only "$kinds" --pass-env TWO
    said "no such kind"
done
[ ! -e new.key ] && [ ! -e new.pub ] || {
    echo "FAIL: a key of kinds that there aren't"
    fails=$((fails + 1))
}
ok "$T" newkey pair --only ml-dsa-87+slh-dsa-sha2-128s --pass-env TWO
ok "$T" show pair.pub
said "slh-dsa-sha2-128s"
said "ml-dsa-87"
ok "$T" checkkey pair.key pair.pub --pass-env TWO
ok "$T" keys pair.bin pair.pub
no "$T" newkey nowhere/new --pass-env TWO
said "nowhere/new.key: "
no "$T" newkey new --pass-env
said "something is missing"
no "$T" newkey new --rot13 x
said "no option"
no "$T" checkkey a b c
said "checkkey: NAME.key"
no "$T" sign hello
said "sign: --key NAME.key"
no "$T" sign --key one.key
said "sign: --key NAME.key"
no "$T" sign --key one.key --key one.key --key one.key hello
said "too many of it"
no "$T" verify hello
said "is needed"
no "$T" verify --pub one.pub
said "which FILE"
no "$T" verify --pub one.pub --keys both.bin hello
said "not both"
no "$T" verify --pub one.pub $REL hello hello
said "one FILE"
no "$T" keys only-out
said "keys: OUT"
no "$T" keys a b c d
said "keys: OUT"
no "$T" keys three.h --c-array "" one.pub
said "no name for a C array"
no "$T" keys three.h --c-array 1a one.pub
said "no name for a C array"
no "$T" keys three.h --c-array a-b one.pub
said "no name for a C array"
no "$T" tosign --pub one.pub missing
said "missing: No such file"
no "$T" show a b
said "show: one FILE"
no "$T" makepub bad.pub
said "makepub: OUT.pub"
no "$T" makepub bad.pub slh-dsa-sha2-128s
said "KIND=FILE"
no "$T" makepub bad.pub rot13=one.pub
said "no kind"
no "$T" tosign hello
said "tosign: --pub"
no "$T" tosign --pub one.pub --pub two.pub hello
said "tosign: --pub"
no "$T" attach hello slh-dsa-sha2-128s=x
said "attach: --pub"
no "$T" attach --pub one.pub hello
said "attach: --pub"
no "$T" attach --pub one.pub --pub two.pub hello slh-dsa-sha2-128s=x
said "a second --pub"
cp hello fresh
no "$T" attach --pub one.pub $REL fresh slh-dsa-sha2-128s=missing
said "no missing"
cp hello ./--add
ok "$T" sign --key one.key --pass-file one.txt -- --add
ok "$T" verify --pub one.pub -- --add
ok sh -c '[ ! -e new.key ] && [ ! -e bad.pub ] && [ ! -e three.h ] && [ ! -e bad.keys ]'

# a key service, played by OpenSSL if it knows ML-DSA. The one that comes with macOS doesn't.
for O in "${OPENSSL:-openssl}" /opt/homebrew/opt/openssl/bin/openssl /usr/local/opt/openssl/bin/openssl; do
    O=$(command -v "$O") && "$O" genpkey -algorithm ML-DSA-87 -out m.pem 2>/dev/null && break
done
openssl() { "$O" "$@"; }
if openssl genpkey -algorithm ML-DSA-87 -out m.pem 2>/dev/null; then
    ok openssl genpkey -algorithm SLH-DSA-SHA2-128s -out p.pem
    ok openssl pkey -in p.pem -pubout -outform DER -out p.der
    ok openssl pkey -in m.pem -pubout -out m.pub
    ok openssl genpkey -algorithm SLH-DSA-SHAKE-128s -out other.pem
    ok openssl pkey -in other.pem -pubout -outform DER -out other.der
    ok "$T" makepub kms.pub slh-dsa-sha2-128s=p.der ml-dsa-87=m.pub
    no "$T" makepub bad.pub slh-dsa-sha2-128s=p.der slh-dsa-sha2-128s=p.der
    said "a second slh-dsa-sha2-128s key"
    no "$T" makepub bad.pub slh-dsa-sha2-128s=other.der
    said "not a file of this kind"
    no "$T" makepub bad.pub slh-dsa-sha2-128s=m.pub
    said "not a file of this kind"
    no "$T" makepub bad.pub ml-dsa-87=p.der
    said "not a file of this kind"
    for how in digest message; do
        rm -f app.tgz.sig app.tgz.slh-dsa-sha2-128s.* app.tgz.ml-dsa-87.* p.sig m.sig
        ok "$T" tosign --pub kms.pub $REL app.tgz
        ok [ ! -e app.tgz.slh-dsa-sha2-128s.digest ] # it has none
        ok openssl pkeyutl -sign -rawin -inkey p.pem -in app.tgz.slh-dsa-sha2-128s.message -out p.sig
        if [ $how = digest ]; then
            ok openssl pkeyutl -sign -inkey m.pem -in app.tgz.ml-dsa-87.digest -pkeyopt mu:1 -out m.sig
        else
            ok openssl pkeyutl -sign -rawin -inkey m.pem -in app.tgz.ml-dsa-87.message -out m.sig
        fi
        no "$T" attach --pub one.pub $REL app.tgz slh-dsa-sha2-128s=p.sig
        said "isn't this key's"
        no "$T" attach --pub kms.pub $REL app.tgz slh-dsa-sha2-128s=p.sig ml-dsa-87=p.sig
        said "isn't this key's"
        [ ! -e app.tgz.sig ] || {
            echo "FAIL: half a signature was written"
            fails=$((fails + 1))
        }
        ok "$T" attach --pub kms.pub $REL app.tgz slh-dsa-sha2-128s=p.sig
        said "lacks the ml-dsa-87 signature"
        no "$T" verify --pub kms.pub $REL app.tgz
        said "can't be checked here"
        ok "$T" attach --add --pub kms.pub $REL app.tgz ml-dsa-87=m.sig
        grep -q lacks out && {
            echo "FAIL: a note for a whole signature"
            fails=$((fails + 1))
        }
        ok "$T" verify --pub kms.pub $REL app.tgz
        rm app.tgz.sig
        ok "$T" attach --pub kms.pub $REL app.tgz slh-dsa-sha2-128s=p.sig ml-dsa-87=m.sig
        ok "$T" verify --pub kms.pub $REL app.tgz
        ok "$T" sign --add --key one.key --pass-file one.txt $REL app.tgz
        ok "$T" verify --pub kms.pub $REL app.tgz
        ok "$T" verify --pub one.pub $REL app.tgz
    done
else
    echo "no OpenSSL with ML-DSA: the key service part was left out"
fi
if [ ! "$windows" ]; then # nobody reads what it says: no half of a key stays all the same
    n=$((n + 1))
    ln -s nowhere/x unheard.pub
    no "$T" newkey unheard --pass-env TWO # so that's where it stops: at the second file
    said "unheard.pub"
    {
        "$T" newkey unheard --pass-env TWO 2>&1 >/dev/null && r=0 || r=$?
        echo "$r" >status
    } | true
    case $(cat status) in 141 | 1) r= ;; *) r="exit $(cat status)" ;; esac # (1: started with SIGPIPE ignored)
    [ ! -e unheard.key ] && [ ! "$r" ] || {
        echo "FAIL: unheard.key is left behind, or it didn't come that far: $r"
        fails=$((fails + 1))
    }
fi
if [ ! "$windows" ]; then # a file that has the name of ours for the time being: not ours to delete
    for limit in unlimited 0; do
        n=$((n + 1))
        rm -f fresh.sig
        # shellcheck disable=SC2016 # $$ is the program's own number
        sh -c 'echo theirs >"fresh.sig.qupdate-new-$$-0"; ulimit -f $1; shift; LLVM_PROFILE_FILE=/dev/null exec "$@"' \
            sh $limit "$T" sign --key one.key --pass-file one.txt $REL fresh >/dev/null 2>&1
        r=$?
        theirs=$(ls | grep 'fresh.sig.qupdate-new')
        [ "$(cat "$theirs")" = theirs ] || {
            echo "FAIL: another's file is gone, or there are more: $theirs"
            fails=$((fails + 1))
        }
        case $limit$r$([ -e fresh.sig ] && echo there) in unlimited0there | 01) ;; *)
            echo "FAIL: exit $r with ulimit -f $limit"
            fails=$((fails + 1))
            ;;
        esac
        rm "$theirs"
    done
fi
[ -z "$(ls | grep 'qupdate-new')" ] || {
    echo "FAIL: .new files left"
    fails=$((fails + 1))
}
echo "$n steps, $fails failed"
[ $fails = 0 ]
