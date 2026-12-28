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
ok() { n=$((n + 1)); "$@" >out 2>&1 || { echo "FAIL (should work): $*"; cat out; fails=$((fails + 1)); }; }
no() { n=$((n + 1)); "$@" >out 2>&1; r=$?; [ $r = 1 ] || { echo "FAIL (exit $r, not 1): $*"; cat out; fails=$((fails + 1)); }; }
said() { n=$((n + 1)); grep -q -- "$1" out || { echo "FAIL: no \"$1\" in:"; cat out; fails=$((fails + 1)); }; }

unset QU_PASSPHRASE
ASAN_OPTIONS=detect_leaks=0 # the program ends after one command and leaves the rest to the system
export ASAN_OPTIONS
echo "pass phrase number one" >one.txt
TWO="pass phrase number two"
export TWO
echo wrong wrong wrong wrong >wrong.txt
REL="--release app 1.0 linux-arm64"
echo download >app.tgz

ok "$T" newkey one --pass-file one.txt
ok "$T" newkey two --pass-env TWO
ok "$T" newkey only --only ml-dsa-65 --pass-env TWO
no "$T" newkey one --pass-file one.txt
said "is there already"
echo short >short.txt
no "$T" newkey three --pass-file short.txt
no "$T" newkey three --pass-env NOT_SET
echo abababababababababababababab >plain.txt
no "$T" newkey three --pass-file plain.txt
[ ! -e three.key ] || { echo "FAIL: three.key was written"; fails=$((fails + 1)); }
case $(ls -l one.key) in -rw-------*) ;; *) echo "FAIL: others can read one.key"; fails=$((fails + 1)) ;; esac
grep -q "number one" one.key one.pub && { echo "FAIL: the pass phrase is in the file"; fails=$((fails + 1)); }

ok "$T" checkkey one.key one.pub --pass-file one.txt
no "$T" checkkey one.key two.pub --pass-file one.txt
no "$T" checkkey one.key --pass-file wrong.txt
no "$T" sign --key one.key --pass-file wrong.txt $REL app.tgz
[ ! -e app.tgz.sig ] || { echo "FAIL: signed with a wrong pass phrase"; fails=$((fails + 1)); }

# one key, then a second one behind it; the first signature stays as it is
ok "$T" sign --key one.key --pass-file one.txt $REL app.tgz
cp app.tgz.sig first.sig
ok "$T" verify --pub one.pub $REL app.tgz
no "$T" verify --pub two.pub $REL app.tgz
said "key"
no "$T" sign --key two.key --pass-env TWO $REL app.tgz
said "is there already"
ok "$T" sign --add --key two.key --pass-env TWO $REL app.tgz
ok "$T" verify --pub one.pub $REL app.tgz
ok "$T" verify --pub two.pub $REL app.tgz
no "$T" sign --add --key two.key --pass-env TWO $REL app.tgz
no "$T" sign --add --key only.key --pass-env TWO --release app 1.1 linux-arm64 app.tgz
said "something else"
ok "$T" show app.tgz.sig
said "ml-dsa-65, 3309 bytes"
[ "$(grep -c '^signature' out)" = 4 ] || { echo "FAIL: not four signatures"; fails=$((fails + 1)); }
size=$(($(wc -c <first.sig)))
tail -c +$((size - 3300)) first.sig >end
dd if=app.tgz.sig bs=1 skip=$((size - 3301)) count=3301 2>/dev/null | cmp -s - end || { echo "FAIL: --add changed the first signature"; fails=$((fails + 1)); }

# both keys at once
rm app.tgz.sig
ok "$T" sign --key one.key --pass-file one.txt --key two.key --pass-env TWO $REL app.tgz
ok "$T" verify --pub one.pub $REL app.tgz
ok "$T" verify --pub two.pub $REL app.tgz
ok "$T" keys both.bin one.pub two.pub
ok "$T" verify --keys both.bin $REL app.tgz
no "$T" keys twice.bin one.pub one.pub
no "$T" keys one.key one.pub
said "not overwritten"
no "$T" keys one.pub two.pub
ok "$T" checkkey one.key one.pub --pass-file one.txt
ok "$T" keys both.bin one.pub two.pub
if [ "$(id -u)" != 0 ]; then
    cp one.key shut.key
    chmod 0 shut.key
    no "$T" keys shut.key one.pub
    chmod 600 shut.key
    cmp -s one.key shut.key || { echo "FAIL: shut.key was replaced"; fails=$((fails + 1)); }
fi
# a list of trusted keys is signed only by one who says so
cp both.bin notes.txt
no "$T" sign --key two.key --pass-env TWO notes.txt
said "list of trusted keys"
no "$T" tosign --pub two.pub notes.txt
[ ! -e notes.txt.sig ] || { echo "FAIL: notes.txt was signed"; fails=$((fails + 1)); }
no "$T" sign --key two.key --pass-env TWO --trusted-keys app.tgz
ok "$T" sign --key two.key --pass-env TWO --trusted-keys notes.txt
said "in use"
said "next"
ok "$T" verify --pub two.pub notes.txt
# two files would be one release, and one could stand in for the other
cp app.tgz debug.tgz
no "$T" sign --key one.key --pass-file one.txt $REL debug.tgz app.tgz
said "one FILE"
[ ! -e debug.tgz.sig ] || { echo "FAIL: debug.tgz was signed"; fails=$((fails + 1)); }
no "$T" verify --pub one.pub $REL debug.tgz app.tgz
ok "$T" keys only.bin only.pub
said "has no p-256 part"
no "$T" verify --keys both.bin --pub one.pub $REL app.tgz
ok "$T" keys both.h --c trusted_keys one.pub two.pub
no "$T" keys bad.h --c "x[] = {}; int y" one.pub
[ "$(grep -o '0x..' both.h | wc -l)" -eq "$(wc -c <both.bin)" ] || { echo "FAIL: both.h"; fails=$((fails + 1)); }

# another version, platform, file
no "$T" verify --keys both.bin --release app 1.1 linux-arm64 app.tgz
no "$T" verify --keys both.bin --release app 1.0 linux app.tgz
no "$T" verify --keys both.bin app.tgz
echo Download >app.tgz
no "$T" verify --keys both.bin $REL app.tgz

# a file signed as it is, several at once, odd names
echo a >"a b"
echo b >./-b
ok "$T" sign --key one.key --pass-file one.txt "a b" ./-b
ok "$T" verify --pub one.pub "a b" -- -b
ok "$T" keys both.bin one.pub two.pub
no "$T" sign --add --key two.key --pass-env TWO "a b"
said "is needed"
no "$T" sign --add --key two.key --pass-env TWO --pub two.pub "a b"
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

# files of the first version: the formats stay as they are
cp "$G"/* .
ok "$T" verify --keys trusted.bin --release app 1.0 any app.txt
ok "$T" verify --pub test-2.pub --release app 1.0 any app.txt
ok "$T" verify --keys trusted.bin message.txt
echo "this key is public, for tests" >golden.txt
ok "$T" checkkey test-1.key test-1.pub --pass-file golden.txt
ok "$T" keys again.bin test-1.pub test-2.pub
cmp trusted.bin again.bin || { echo "FAIL: trusted keys are written in another way"; fails=$((fails + 1)); }
[ "$(head -c 4 trusted.bin)$(head -c 4 message.txt.sig)" = QUK1QUS1 ] || { echo "FAIL: the first bytes"; fails=$((fails + 1)); }

# damaged files
printf x | cat app.tgz.sig - >app2.sig
no "$T" show empty
no "$T" show app2.sig
no "$T" show missing
ok "$T" show both.bin
ok "$T" show one.pub
ok "$T" show one.key

# a key service, played by OpenSSL if it knows ML-DSA
if openssl genpkey -algorithm ML-DSA-65 -out m.pem 2>/dev/null; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p.pem 2>/dev/null
    openssl pkey -in p.pem -pubout -outform DER -out p.der
    openssl pkey -in m.pem -pubout -out m.pub
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.pem 2>/dev/null
    openssl pkey -in p384.pem -pubout -outform DER -out p384.der
    ok "$T" makepub kms.pub p-256=p.der ml-dsa-65=m.pub
    no "$T" makepub bad.pub p-256=p384.der
    no "$T" makepub bad.pub p-256=m.pub
    no "$T" makepub bad.pub ml-dsa-65=p.der
    for how in digest message; do
        rm -f app.tgz.sig app.tgz.p-256.* app.tgz.ml-dsa-65.*
        ok "$T" tosign --pub kms.pub $REL app.tgz
        openssl pkeyutl -sign -inkey p.pem -in app.tgz.p-256.digest -pkeyopt digest:sha256 -out p.sig
        if [ $how = digest ]; then
            openssl pkeyutl -sign -inkey m.pem -in app.tgz.ml-dsa-65.digest -pkeyopt mu:1 -out m.sig
        else
            openssl pkeyutl -sign -rawin -inkey m.pem -in app.tgz.ml-dsa-65.message -out m.sig
        fi
        no "$T" attach --pub one.pub $REL app.tgz p-256=p.sig
        no "$T" attach --pub kms.pub $REL app.tgz p-256=p.sig ml-dsa-65=p.sig
        [ ! -e app.tgz.sig ] || { echo "FAIL: half a signature was written"; fails=$((fails + 1)); }
        ok "$T" attach --pub kms.pub $REL app.tgz p-256=p.sig ml-dsa-65=m.sig
        ok "$T" verify --pub kms.pub $REL app.tgz
        ok "$T" sign --add --key one.key --pass-file one.txt $REL app.tgz
        ok "$T" verify --pub kms.pub $REL app.tgz
        ok "$T" verify --pub one.pub $REL app.tgz
    done
else
    echo "no OpenSSL with ML-DSA: the key service part was left out"
fi
[ -z "$(ls | grep 'qupdate-new')" ] || { echo "FAIL: .new files left"; fails=$((fails + 1)); }
echo "$n steps, $fails failed"
[ $fails = 0 ]
