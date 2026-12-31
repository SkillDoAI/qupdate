#!/bin/sh
# guided.sh QUPDATE GUIDED SECONDS [JOBS] - makes keys and a first set of inputs, then lets libFuzzer
# go on from there. What it finds stays in ./guided-found, and the inputs it learned in ./guided-corpus.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
set -eu
tool=$1 fuzz=$2 seconds=$3 jobs=${4:-1}
mkdir -p guided-corpus guided-found
GUIDED_DIR=$(mktemp -d)
export GUIDED_DIR QU_PASSPHRASE="a pass phrase for tests"
trap 'rm -rf "$GUIDED_DIR"' EXIT
c=$PWD/guided-corpus
(
    cd "$GUIDED_DIR"
    echo data >app
    "$tool" newkey a >/dev/null
    "$tool" newkey b >/dev/null
    "$tool" keys keys a.pub b.pub
    "$tool" sign --key a.key --key b.key --release app 1.0 linux app
    seed() { {
        printf %s "$1"
        cat
    } >"$c/seed-$1$2"; }
    seed r 0 <app.sig
    tail -n +7 app.sig | seed s 0
    seed k 0 <keys
    seed p 0 <a.pub
    head -c 390 a.key | seed x 0
    "$tool" tosign --pub a.pub --release app 1.0 linux app
    printf '0e\002\060%048d\002\061\000%048d' 1 2 | seed d 0
    printf '0v0\020\006\007\052\206\110\316\075\002\001\006\005\053\201\004\000\042\003\142\000\004%096d' 1 | seed a 0
    printf 'HTTP/1.1 206 OK\r\nContent-Range: bytes 5-9/10\r\nContent-Length: 5\r\nLocation: /x\r\n\r\n' | seed h 0
    printf 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n' | seed h 1
    printf '5;a=b\r\nhello\r\n0\r\nX: y\r\n\r\n' | seed c 0
    printf 'https://[2606:50c0::1]:444/a/../b?c#d' | seed u 0
    printf 'https://a.test/x' | seed u 1
    printf '\300\250\001\001' | seed i 0
    printf '\040\002\300\250\001\001aaaaaaaaaa' | seed i 1
)
# libFuzzer's own parent process may leak a few bytes of its own; a leak of ours is still found
echo "leak:fuzzer::FuzzWithFork" >"$GUIDED_DIR/leaks"
LSAN_OPTIONS="suppressions=$GUIDED_DIR/leaks" "$fuzz" -max_total_time="$seconds" -max_len=20000 -timeout=10 -rss_limit_mb=2000 -fork="$jobs" \
    -artifact_prefix=guided-found/ guided-corpus
