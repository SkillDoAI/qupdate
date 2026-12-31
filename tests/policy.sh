#!/bin/sh
# policy.sh PREFIX DIR [CC] - is what `make install` put into PREFIX as strict as it should be? By what
# it does, not by its build options: both kinds of signature required, the server's certificate checked.
# Works in a new folder in DIR.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
set -eu
prefix=$(cd "$1" && pwd)
cc=${3:-cc}
here=$(cd "$(dirname "$0")" && pwd)
cache=$(cd "$2" && pwd)/CMakeCache.txt
cd "$(mktemp -d "$2/policy.XXXXXX")"
export QU_PASSPHRASE="a long pass phrase, for tests"
bad() {
    echo "NOT STRICT: $*" >&2
    exit 1
}
lib=$(dirname "$(find "$prefix" -name libqupdate.a)")

# What a program can link to is in the headers, or its name says that it is none of its business
nm -g --defined-only "$lib"/libqu*.a | sed -n 's/^[0-9a-f]* [A-Z] _*\(.*\)/\1/p' | sort -u >names
[ "$(grep -c '^qu_' names)" -gt 100 ] || bad "no names found in the libraries"
# (with a dot in it, it is one of the compiler's own: x86.get_pc_thunk.ax)
grep -vE '^qu_(i|mbedtls|psa|mldsa|slhdsa)_|\.' names | while read -r name; do
    grep -qE "\\b$name\\(" "$prefix"/include/*.h || echo "$name"
done >stray
[ ! -s stray ] || bad "neither in the headers nor marked as internal: $(cat stray)"

cat >required.c <<'C'
#include <qupdate.h>
#include <string.h>
int main(void) { return strcmp(qu_required(), "ml-dsa-87+slh-dsa-sha2-128s") != 0; }
C
crypto= # with QU_CRYPTO=openssl: the one it was built with
if grep -q '^QU_CRYPTO:[A-Z]*=openssl$' "$cache"; then
    crypto=$(sed -n 's/^OPENSSL_CRYPTO_LIBRARY:[A-Z]*=//p' "$cache")
    [ -n "$crypto" ] || bad "which OpenSSL?"
fi
cat >check.c <<'C'
#include <qupdate.h>
int main(int argc, char **argv) /* ARCHIVE KEYS */
{
    static unsigned char keys[QU_KEYS_MAX];
    struct qu_release r = {.product = "app", .version = "1.0", .platform = "any"};
    char sig[1000];
    FILE *f = argc == 3 ? fopen(argv[2], "rb") : NULL;
    size_t n = f ? fread(keys, 1, sizeof keys, f) : 0;
    int result;
    snprintf(sig, sizeof sig, "%s.sig", argv[1]);
    result = qu_release_open(argv[1], sig, keys, n, 1000, &r, &f);
    puts(qu_result_text(result));
    return result != QU_GOOD;
}
C
for f in required.c check.c "$here/../examples/check_release.c"; do
    # shellcheck disable=SC2086 # CC may bring an option, and crypto be empty
    $cc -I"$prefix/include" "$f" "$lib/libqupdate.a" "$lib/libqu_mbedtls.a" $crypto -o "$(basename "$f" .c)"
done
./required || bad "qu_required() isn't ml-dsa-87+slh-dsa-sha2-128s"

echo "an archive" >app
for kind in both slh-dsa-sha2-128s ml-dsa-87; do
    only=
    [ $kind = both ] || only="--only $kind"
    # shellcheck disable=SC2086
    "$prefix/bin/qupdate" newkey $kind $only >said 2>&1 || bad "no key made: $(cat said)"
    "$prefix/bin/qupdate" keys $kind.keys $kind.pub >said 2>&1 || bad "no trusted keys made: $(cat said)"
    cp app $kind.app
    "$prefix/bin/qupdate" sign --key $kind.key --release app 1.0 any $kind.app >said 2>&1 ||
        bad "nothing signed: $(cat said)"
    result=0
    ./check $kind.app $kind.keys >said 2>&1 || result=$?
    if [ $kind = both ]; then
        [ $result = 0 ] || bad "a good release is refused: $(cat said)"
        ./check_release app 1.0 any $kind.app $kind.app.sig $kind.keys >said 2>&1 || bad "the example: $(cat said)"
    else
        [ $result = 1 ] || bad "$kind alone is enough (exit $result)"
        # refused for that, and not since something went wrong here: with only its kind missing
        grep -q "can.t be checked here" said || bad "$kind alone: another reason: $(cat said)"
        "$prefix/bin/qupdate" verify --pub $kind.pub --release app 1.0 any $kind.app >said 2>&1 ||
            bad "$kind alone isn't good by itself: $(cat said)"
    fi
done

result=0
"$prefix/bin/qupdate-fetch" --out x --max 1 --ca-file /dev/null https://x.invalid/ 2>said || result=$?
[ $result = 3 ] || bad "qupdate-fetch goes on without trusted certificates (exit $result)"
if grep -q "accept any server" said; then bad "qupdate-fetch accepts any server"; fi
# A server on this machine: taken with its own authority, and with no other
for ca in good bad; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
        -pkeyopt ec_param_enc:named_curve -nodes -keyout $ca.key -out $ca.pem \
        -days 2 -subj "/CN=$ca" -addext "subjectAltName=IP:127.0.0.1" 2>said || bad "no certificate made: $(cat said)"
done
cat >server.py <<'P'
import http.server, socketserver, ssl
# (not an HTTPServer: that asks for this machine's name first, which can take long)
s = socketserver.TCPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
c.load_cert_chain("good.pem", "good.key")
s.socket = c.wrap_socket(s.socket, server_side=True)
print(s.server_address[1], flush=True)
s.serve_forever()
P
python3 server.py >port 2>server.said &
server=$!
trap 'kill $server 2>/dev/null || :' EXIT
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    [ -s port ] || ! kill -0 $server 2>/dev/null || sleep 0.5
done
if [ ! -s port ] || ! kill -0 $server 2>/dev/null; then bad "the test's own server didn't start: $(cat server.said)"; fi
for ca in good bad; do
    result=0
    "$prefix/bin/qupdate-fetch" --out got.$ca --max 1000 --any-address --ca-file $ca.pem \
        "https://127.0.0.1:$(cat port)/app" 2>said || result=$?
    case $ca$result in
        good0) cmp -s app got.good || bad "qupdate-fetch brought another file" ;;
        bad3) [ ! -e got.bad ] || bad "a file from a server nobody vouches for" ;;
        *) bad "qupdate-fetch with the $ca authority: exit $result: $(cat said)" ;;
    esac
done
echo "strict: both kinds of signature, and certificates"
