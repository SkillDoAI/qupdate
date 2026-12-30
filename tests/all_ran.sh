#!/bin/sh
# all_ran.sh BUILD [no-openssl | windows] - did every one of these tests run in BUILD, to the end? One that was never
# set up, or skipped for want of a program (it says "left out"), doesn't make ctest fail.
#
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 SkillDoAI
log=$1/Testing/Temporary/LastTest.log
want="check-small check-small_p256 check-small_mldsa65 check-small_later check-small_later_p256 vectors-small threads-small fuzz-small
    hash old-0_1 embed-OFF embed-flags embed-settings embed-config embed-QU_REQUIRE_P256_ONLY embed-MBEDTLS_USER_CONFIG_FILE tool must-check terminal faults
    fetch-fuzz fetch-unit sign-unit fetch-local readme example-fetch example-message example-release large
    verify-small-p-256+ml-dsa-65 verify-small-p-256 verify-small-ml-dsa-65"
[ "$2" != windows ] || want="check-small check-small_p256 check-small_mldsa65 check-small_later check-small_later_p256 vectors-small
    threads-small fuzz-small hash old-0_1 embed-OFF embed-flags embed-settings embed-QU_REQUIRE_P256_ONLY
    embed-MBEDTLS_USER_CONFIG_FILE example-message
    verify-small-p-256+ml-dsa-65 verify-small-p-256 verify-small-ml-dsa-65"
[ "$2" ] || want="$want check-openssl check-openssl_p256 check-openssl_mldsa65 check-openssl_later check-openssl_later_p256
    vectors-openssl threads-openssl fuzz-openssl
    verify-openssl-p-256+ml-dsa-65 verify-openssl-p-256 verify-openssl-ml-dsa-65"
missing=0
for t in $want; do
    tr -d '\r' <"$log" | awk -v t="$t" '/ Testing: / {on = $NF == t} on && /^Test (Passed|Pass Reason)/ {ok = 1} END {exit !ok}' || {
        echo "didn't run: $t"
        missing=1
    }
done
known='^$' # without OpenSSL one part of "tool" can't run
[ "$2" != no-openssl ] || known='no OpenSSL with ML-DSA'
if grep 'left out' "$log" | grep -v "$known"; then missing=1; fi
exit $missing
