# Third-party code

No third-party code is in this repository. Depending on the options, the build uses:

| | Used for | Version | Licence | From |
|---|---|---|---|---|
| [mbedTLS](https://github.com/Mbed-TLS/mbedtls) | SHA-256, key files, TLS | 3.6.8 | Apache-2.0 or GPL-2.0-or-later | its release archive, by SHA-256 |
| [mldsa-native](https://github.com/pq-code-package/mldsa-native) | ML-DSA-87 | 2.1.0 | Apache-2.0 or ISC or MIT | its release archive, by SHA-256 |
| [slhdsa-c](https://github.com/pq-code-package/slhdsa-c) | SLH-DSA-SHA2-128s | commit `1e70e4c` (it has no releases) | Apache-2.0 or ISC or MIT | the archive of that commit, by SHA-256 |
| [OpenSSL](https://www.openssl.org) | with `QU_CRYPTO=openssl`, checking | yours, 3.5 or later | Apache-2.0 | your system |

A program that has them built in must pass on their copyright notices and licences.

`tests/mldsa_acvp.txt`, `slhdsa_acvp.txt` and `slhdsa_keys.txt` are made from test cases of NIST's
[ACVP-Server](https://github.com/usnistgov/ACVP-Server); their notice is in `tests/acvp.LICENSE`. The tests alone use them.
