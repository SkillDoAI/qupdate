# Third-party code

No third-party code is in this repository. Depending on the options, the build uses:

| | Used for | Version | Licence | From |
|---|---|---|---|---|
| [mbedTLS](https://github.com/Mbed-TLS/mbedtls) | P-384, SHA-256, SHA-384, key files, TLS | 3.6.8 | Apache-2.0 or GPL-2.0-or-later | its release archive, by SHA-256 |
| [mldsa-native](https://github.com/pq-code-package/mldsa-native) | ML-DSA-65 | 2.1.0 | Apache-2.0 or ISC or MIT | its release archive, by SHA-256 |
| [OpenSSL](https://www.openssl.org) | with `QU_CRYPTO=openssl`, checking | yours, 3.5 or later for ML-DSA-65 | Apache-2.0 | your system |

A program that has them built in must pass on their copyright notices and licences.

`tests/mldsa_acvp.txt` is made from test cases of NIST's [ACVP-Server](https://github.com/usnistgov/ACVP-Server); their
notice is in `tests/mldsa_acvp.LICENSE`. It is used by the tests only.
