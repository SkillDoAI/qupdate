# Security

## What it protects against

Somebody who controls the server, the network, the names, or a mirror: they can keep an update from arriving,
but not make a program take one that isn't signed with a key it trusts.

- `qu_check` and `qu_release_check` say *good* only if every required kind of signature is there and right, all
  by the same trusted key, over exactly this content.
- Everything that comes from outside is limited in size before it is read. In what your program hands over, only zeros
  may follow the signature, and they are looked at to the end: read no more than `QU_RELEASE_MAX` bytes from outside.
  Nothing in a release file is
  used before its signature is good.
- When in doubt the answer is not *good*: out of memory, a kind it doesn't know, a damaged key.

## What it doesn't

- **A stolen key.** Whoever has one can sign. See [replacing a key](docs/SIGNING.md).
- **Going back.** An old release keeps its good signature. Compare versions: never accept one that isn't above yours.
- **Being kept from updates.** Somebody on the way can hold them back, and you see only that none came.
- **What happens after the check.** Install the bytes that were checked, not a file that could have changed.
- **What you sign.** Two files signed as the same release can stand in for each other, and a signed list of trusted
  keys is believed by programs that read theirs from a file ([more](docs/SIGNING.md)).
- **A machine that is already taken over**, or a signing machine that is.
- **Your ignoring the answer.** Only 0, `QU_GOOD`, is good.

[Compared with The Update Framework](docs/TUF.md), attack by attack.

## How it is tested

`make test` has:

- every policy with both crypto libraries, also in a library built only to check; and NIST's test vectors
- failures: each allocation while checking (with both libraries), signing and reading keys (mbedTLS and mldsa-native; slhdsa-c makes none)
  fails once, except that only the first few are tried for making a key. In `qupdate` each call
  listed in `tests/fault.h` fails once during its usual work. In `qupdate-fetch` at least 80 % of them do, most often 95 %,
  and each kind of call: their number differs from run to run. Other calls, and those inside mbedTLS, OpenSSL
  and the C library, are not made to fail
- random damage to signatures, keys and servers' answers
- a server on the same machine: certificates, broken downloads, and a signed release from the download to the check
  (`qu_fetch_release`, whose own calls fail once each)

`make hostile` has the downloader against broken and hostile servers. `make coverage HOSTILE=1` shows what none of this runs:
about 2 % of the lines and 8 % of the branches, most of them for failures inside the crypto libraries. `make threads` looks for
threads that get in each other's way, `make policy` whether what was installed is as strict as it should be. `make
sanitize` is `make test` under the address and undefined-behaviour checkers, and `make fuzz` lets libFuzzer look for its
own way in. Our own code has been
through a review by the CERT C rules, clang-tidy and GCC's analyzer. No outside auditor has looked at it.

Our own builds use the protections of the [OpenSSF guide](https://best.openssf.org/Compiler-Hardening-Guides/), as far as
the compiler has them; in your project, set `QU_HARDEN=ON` for that.

## Reporting a problem

Please use "Report a vulnerability" under *Security* on the [project's page](https://github.com/SkillDoAI/qupdate/security), not a public issue.
