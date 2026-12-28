# qupdate

A small C library and two programs for software that updates itself.

- **Check**: is this release signed by a key my program trusts? (`qupdate.h`)
- **Sign**: make keys, sign, verify, on a desk or in a release job (`qupdate`, `qupdate_sign.h`)
- **Download**, if you want it: one file over https, within fixed limits (`qupdate-fetch`, `qupdate_fetch.h`)

It does not install anything. What to do with a good release is up to your program.

A release is signed twice: with ECDSA P-256, which is well tried, and with ML-DSA-65 (FIPS 204), which
holds up against a quantum computer. Both must be good, and by the same key. Your program never says so
itself: it hands over the content, the signature and its trusted keys, and gets an answer. If the kinds
of signature change one day, the library changes and your program doesn't.

## An example

A made-up program, *Teapot*, is released as `teapot-1.4-linux-x64.tar.gz`.

Once, make the key in use and the next one, and the list of trusted keys to build into Teapot:

```sh
qupdate newkey teapot-1        # teapot-1.key (secret) and teapot-1.pub
qupdate newkey teapot-2
qupdate keys teapot_keys.h --c TEAPOT_KEYS teapot-1.pub teapot-2.pub
```

For each release, make `teapot-1.4-linux-x64.tar.gz.sig` and publish it beside the archive:

```sh
qupdate sign --key teapot-1.key --release teapot 1.4 linux-x64 teapot-1.4-linux-x64.tar.gz
```

In Teapot, get the `.sig` first. It says how large the archive is and what its hash must be:

```c
#include "qupdate.h"
#include "teapot_keys.h"

struct qu_release r = {.product = "teapot", .version = "1.4", .platform = "linux-x64"};
int result = qu_release_check(sig, sig_n, TEAPOT_KEYS, sizeof TEAPOT_KEYS, &r, NULL);
if (result != QU_GOOD)
    return refuse(qu_result_text(result));
/* now get the archive, no more than r.size bytes of it */
if (!qu_release_matches(&r, archive, archive_n))
    return refuse("not the archive that was signed");
/* install these very bytes, not a file that may have changed since */
```

Product, version and platform are any text you like. Your program fills them in from what it asked for,
never from what it got, so a good signature for something else doesn't fit. To sign something of your
own instead, such as a list of files and their hashes, leave out `--release` and use `qu_check`.

**Going back to an older release** is not prevented: an old release still has its good signature. If your
program must only go forward, compare the versions before you install.

**The version number itself** can be trusted only once `qu_release_check` has said *good*. If your program learns
from an unsigned page which version is the newest, whoever controls that page can hide a new one or offer an old
one. They can't make up a release.

## Using it

With CMake, by a fixed version and hash ([CPM](https://github.com/cpm-cmake/CPM.cmake) works the same way):

```cmake
include(FetchContent)
FetchContent_Declare(qupdate URL https://github.com/SkillDoAI/qupdate/archive/refs/tags/v0.2.0.tar.gz
    URL_HASH SHA256=...)
FetchContent_MakeAvailable(qupdate)
target_link_libraries(teapot PRIVATE qupdate::qupdate)
```

The names inside `small` all begin with `qu_`, so a program can have its own mbedTLS beside it. What a
parent project sets with `set(QU_REQUIRE ...)` counts, and configuring prints what is in force. If several parts of
a project use this library, the first one to add it settles that for all; `qu_required()` tells a program what it got.

| Option | Default | |
|---|---|---|
| `QU_REQUIRE` | `p-256+ml-dsa-65` | what a signature must have; also `ml-dsa-65` or `p-256` alone |
| `QU_CRYPTO` | `small` | `small`: mbedTLS and mldsa-native, built in. `openssl`: yours, 3.5 or later for ML-DSA-65 |
| `QU_BUILD_TOOL` | on by itself, off in your project | `qupdate` and the signing library |
| `QU_BUILD_FETCH` | off | `qupdate-fetch` and the download library |
| `QU_MBEDTLS_DIR`, `QU_MLDSA_DIR` | | unpacked sources of these; otherwise they are downloaded and checked against a hash |
| `QU_FETCH_NO_CERTIFICATE_CHECK` | off | **insecure**, see below |

What is required is settled when the library is built. Nothing that comes from a server can change it.

To copy files instead, the check with OpenSSL is `include/qupdate.h` and `src/blob.h`, `check.c`,
`crypto.h`, `crypto_openssl.c`. For one kind of signature only, define `QU_REQUIRE_MLDSA65_ONLY` or
`QU_REQUIRE_P256_ONLY` for all of them. Everything is C11 with a plain C interface that C++ can include.

### Platforms

| | Linux | macOS | Windows |
|---|---|---|---|
| Checking | yes | yes | builds with MinGW, not yet run |
| `qupdate` | yes | yes | builds with MinGW, not yet run |
| `qupdate-fetch` | yes | yes | no |

### What it was tested against

No outside auditor has looked at it. The tests, the fuzzing and the reviews so far are the project's own, the reviews
by AI models. What was run, on macOS (arm64) and Linux (arm64, glibc and musl):

- NIST's test vectors for ML-DSA-65, and signatures made and checked with OpenSSL
- each build mode, with both crypto libraries; with `small`, every single memory allocation failing once
- damaged and made-up signatures, keys and release files, by random change and by guided fuzzing
- for `qupdate-fetch`, some 950 downloads from broken and hostile servers in a network of its own
- all of it again under the address and undefined-behaviour checkers

Not run yet: Windows, 32-bit and x86-64 (they build), the key services of AWS and Google, and the example release job.
[SECURITY.md](SECURITY.md) has what it protects against and what it doesn't.

To build: CMake 3.18 and a C11 compiler. To run: nothing else; `qupdate` needs no OpenSSL.

## Downloading

`qupdate-fetch --out FILE --max BYTES https://...` gets one file, or tries several addresses in order. It
gives up at `--max` bytes, after `--time` seconds in all and after `--idle` seconds of silence, can
`--resume`, and follows up to 8 redirects. TLS 1.2 or 1.3 only.

- The server's certificate must be good, by the system's authorities or those in `--ca-file`.
- It connects to port 443 of public internet addresses only, also after a redirect, so that a server can't
  send it to your router or printer. `--any-port` and `--any-address` lift that. One it can't recognise is
  your router's own outside address.
- Certificates that were withdrawn early (revoked) are not recognised. An authority that is limited to certain names
  is refused, since the limit isn't checked.
- One download at a time into the same file; a second one gives up at once.
- `--resume` goes on from what is there, which may be the start of another file. If the check then fails, fetch once
  more without it.
- Open the finished file once, and check and install what you read from that: the name may get a newer file at
  any time.
- `QU_FETCH_NO_CERTIFICATE_CHECK`, when building, takes any server's certificate. It is for machines whose
  clock or list of authorities can't be relied on. Such a build says so on every run and refuses `--ca-file`.
  Use it only if everything downloaded is checked with `qu_check` or `qu_release_check` before use. Anyone on
  the way can then see and change what is sent.
- A good certificate says who sent a file, not that it is right. Always check the signature too.

`qu_fetch()` is the same as a function. It runs one download at a time and starts a child process to look
up names, so a program with threads should start `qupdate-fetch` instead.

## More

- [Keys and signing](docs/SIGNING.md): release jobs, key services, replacing a key, moving to a new kind of signature
- [File formats](docs/FORMAT.md), byte by byte
- [Third-party code and licences](THIRD-PARTY.md)

- [Security](SECURITY.md): what it protects against and what not, how it is tested, reporting a problem
- [Examples](examples): `check_release.c`, `sign_message.c`, and `release.sh`, a whole release from the first
  key to the check
- The programs' own help: run them without arguments

`make docs` writes the public interface as HTML into `build/docs/html`, from the comments in `include/` (needs
Doxygen).

| | |
|---|---|
| `make` | the library, `qupdate` and `qupdate-fetch`, in `build/` |
| `make test` | all tests, the examples too |
| `make sanitize` | the same under the address and undefined-behaviour checkers |
| `make fuzz SECONDS=600` | guided fuzzing (needs Clang with libFuzzer: `CC=clang make fuzz`) |
| `make install` | programs, headers and libraries |

They are short names for the CMake build: `cmake -B build && cmake --build build && ctest --test-dir build`.

MIT licence, Copyright (c) 2026 SkillDoAI.
