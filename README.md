# qupdate

A small C library and two programs for software that updates itself.

- **Check**: is this release signed by a key my program trusts? (`qupdate.h`)
- **Sign**: make keys, sign, verify, on a desk or in a release job (`qupdate`, `qupdate_sign.h`)
- **Download**, if you want it: over https, within fixed limits (`qupdate-fetch`, `qupdate_fetch.h`)

It brings and it checks. Where a file may come from, what it replaces and whether it is installed at all is up to
your program.

A release is signed twice: with ML-DSA-87 (FIPS 204) and with SLH-DSA-SHA2-128s (FIPS 205), both NIST standards
that hold up against a quantum computer. Both must be good, and by the same key. Your program never says so
itself: it hands over the content, the signature and its trusted keys, and gets an answer. If the kinds
of signature change one day, the library changes and your program doesn't (unless it compares `qu_required()`).

Why these two: on 30 December 2026 NSA, NIST, CISA and others
[asked for a quick move](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/)
from P-256, Ed25519 and other elliptic curves to post-quantum signatures. ML-DSA is NIST's general one, and rests on
lattices, a fairly young field. SLH-DSA rests on nothing but SHA-256 and stands beside it in case a flaw is found there.
The price: a signature file is about 12.5 KB, and signing takes about half a second. Either kind can also be had alone.

## Quick start

From nothing to a checked release in a few minutes. You need a C compiler, `make` and CMake.

**1. Build it, and see it work.** The second line makes keys, signs a file, checks it, and shows what is refused:

```sh
git clone https://github.com/SkillDoAI/qupdate && cd qupdate && make
sh examples/release.sh build
export PATH="$PWD/build:$PATH"
```

**2. Make your keys**, once. We do it for a made-up program, *Teapot*, in a folder of its own. One key is in use, one is
for later, and a header with both goes into your program. Each asks for a pass phrase of at least 20 bytes (a plain
letter is one), 6 of them different:

```sh
mkdir ../teapot && cd ../teapot
qupdate newkey teapot-1        # teapot-1.key (secret: keep it safe, and out of git) and teapot-1.pub
qupdate newkey teapot-2
qupdate keys teapot_keys.h --c-array TEAPOT_KEYS teapot-1.pub teapot-2.pub
```

**3. Sign a release**, each time. This makes `teapot-1.4.tar.gz.sig`; publish it beside the archive:

```sh
echo "imagine an archive" >teapot-1.4.tar.gz
qupdate sign --key teapot-1.key --release teapot 1.4 linux-x64 teapot-1.4.tar.gz
```

**4. Check it in your program.** This is all of `teapot.c`:

```c
#include "qupdate.h"
#include "teapot_keys.h"

int main(void)
{
    struct qu_release r = {.product = "teapot", .version = "1.4", .platform = "linux-x64"};
    const uint64_t max = (uint64_t)100 << 20; /* your own limit, 100 MB */
    FILE *f;

    int result = qu_release_open("teapot-1.4.tar.gz", "teapot-1.4.tar.gz.sig",
                                 TEAPOT_KEYS, sizeof TEAPOT_KEYS, max, &r, &f);
    if (result != QU_GOOD) {
        fprintf(stderr, "refused: %s\n", qu_result_text(result));
        return 1;
    }
    printf("good: %llu bytes\n", (unsigned long long)r.size);
    /* unpack and install from f here */
    fclose(f);
    return 0;
}
```

And all of `CMakeLists.txt`:

```cmake
cmake_minimum_required(VERSION 3.18)
project(teapot C)
set(QU_BUILD_FETCH ON) # only for downloads, step 5
add_subdirectory(../qupdate qupdate) # from step 1: the program that signs and the library that checks are of one version
add_executable(teapot teapot.c)
target_link_libraries(teapot PRIVATE qupdate_fetch) # without downloads: qupdate::qupdate
```

Build and run it. It says `good: 19 bytes`; change the archive, and it says `refused`:

```sh
cmake -B build && cmake --build build
./build/teapot
```

**5. Download it too**, if you like. Include `qupdate_fetch.h` as well, and put this in the place of `qu_release_open` and
its `if`, with an address of yours. It fetches the signature, checks it, fetches the archive and checks that:

```c
    const char *url = "https://example.com/teapot-1.4.tar.gz";
    struct qu_fetch_options o = {.file = "update.new", .max_bytes = max};

    int result = qu_fetch_release(&o, &url, 1, TEAPOT_KEYS, sizeof TEAPOT_KEYS, &r, &f);
    if (result != QU_FETCH_WHOLE) {
        fprintf(stderr, "no update: %s\n", qu_fetch_result_text(result));
        return 1;
    }
```

To try that with a server on your own machine, also set `.any_address = 1, .any_certificate = 1`: without
them it takes only public https servers with a good certificate. The signature is checked all the same.

Install from `f`. Don't open the name again: it may be another file by then. Both work for files of any size.
The version is the one you want to have, not the one that runs; how your program learns that there is a 1.4 is up to
you, and "Good to know" below says what to mind. The
[examples](https://github.com/SkillDoAI/qupdate/tree/main/examples) take all of this from the command line, and the
trusted keys from a file, which `qupdate keys trusted.bin teapot-1.pub teapot-2.pub` makes.

## Good to know

Product, version and platform are any text of 1 to 128 bytes without control characters. Your program fills them in from what it asked for,
never from what it got, so a good signature for something else doesn't fit. To sign something of your
own instead, such as a list of files and their hashes, leave out `--release` and use `qu_check`.

**Which function does what:**

| | brings files | checks the `.sig` | checks the archive |
|---|---|---|---|
| `qu_fetch_release` | yes | yes | yes |
| `qu_release_open`, for files; `qu_release_check_data`, in memory | | yes | yes |
| `qu_release_check` | | yes | **no**: it says what size and hash the archive must have; then `qu_release_matches`, or `qu_hash_add` piece by piece |
| `qu_fetch`, and the program `qupdate-fetch` | yes | **no** | **no** |
| the program `qupdate verify` | | yes | yes |

**Going back to an older release** is not prevented: an old release still has its good signature. If your
program must only go forward, compare the versions before you install.

**The version number itself** can be trusted only once the check has said *good*. If your program learns
from an unsigned page which version is the newest, whoever controls that page can hide a new one or offer an old
one. They can't make up a release.

### Large files

A download may have any size: sizes are 64-bit everywhere, on 32-bit systems too. Signing and `qu_release_open` read
piece by piece, so it needn't fit into memory. Mind these:

- A download takes 10 minutes at most unless you say `--time` or `.seconds`. For 10 GB over a slow line that is far too little.
- Keep what has come and use `--resume` after a break: exit 7 (time) or 9 (cut off). Some servers change the key of a
  connection after some 100 GB, which mbedTLS can't follow; that too is a 9.
- How far it is: look at the size of `FILE.part`.
- A `FILE.part` that another run is writing, or that it may not write to, stays as it is: exit 8.
- A full disk, or a FAT32 one at 4 GB, ends with exit 8 and removes `FILE.part`. Compare `r.size` with the free room first.

The signature takes about a millisecond, whatever the size; the time goes into SHA-256. Where the processor has
instructions for it, they are used: arm64, and x86 since about 2017 (AMD) or 2020 (Intel). That is 1 to 2 GB a second,
4 to 9 times as fast as without. `test_hash speed`, among the tests, shows what a machine does.
A graphics card can't help: each step of SHA-256 needs the one before.

## Using it

With CMake, by a fixed version and hash ([CPM](https://github.com/cpm-cmake/CPM.cmake) works the same way). Build the
program that signs from the same release: before 1.0.0 another version may sign in a way that this one refuses.

```cmake
include(FetchContent)
FetchContent_Declare(qupdate
    URL https://github.com/SkillDoAI/qupdate/releases/download/v.../qupdate-....tar.gz
    URL_HASH SHA256=...) # ready to copy: https://github.com/SkillDoAI/qupdate/releases/latest
FetchContent_MakeAvailable(qupdate)
target_link_libraries(teapot PRIVATE qupdate::qupdate)
```

To download with it too, put `set(QU_BUILD_FETCH ON)` before that and link `qupdate_fetch`.

The names inside `small` all begin with `qu_`, so a program can have its own mbedTLS beside it. What a
parent project sets with `set(QU_REQUIRE ...)` counts, and configuring prints what is in force. If several parts of
a project use this library, the first one to add it settles that for all; `qu_required()` tells a program what it got.

| Option | Default | |
|---|---|---|
| `QU_REQUIRE` | `ml-dsa-87+slh-dsa-sha2-128s` | what a signature must have; also `ml-dsa-87` or `slh-dsa-sha2-128s` alone |
| `QU_CRYPTO` | `small` | `small`: mbedTLS, mldsa-native and slhdsa-c, built in. `openssl`: checking with yours, 3.5 or later |
| `QU_BUILD_TOOL` | on by itself, off in your project | `qupdate` and the signing library |
| `QU_BUILD_FETCH` | off | `qupdate-fetch` and the download library |
| `QU_MBEDTLS_DIR`, `QU_MLDSA_DIR`, `QU_SLHDSA_DIR` | | unpacked sources of these; otherwise they are downloaded and checked against a hash |
| `QU_FETCH_NO_CERTIFICATE_CHECK` | off | **insecure**, see below |

What is required is settled when the library is built. Nothing that comes from a server can change it.

To copy files instead, the check with OpenSSL is `include/qupdate.h` and `src/blob.h`, `check.c`,
`crypto.h`, `crypto_openssl.c`; for `qu_release_open` also `release_file.h` and `release_file.c`. For one kind of signature only, define `QU_REQUIRE_MLDSA87_ONLY` or
`QU_REQUIRE_SLHDSA_ONLY` as 1 for all of them. Everything is C11 with a plain C interface that C++ can include.

After `make install`, without CMake: `cc teapot.c -lqupdate -lqu_mbedtls`; built with `QU_CRYPTO=openssl`, `-lcrypto`
too. For the downloader, `-lqupdate_fetch` before them.

Set a build type in your project (`-DCMAKE_BUILD_TYPE=Release`): without one CMake lets the compiler optimise nothing,
and checking takes several times as long.

slhdsa-c is young: its authors have made no release yet and don't recommend it for production. This library takes one
fixed commit of it, asks for the ML-DSA signature as well, and tests it against NIST's vectors and OpenSSL. Who would
rather not have it in a program builds that with `QU_CRYPTO=openssl`, or requires `ml-dsa-87` alone; either way without
the signing part, which makes both kinds and so always has it (`QU_BUILD_TOOL`, off in your project).

### Platforms

| | Linux | macOS | Windows |
|---|---|---|---|
| Checking | yes | yes | yes |
| `qupdate` | yes | yes | yes |
| `qupdate-fetch` | yes | yes | no |

### What it was tested against

No outside auditor has looked at it. The tests, the fuzzing and the reviews so far are the project's own, the reviews
by AI models. What was run:

- NIST's test vectors for ML-DSA-87 and SLH-DSA-SHA2-128s, and signatures made and checked with OpenSSL
- each build mode, with both crypto libraries; each memory allocation while checking failing once
  ([what else is made to fail](SECURITY.md))
- SHA-256 with the processor's instructions against mbedTLS without them, in every length and division
- files over 4 GB: signed, checked, and the end of a download
- damaged and made-up signatures, keys and release files, by random change and by guided fuzzing
- for `qupdate-fetch`, some 980 downloads from broken and hostile servers in a network of its own
- `make test`, so all but the guided fuzzing and the hostile servers, again under the address and undefined-behaviour
  checkers

The workflow for GitHub Actions tests on Linux (x86-64, 32-bit x86, arm64), macOS (arm64) and Windows (x86-64). It is
switched off for now: since 0.2.0 each change is tested by hand on Linux (x86-64, arm64) and macOS (arm64), under the
checkers and against the hostile servers too, and not on Windows or 32-bit x86. The guided fuzzing is run on arm64. Not run yet: the key services of
AWS and Google, and the example release job.
[SECURITY.md](SECURITY.md) has what it protects against and what it doesn't.

`make format` puts the code in one style (clang-format, ruff, shfmt); `make format-check` says whether it is.

To build: CMake 3.18 and a C11 compiler; on Linux glibc 2.25 or musl 1.1.20, or later (for `getrandom`). To run: nothing else; `qupdate` needs no OpenSSL.

## Downloading

`qupdate-fetch` and `qu_fetch` only bring a file. They **don't check any signature**: `qu_fetch_release` does, or
`qu_release_open` and `qupdate verify` afterwards.

`qupdate-fetch --out FILE --max BYTES https://...` gets one file, or tries several addresses in order. It
gives up at `--max` bytes, after `--time` seconds in all and after `--idle` seconds of silence, can
`--resume`, and follows up to 8 redirects. TLS 1.2 or 1.3 only.

- The server's certificate must be good, by the system's authorities or those in `--ca-file`. On a Mac these are
  in `/etc/ssl/cert.pem`, which lacks a few newer ones that Safari knows: try your server there once. `--any-certificate`
  (or `-k`, as in curl) takes any, for example of a server at home that made its own.
- The port is the one in the address, `https://example.com:8443/...`; without one it is 443.
- It connects to public internet addresses only, also after a redirect, so that a server can't send it to your
  router or printer. `--any-address` lifts that. One it can't recognise is your router's own outside address.
- With these two it goes anywhere: `--any-address --any-certificate`. A changed file is still refused by
  the signature check. What the signature can't undo is the request itself: the address you gave, or one it
  redirects to, gets a `GET`, and on some devices that alone does something.
- Certificates that were withdrawn early (revoked) are not recognised. An authority that is limited to certain names,
  the trusted one too, or to other uses than servers, is refused, since the limit isn't checked.
- One download at a time into the same file; a second one gives up at once. That holds while `FILE.part` is being
  written. `qu_fetch_release` also keeps an empty `FILE.lock` until it is done, checking included: that keeps out other
  calls of `qu_fetch_release`, but not a plain download into the same file.
- `--resume` goes on from what is there, which may be the start of another file. (It starts afresh if others can
  write to `FILE.part`, as on a FAT disk mounted for everybody.) If the check then fails, fetch once
  more without it.
- Download into a folder that only your program can write to. The lock on `FILE.part` keeps out other runs of
  `qupdate-fetch`, not a program that doesn't ask for it.
- A finished file is written to the disk before it gets its name, so that a power cut leaves the old file or the new one,
  whole. That is as good as the filesystem and the disk: FAT, or a disk that says "written" too early, can lose both.
  Success doesn't mean that the new *name* is on the disk already: after a power cut the old file may be back, or none
  if there was none. A disk that fails just then is a note on stderr. We tested stopped programs, not power cuts.
- Open the finished file once, and check and install what you read from that: the name may get a newer file at
  any time.
- `QU_FETCH_NO_CERTIFICATE_CHECK`, when building, takes any server's certificate, always. It is for machines whose
  clock or list of authorities can't be relied on. Such a build says so on every run and refuses `--ca-file`.
  Use it only if everything downloaded is checked before use, the file itself and not only its `.sig`:
  `qu_release_open` and `qu_fetch_release` do both, after `qu_release_check` comes `qu_release_matches`. Anyone on
  the way can then see and change what is sent. The same goes for `--any-certificate`.
- A good certificate says who sent a file, not that it is right. Always check the signature too.

`qu_fetch()` is the same as a function. It runs one download at a time and starts a child process to look
up names, so a program with threads should start `qupdate-fetch` instead.

## More

- [Keys and signing](docs/SIGNING.md): release jobs, key services, replacing a key, moving to a new kind of signature
- [File formats](docs/FORMAT.md), byte by byte
- [What stays the same](docs/COMPATIBILITY.md) from one version to the next, and how something is given up
- [Third-party code and licences](THIRD-PARTY.md)

- [Security](SECURITY.md): what it protects against and what not, how it is tested, reporting a problem
- [Examples](https://github.com/SkillDoAI/qupdate/tree/main/examples): `fetch_update.c`, `check_release.c`,
  `sign_message.c`, and `release.sh`, a whole release from the first key to the check
- The programs' own help: run them without arguments
- For coding agents: [a skill](https://github.com/SkillDoAI/qupdate/blob/main/skills/qupdate/SKILL.md), to copy into the
  skills folder of yours, such as `~/.claude/skills/qupdate/`

`make docs` writes the public interface as HTML into `build/docs/html`, from the comments in `include/` (needs
Doxygen; 1.16.1 is the one we use).

| | |
|---|---|
| `make` | the library, `qupdate` and `qupdate-fetch`, in `build/` |
| `make test` | all tests, the examples too |
| `make sanitize` | the same under the address and undefined-behaviour checkers |
| `make coverage` | which lines and branches no test runs (Clang and LLVM's tools: `CC=clang make coverage`) |
| `make hostile` | the downloader against broken and hostile servers (Linux, as root, in a container that may set up networks: see `tests/fetch_test.py`) |
| `make fuzz SECONDS=600` | guided fuzzing (needs Clang with libFuzzer: `CC=clang make fuzz`) |
| `make install` | programs, headers and libraries |

They are short names for the CMake build: `cmake -B build -DQU_BUILD_FETCH=ON && cmake --build build && cd build && ctest`.

MIT licence, Copyright (c) 2026 SkillDoAI.
