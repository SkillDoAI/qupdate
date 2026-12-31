---
name: qupdate
description: Use when adding self-update, signed releases or update verification to a C or C++ program with the qupdate library, when making or replacing its signing keys, when signing a release with the qupdate program, or when qupdate refuses a file ("damaged, or not what was signed", "not signed by a trusted key").
---

# qupdate

A C library that downloads a release and checks that a trusted key signed exactly it, and a program that makes keys and
signs. Which version is wanted, and putting it in the place of the old one, is the application's part.

**The rule:** install only from the `FILE *` that `qu_fetch_release` or `qu_release_open` gave you. Everything else from
the server, the version number too, is unproven.

## Which function

| Situation | Use |
|---|---|
| Linux or macOS, get it and check it | `qu_fetch_release` (`qupdate_fetch.h`, target `qupdate_fetch`) |
| The file is here already; or Windows, or an own downloader | `qu_release_open` (`qupdate.h`, target `qupdate::qupdate`) |
| It is in memory | `qu_release_check_data` |
| Something small that isn't a release, up to 64 KB | `qu_check`; signed without `--release` |
| Only bytes, such as a page with the newest version | `qu_fetch`: **checks no signature** |
| The program has several threads | start the program `qupdate-fetch`, then `qu_release_open` |

## CMake

```cmake
include(FetchContent)
set(QU_BUILD_FETCH ON) # for the downloader
FetchContent_Declare(qupdate GIT_REPOSITORY https://github.com/SkillDoAI/qupdate GIT_TAG v0.3.0) # the newest: https://github.com/SkillDoAI/qupdate/releases/latest
FetchContent_MakeAvailable(qupdate)
target_link_libraries(app PRIVATE qupdate_fetch)
```

Set `CMAKE_BUILD_TYPE` (Release), or checking is slow. The signing program isn't built inside another project. Build it
first, with `make`, from a clone of the same version (`git clone --branch v0.3.0 https://github.com/SkillDoAI/qupdate`; it
is `build/qupdate`): the keys are needed before the application can be built, and another version may sign in a way that
the application refuses.

## Keys, once

The person who owns the releases does this, at a terminal, and types the pass phrases. Don't invent real keys or
pass phrases for them; make throwaway ones for tests.

```sh
qupdate newkey app-1      # app-1.key is secret; app-1.pub isn't
qupdate newkey app-2      # for the day app-1 is lost or stolen: keep it somewhere else
qupdate keys app_keys.h --c-array APP_KEYS app-1.pub app-2.pub
echo '*.key' >>.gitignore
```

Commit `app_keys.h` and the `.pub` files. **Both keys go in from the first release on:** a program in the field trusts
only what it was built with. Once `app-1` is lost, those that don't know `app-2` can never be updated again.

## Each release

```sh
qupdate sign --key app-1.key --release app 1.5 linux-x64 app-1.5-linux-x64   # the program itself
qupdate verify --pub app-1.pub --release app 1.5 linux-x64 app-1.5-linux-x64
```

Upload the file and its `.sig` side by side, then change the page that names the newest version. Product, version and
platform must be, letter for letter, what the program asks for. In scripts: `--pass-file FILE`, `--pass-env VARIABLE`
or the variable `QU_PASSPHRASE`; never the pass phrase itself on the command line. `sign` refuses if the `.sig` is there
already: delete an old one, or `--add` a second key's signature to it.

## The update

```c
#include <qupdate_fetch.h>
#include "app_keys.h"

/* QU_FETCH_WHOLE (0): *f is the checked file. path: in a folder that only this program can write to */
static int get_update(const char *url, const char *version, const char *path, FILE **f)
{
    struct qu_release r = {.product = "app", .version = version, .platform = "linux-x64"};
    struct qu_fetch_options o = {.file = path, .max_bytes = (uint64_t)100 << 20};
    int result = qu_fetch_release(&o, &url, 1, APP_KEYS, sizeof APP_KEYS, &r, f);
    if (result != QU_FETCH_WHOLE)
        fprintf(stderr, "no update: %s\n", qu_fetch_result_text(result));
    return result;
}
```

Around it, in this order:

1. **Newest version:** a small page with a small `max_bytes`, by `int qu_fetch(const struct qu_fetch_options *,
   const char *const *urls, int n)`: `QU_FETCH_WHOLE`, and it is in `.file`. Allow only the characters of a version,
   since it goes into an address. Compare number by number (1.10 is above 1.9) and go on only if it is **higher** than the
   running one: an old release has a good signature too.
2. **Folder:** find the running program (`/proc/self/exe`; `_NSGetExecutablePath` on macOS), resolve links with
   `realpath`, and `mkdtemp` beside it, so that `rename` stays on one disk.
3. **`get_update`.** Print the result; there is no other way to learn why it refused.
4. **Install:** copy from `f` into a new file in that folder, set its mode, `fsync`, `rename` it over the program. If you
   signed an archive, unpack the program from `f` instead: qupdate doesn't. Look at every result, `fclose` too. Don't
   open the downloaded name again. A program that runs can be renamed over on Linux and macOS, not written into.
5. **Clean up:** the file and its `.sig` are yours to delete; after a failure also `path.part` and `path.sig.part`.

A download may take 600 seconds in all and 20 without a byte: set `.seconds` and `.idle_seconds` for large files.
Files 0, 1 and 2 must be open. Ignore `SIGXFSZ`, or a limit for file sizes ends the program. Messages go to stderr with `.name`
before them; that can't be turned off.

## Trying it at home

A server on your own machine needs `.any_address = 1`, and `.any_certificate = 1` or `.ca_file`. Tie them
to a test switch. It is always https; the signature is checked all the same. Try these, each must leave the
old program as it is: one byte changed, no `.sig`, another version's file under the new name, a lower version, another key.

## When it says no

| Answer | Usual reason |
|---|---|
| signed for another release | product, version or platform differ by a letter between `--release` and `struct qu_release` |
| not signed by a trusted key | built with another `app_keys.h`; or signed with a key that isn't in it |
| the signature can't be checked here | a kind is missing (`newkey --only`, another `QU_REQUIRE`), or the trusted keys are damaged |
| damaged, or not what was signed | the file changed after signing (stripped, packed again); a proxy or an old cached copy |
| options or an address that can't be used | not https; no `.max_bytes` |
| no connection | an address at home without `.any_address` |

Never answer a refusal by weakening the check. `--resume` or `.resume` after a break may have the wrong start; `qu_fetch`
callers fetch once more without it, `qu_fetch_release` does that itself.

More, in the repository: `README.md`, `docs/SIGNING.md` (release jobs on GitHub, key services, replacing a key),
`SECURITY.md` (what it doesn't protect against), `examples/`, and `build/qupdate` without arguments.
