# What stays the same

A program that updates itself can't be fixed from outside once its updates no longer work. So:

Versions are MAJOR.MINOR.PATCH, in the header (`QU_VERSION`, and `QU_VERSION_NUMBER` for `#if`) and from
`qu_version()`, the library that was linked. **Until 1.0.0** a new MINOR may break what is promised here, and
its release notes say what; a new PATCH doesn't. **From 1.0.0 on** only a new MAJOR may.

## Your code

- A C11 or C++11 program that uses what the headers describe goes on compiling, and means the same. That is
  said of errors, not of warnings: one that is new, such as "this is going away" or "this `switch` leaves out
  an answer", stops a program that treats warnings as errors. Leave that option off where others build your
  program. Functions, their parameters and the values of the answers and errors stay.
- What may come: functions, kinds of signature, answers and errors, and fields at the end of a `struct`. So
  set a `struct` to zero before you fill it in (`struct qu_release r = {0};` or `= {.product = ...}`): zero
  means "as before". And take every answer you don't know for a no: only `QU_GOOD` is good.
- The sizes to reserve (`QU_SIGNATURE_MAX`, `QU_KEYS_MAX`, `QU_RELEASE_MAX`, `QU_KEY_FILE_MAX` and the like)
  stay.
- Something that is to go is marked first: the compiler warns, and the header says what to use instead. It
  works for the rest of that MAJOR version, and there is at least one MINOR version that warns.
- These are static libraries: compile your program with the header of the version it links to. Nothing is
  promised for a program that was compiled with another one.

## What a signature must have

- The default of `QU_REQUIRE`, and what each of its values requires, change only with a MAJOR version. No
  smaller update makes a program refuse releases that it took before, or take ones that it refused, except to
  close a security hole; the release notes then say so first.
- A new kind of signature comes in two steps. A MINOR version can make and check it if you name it
  (`QU_REQUIRE`, `newkey --only`). A later MAJOR version may require it without being asked. In between,
  releases carry the old and the new kind, and programs with the old library pass over the one they don't
  know: "Moving to a new kind of signature" in [SIGNING.md](SIGNING.md).
- A kind that is given up is no longer required or made. Keys and signatures that have it can still be read.
  (P-256 and ML-DSA-65 went this way in 0.3.0, at once instead of in two steps: nobody depended on them yet. A
  secret key with it opens only with the `qupdate` that made it.)
- `newkey` and `qu_key_new` without a name make the same kinds of parts within a MAJOR version.

## Files

- Signatures, trusted keys, public and secret key files and release files ([FORMAT.md](FORMAT.md)) carry the
  version of their format. Every later version reads what an earlier one has written. (Whether it accepts a
  signature is another question: see above.) If a format ever has to change, it gets a new first line or a new
  magic number, and the old one goes on being read.
- The library writes the old format as long as the MAJOR version stays the same.

## The programs

Commands, options and exit codes of `qupdate` (0: done, or good; 1: refused, or failed; 2: a command it
doesn't know) and `qupdate-fetch` (`enum qu_fetch_result`) are kept like functions, and so are the names for
CMake: `qupdate::qupdate`, `qupdate_fetch`, and the options in the README. Messages for people are not: don't
take them apart in a script.

`tests/old/` has a program for each version that made this promise. It is compiled and run against today's
library, and isn't edited once its version is released. (0.3.0 broke the promise of 0.1 and 0.2, so theirs are gone.)
