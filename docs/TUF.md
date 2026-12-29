# Compared with The Update Framework

[The Update Framework](https://theupdateframework.github.io/specification/latest/) (TUF, read at version 1.0.37)
is the reference for updating software safely. qupdate is **not** an implementation of it and can't read its
files. TUF looks after a repository with many files and several people who sign; qupdate checks one file by one
publisher. If you have the first, use TUF.

These are the attacks TUF names (1.5.2), and who deals with them here:

| Attack | Here |
|---|---|
| Arbitrary software | qupdate: both signatures, by a trusted key |
| Endless data | qupdate: every reader has a limit; `qupdate-fetch --max` for the download |
| Wrong software | qupdate: product, version, platform, size and SHA-256 are signed |
| Mix-and-match | a release is one file; if yours has several, sign an archive of them |
| Extraneous dependencies | nothing is resolved or fetched on the side |
| Rollback | **your program**: never accept a version that isn't above the installed one |
| Fast-forward | **your program**: only the installed version counts, never one that was merely announced |
| Indefinite freeze | **not detected**: a signature has no end date. Tell the user how old the last update is |
| Malicious mirrors | they can block an update, as in TUF, but not change it |
| Key compromise | partly: a second, spare key is trusted from the start; no thresholds, no revocation |

What else is different:

- **Several signers.** TUF can ask for 2 of 3 people. Here one key is enough; its two parts are two kinds of
  signature, not two people.
- **New keys.** In TUF the old and the new keys both sign the change (5.3.4). Here the new list of trusted keys comes
  with a release that a trusted key signed; [SIGNING.md](SIGNING.md) has the order of the steps.
- **Post-quantum signatures.** TUF allows other schemes than its own three but defines none for this; here
  ML-DSA-65 is required next to ECDSA.

## What your program should do

1. Find out what the newest version is, from anywhere: that answer need not be trusted.
2. Stop unless it is above the installed one. Compare the numbers, not the text.
3. Download the release file (`.sig`) into a new file, with a limit: `QU_RELEASE_MAX`.
4. `qu_release_check` with *your* product and platform and the version from step 2.
5. Refuse a `size` that is above your own limit, then download the archive, no more than `size` bytes of it.
6. `qu_release_matches` over the whole archive. A good signature alone says nothing about the bytes you got.
7. Install the bytes that were checked. If anything failed, keep what is installed and try again later.
