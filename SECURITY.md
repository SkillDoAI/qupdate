# Security

## What it protects against

Somebody who controls the server, the network, the names, or a mirror: they can keep an update from arriving,
but not make a program take one that isn't signed with a key it trusts.

- `qu_check` and `qu_release_check` say *good* only if every required kind of signature is there and right, all
  by the same trusted key, over exactly this content.
- Everything that comes from outside is limited in size before it is read, and nothing in a release file is
  used before its signature is good.
- When in doubt the answer is not *good*: out of memory, a kind it doesn't know, a damaged key.

## What it doesn't

- **A stolen key.** Whoever has one can sign. See [replacing a key](docs/SIGNING.md).
- **Going back.** An old release keeps its good signature. Compare versions if yours must only go forward.
- **Being kept from updates.** Somebody on the way can hold them back, and you see only that none came.
- **What happens after the check.** Install the bytes that were checked, not a file that could have changed.
- **What you sign.** Two files signed as the same release can stand in for each other, and a signed list of trusted
  keys is believed by programs that read theirs from a file ([more](docs/SIGNING.md)).
- **A machine that is already taken over**, or a signing machine that is.
- **Your ignoring the answer.** Only 0, `QU_GOOD`, is good.

## How it is tested

`make test` has every mode with both crypto libraries, NIST's test vectors, every allocation failing once,
random damage, and for the download a set of hostile servers. `make sanitize` is the same under the address
and undefined-behaviour checkers, and `make fuzz` lets libFuzzer look for its own way in. No outside auditor has
looked at it.

## Reporting a problem

Please use "Report a vulnerability" under *Security* on the [project's page](https://github.com/SkillDoAI/qupdate/security), not a public issue.
