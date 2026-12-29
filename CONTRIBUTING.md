# Contributing

Run `make test` and `make format-check`. A security problem goes to
[a private report](https://github.com/SkillDoAI/qupdate/security/advisories/new), not into an issue.

## Titles

A pull request becomes one commit on `main` with the request's title, written as a
[conventional commit](https://www.conventionalcommits.org):

| Title | Next version, before 1.0.0 | From 1.0.0 on |
|---|---|---|
| `feat!: ...`, or `BREAKING CHANGE: ...` in the text | 0.1.1 → 0.2.0 | 1.2.3 → 2.0.0 |
| `feat: ...` | 0.1.1 → 0.2.0 | 1.2.3 → 1.3.0 |
| `fix:` `perf:` `docs:` `test:` `build:` `ci:` `refactor:` `style:` `chore:` `revert:` | 0.1.1 → 0.1.2 | 1.2.3 → 1.2.4 |

A place may follow: `fix(fetch): ...`. 1.0.0 comes only by hand: a person makes that tag.

## A release

There is nothing to do. After each merge, once the tests on `main` are green, the workflow finds the next version,
writes it into the header and the guides, builds the archive, tries it, and publishes it with a tag. That commit is
the tag's alone, so on `main` the header's version is old and the guides say `v...`.

Nothing is stored for this, so there is nothing to steal: GitHub makes a token for that one job. A fork's
workflows can publish only in the fork, and those of a pull request from a fork can only read.
