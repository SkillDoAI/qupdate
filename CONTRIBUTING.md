# Contributing

Run `make test` and `make format-check`. A security problem goes to
[a private report](https://github.com/SkillDoAI/qupdate/security/advisories/new), not into an issue.

## Titles

A pull request becomes one commit on `main` with the request's title, written as a
[conventional commit](https://www.conventionalcommits.org):

| Title | Next version, before 1.0.0 | From 1.0.0 on |
|---|---|---|
| `fix: ...`, `perf: ...` | 0.1.1 → 0.1.2 | 1.2.3 → 1.2.4 |
| `feat: ...` | 0.1.1 → 0.2.0 | 1.2.3 → 1.3.0 |
| `feat!: ...`, or `BREAKING CHANGE: ...` in the text | 0.1.1 → 0.2.0 | 1.2.3 → 2.0.0 |
| `docs:` `test:` `build:` `ci:` `refactor:` `style:` `chore:` `revert:` | none | none |

A place may follow: `fix(fetch): ...`.

## A release

1. `make bump` writes the next version into the header, where it stands once, and the README's
   quick start.
2. A pull request with that: `chore(release): 0.1.2`.
3. Once it is merged and the tests on `main` are green, the workflow makes the tag and the release page.

Nothing is stored for this, so there is nothing to steal: GitHub makes a token for that one job. A fork's
workflows can publish only in the fork, and those of a pull request from a fork can only read.
