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
| `fix: ...` | 0.1.1 → 0.1.2 | 1.2.3 → 1.2.4 |
| `perf:` `docs:` `test:` `build:` `ci:` `refactor:` `style:` `chore:` `revert:` | no release | no release |

The text of the request becomes the text of the commit. For a change that breaks something it has a paragraph that begins
with `BREAKING CHANGE: ` and says what users have to do; the release notes take it from there.

A place may follow: `fix(fetch): ...`. 1.0.0 comes only by hand: a
version in the header of `main` that is higher than the last release is taken as it is, unless the titles ask for more.

## A release

GitHub Actions is switched off for now, so nothing of what follows here and under "Tests" happens by itself: whoever
merges runs the same steps by hand, the title check and the tests before the merge, and the release job's after it.

With Actions on there is nothing to do. After a `fix` or a `feat`, once the tests on `main` are green, the workflow finds the next version,
writes it into the header and the guide for coding agents, builds the archive, tries it, and publishes it with a tag. That commit is
the tag's alone, so on `main` the header's version is old and that guide says `v...`.

## Tests

With Actions on, `main` takes a pull request only with a title as above and with enough of the code run by the tests: `make coverage`
with the numbers in `.github/workflows/tests.yml`, which only go up.

## Who can publish

Nothing is stored for this, so there is nothing to steal: GitHub makes a token for that one job. A fork's
workflows can publish only in the fork, and those of a pull request from a fork can only read.
