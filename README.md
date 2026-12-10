# MCheli repo standard

One standard for every active MCheli repo, kept as data in [`standard.json`](standard.json) and
enforced by [`scripts/repo-standard.py`](scripts/repo-standard.py) (Python 3 stdlib, calls `gh api`).

## What the standard is

**A. Repo settings** — squash merges only (merge commits and rebase merges off), auto-merge
allowed, branches deleted on merge, wiki off.

**B. Security** — Dependabot alerts and Dependabot security updates on. Public repos also get
secret scanning, secret-scanning push protection and CodeQL default setup (where GitHub supports
one of the repo's languages). Private repos skip those (not available on the plan) without failing.

**C. Ruleset `main-standard`** on the default branch, active:

- no deletion, no force-push (`deletion`, `non_fast_forward`)
- changes only through a pull request (0 approvals, squash only)
- signed commits (`required_signatures`)
- required status checks: the repo's GitHub Actions jobs that run on **every** pull request
  (listed per repo in `standard.json`; jobs skipped on PRs and CodeQL checks are never required,
  since a required check that doesn't run blocks the PR forever)
- bypass: repository admins, in pull requests only (an override button on a PR; direct pushes
  to the default branch are refused for everyone)

**CI images** — images push only from `main`, except deliberate releases from `v*` git tags
(`tasks`, `cookbook`, `knowledge`) and `server-site`'s `:preview` tag from branch `polish`.

**Profiles** (per repo in `standard.json`):

| profile | what it gets |
|---|---|
| `standard` | A + B + C |
| `exempt-autocommit` | A + B + `main-standard` with only deletion + non_fast_forward (`notes`: a server cron pushes unsigned auto-commits to main every 15 minutes) |
| `settings-only` | A + B; its own stricter rulesets are never touched (`RigReady`) |

The script manages only the ruleset named `main-standard`. The only other rulesets it ever
deletes are the older `protect-default-branch` ones it replaces, and only after
`main-standard` exists and reads back as wanted. Legacy repos, archived repos and forks are
not in the standard and are never touched.

## How to run it

```bash
gh auth status                               # logged in as MCheli
python3 scripts/repo-standard.py check       # report drift per repo; exit 1 if any
python3 scripts/repo-standard.py apply       # make every repo match (idempotent)
python3 scripts/repo-standard.py check --repo tasks --repo cookbook   # limit to some repos
```

Each line is `ok`, `ok*` (matches, but something the plan doesn't allow is reported as
`BLOCKED`) or `DRIFT` (with what differs; `apply` fixes it).

The daily open-PR review runs `check` and applies the fixes (`apply`) when it finds drift.

## Changing the standard

Edit `standard.json` in a pull request (adding a repo, a required check after a CI job is
added or renamed), merge it, then run `apply`. A new repo can start from
[MCheli/repo-template](https://github.com/MCheli/repo-template).

`PULL_REQUEST_TEMPLATE.md` here is the default PR template for public repos without their own.

This repo follows the standard too: on 2026-12-10 a direct push to its `main` was refused and
the same change merged through a pull request (the gate's smoke test).
