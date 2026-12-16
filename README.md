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

**D. Security scans** — every repo runs [`.github/workflows/security.yml`](.github/workflows/security.yml)
from here on every PR (see [Security scans](#security-scans)); its three blocking checks (`secrets`, `deps`, `sast`) are
required; `security / majors` is report-only and never required.

**E. Copilot code review only on RigReady** (Copilot credits). A `copilot_code_review` rule in
any other repo's rulesets is drift; `apply` removes just that rule.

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

## Security scans

Each repo has a small caller, `.github/workflows/security.yml` (copy
[`templates/security-caller.yml`](templates/security-caller.yml), fill in the weekly cron and the
repo's published images), that runs the shared reusable workflow
`MCheli/.github/.github/workflows/security.yml@main`. Callers use `@main` on purpose: this repo
is Mark's own and protected by `main-standard`, so a change here reaches every repo at once
instead of needing 23 PRs. This repo runs its own copy (`security-self.yml`), so a PR here tests
itself.

### What runs on a PR, and what fails it

| check | tool | scans | fails on |
|---|---|---|---|
| `security / secrets` | gitleaks 8.30.1 | only the PR's commits (`base..head`) | any secret: gitleaks' default key formats plus plain passwords ([`.gitleaks.toml`](.gitleaks.toml): htpasswd/bcrypt/apr1 hashes, `user:password@` in URLs, `Authorization: Basic`, `curl -u`, `password`/`secret`/`token` = a literal value) |
| `security / deps` | OSV-Scanner 2.7.1 (+ Trivy 0.76.2) | every lockfile (uv.lock, requirements*.txt, package-lock.json, pnpm-lock.yaml, go.sum, ...), head vs base; base images of a changed Dockerfile | a HIGH/CRITICAL vulnerability (CVSS ≥ 7) the PR **adds**; a new base image with a new fixable HIGH/CRITICAL |
| `security / sast` | Semgrep CE 1.186.0, `p/default`, `--metrics=off` | `--baseline-commit` = the PR's base | a **new** ERROR-severity finding |
| `security / majors` | [`scripts/check-majors.py`](scripts/check-majors.py) (stdlib Python, npm and PyPI registries) | direct dependencies in every `package.json` and `pyproject.toml`, head vs base | **never fails, not required (report only).** A dependency the PR **adds** (or a manifest it adds) at a range that excludes the latest major (`^3.17.0` when nuxt is 4.x; 0.x counts as its own major) gets a `::warning` annotation and a row in the job summary |

A check never fails for something already on main: old vulnerabilities and old findings are
reported in the job summary only. `majors` is report-only on every event (`check-majors.py pr
--warn-only`): the step always exits 0, so the job is green even when it warns, and it is not in
any ruleset's required checks. Mark doesn't want more failing checks; the real fix is upstream,
agents looking a version up at the source (`pnpm view <pkg> version`, PyPI, the framework's docs)
instead of writing one from memory. Registry or network errors and ranges it can't parse
(`workspace:`, `file:`, git, ...) are skipped with a warning; in the weekly run it
lists every dependency behind a major in the summary. Run it locally with
`python3 scripts/check-majors.py report` (or `pr --base origin/main`) from a repo's root. Logs and summaries never contain a secret value or the matched
code. Every tool is a pinned release checked against its sha256; actions are pinned by SHA.
Public repos also keep GitHub's own secret scanning, push protection and CodeQL.

### False positives

- **gitleaks**: put `gitleaks:allow` in a comment on the line, or add the finding's fingerprint
  (`commit:file:rule:line`, shown in the job summary) to the repo's `.gitleaksignore`, with a
  `#` comment above it saying why. Only for genuine false positives: a real secret gets rotated.
- **Semgrep**: `# nosemgrep: <rule-id>` (or `// nosemgrep: ...`) on the line, with a reason.
- **majors**: never blocks a PR; a warning just means a dependency was added behind its latest
  major. Add the package at its current major (`pnpm add <pkg>`, `uv add <pkg>`). If it
  really must stay on an older major (and you want the warning gone), add a line `<npm|pypi>:<package> <reason>` to the repo's
  `.majors-allow` (repo root, e.g. `npm:nuxt the kiosk's browser can't run Nuxt 4 yet`); the
  reason is required, a line without one is ignored. The job summary still lists it as `allowed`.
- **OSV**: upgrade the package; if there is no fix and it can't be reached, an `osv-scanner.toml`
  with `[[IgnoredVulns]] id = "..." reason = "..."` next to the lockfile.

### Weekly full scan

Every caller also runs on a weekly schedule (Saturday morning UTC) and on `workflow_dispatch`
with `full: true`: gitleaks over the whole history, **TruffleHog 3.100.1 `--results=verified`**
(which leaked keys still work), every OSV and Semgrep finding, and Trivy over the repo's
published images. Full mode fails only when gitleaks finds something in the history (not in
`.gitleaksignore`) or TruffleHog verifies a live secret, so a red weekly run means act now;
GitHub emails Mark about a failed scheduled run. Everything else is in the run's summary.

The Saturday security sweep reads the results with
`gh run list -R MCheli/<repo> -w security --event schedule -L 1 --json conclusion,url`, and the
details with `gh run view <id> -R MCheli/<repo> --log` (job summaries hold the tables).
`MCheli/notes` has no workflow of its own: the server's autocommit pushes with a plain
`git push` (no fetch or rebase), so any commit added on GitHub would make every later push fail,
and a scan hosted in this public repo would put note file names into public logs. The server
scans the notes vault itself instead, weekly, with the same pinned gitleaks and this repo's
`.gitleaks.toml` (`scripts/ai-context/notes-secret-scan.sh` in 83rr-poweredge; findings go to
ntfy as counts and rule names, never values).

Scheduled workflows on a repo with no activity for 60 days are switched off by GitHub; `check`
doesn't see that, the sweep does (no scheduled run in the last week).

### Runs, permissions and cost

- Pull requests, the weekly full scan and manual runs scan; a push to `main` starts the caller's
  workflow but every job is skipped (0 minutes), because the PR that made the push already ran the
  same scan (squash merge, direct pushes refused by the ruleset). Since 2026-12-16.
- PR jobs run on GitHub's 1-vCPU `ubuntu-slim` runner, which is billed at a third of a standard
  Linux runner ($0.002 vs $0.006 a minute against included minutes) and is plenty for jobs that
  take 10-40 seconds. Full scans stay on `ubuntu-24.04`, because slim stops a job at 15 minutes.
- Private repos run on the self-hosted runners on the R630 instead (free, no included minutes
  used): their caller adds `runner: r630` under `with:`, and every job then runs on that label.
  The runners are Actions Runner Controller scale sets in homelab-k8s, one per private repo,
  registered only to private repos. They use the minimal `actions-runner` image, so each job
  first sets up Python 3.12 with actions/setup-python, because the image's own python3 has no
  venv (GitHub's runners skip that step). Public repos
  leave `runner` out: GitHub's runners are free for them, and a public repo must never get a
  self-hosted runner (anyone's PR could run code on the server). Since 2026-12-16.
- Only a PR's newer run cancels its older one; weekly and manual runs never cancel each other,
  so every full scan completes.
- Each job also checks out this repo for the shared config and helper scripts, always at the
  commit the workflow file itself was called at (`job.workflow_sha`): `@main` for callers, the
  PR's own commit for `security-self.yml`. It never takes a ref from a caller's input, because
  running code from a caller-chosen ref in a default-branch run (push, weekly) is what CodeQL's
  `actions/cache-poisoning` query flags. The old `standard-ref` input is still accepted but ignored.
- The reusable workflow has no `permissions` block: its jobs get what the caller grants
  (`contents: read`, plus `packages: read` in repos that publish ghcr.io images, which full mode
  needs to scan private images).
- GitHub bills every job rounded up to a whole minute, so each PR run costs four short jobs'
  worth on private repos; public repos are free. In December 2026 the account hit 90% of GitHub
  Pro's 3,000 included minutes by the 16th: about 1,870 billed minutes in the six private repos,
  of which only about 690 were real run time, and about half of the security minutes were the
  push-to-main repeats. The two changes above cut a private repo's security cost per PR from
  about 8 standard minutes (PR + push) to about 4 slim minutes, the same as 1.3 standard ones.
  `gh api /users/MCheli/settings/billing/usage` (needs the `user` scope) shows the month's use.

### Copilot code review

Only RigReady has it (its own `protect-default-branch` ruleset, `copilot_code_review`), because
Copilot credits don't stretch to every repo. `check` reports a `copilot_code_review` rule in any
other repo's rulesets as drift and `apply` removes just that rule. The account-level "automatic
review of all my PRs" setting (github.com/settings/copilot) has no API; on 2026-12-10 it was
effectively off: none of the 22 rollout PRs outside RigReady got a Copilot review request, and
RigReady#182 got its review.

## Changing the standard

Edit `standard.json` in a pull request (adding a repo, a required check after a CI job is
added or renamed), merge it, then run `apply`. A new repo can start from
[MCheli/repo-template](https://github.com/MCheli/repo-template).

`PULL_REQUEST_TEMPLATE.md` here is the default PR template for public repos without their own.

This repo follows the standard too: on 2026-12-10 a direct push to its `main` was refused and
the same change merged through a pull request (the gate's smoke test).
