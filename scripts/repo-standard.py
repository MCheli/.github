#!/usr/bin/env python3
"""Check or apply the MCheli repo standard (standard.json) to every active repo.

    python3 scripts/repo-standard.py check [--repo NAME ...]   # report drift, exit 1 if any
    python3 scripts/repo-standard.py apply [--repo NAME ...]   # make it match (idempotent)

Python 3 stdlib only; every GitHub call goes through `gh api` (gh must be logged in as MCheli).

What it manages, per repo (see standard.json):
  A) repo settings (merge methods, auto-merge, delete branch on merge, wiki off)
  B) security: Dependabot alerts + security updates; for public repos also secret
     scanning + push protection and CodeQL default setup (where a language is supported)
  C) the branch ruleset named "main-standard" on the default branch

Rulesets: the only rulesets it ever deletes are the old ones named in
"replaces_rulesets" (protect-default-branch), and only after main-standard exists and
reads back as wanted. Repos with profile "settings-only" (RigReady) keep their rulesets
untouched. Anything the API refuses for plan reasons (private repos without GitHub Pro)
is reported as BLOCKED and does not count as drift.
"""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
STANDARD = os.path.join(HERE, "..", "standard.json")


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status
        self.message = message


def gh(method, path, body=None):
    cmd = ["gh", "api", "-X", method, path, "-H", "Accept: application/vnd.github+json"]
    if body is not None:
        cmd += ["--input", "-"]
    r = subprocess.run(cmd, input=json.dumps(body) if body is not None else None,
                       capture_output=True, text=True)
    if r.returncode != 0:
        status = 0
        err = r.stderr.strip()
        if "(HTTP " in err:
            try:
                status = int(err.rsplit("(HTTP ", 1)[1].split(")")[0])
            except ValueError:
                pass
        msg = err
        try:
            msg = json.loads(r.stdout).get("message", err)
        except (ValueError, AttributeError):
            pass
        raise ApiError(status, msg)
    out = r.stdout.strip()
    return json.loads(out) if out else None


def plan_refusal(e):
    m = e.message.lower()
    return e.status == 403 and ("upgrade" in m or "github pro" in m or "not available" in m)


class Report:
    def __init__(self, repo):
        self.repo = repo
        self.drift = []
        self.blocked = []
        self.fixed = []
        self.info = []

    def line(self):
        parts = []
        if self.fixed:
            parts.append("fixed: " + "; ".join(self.fixed))
        if self.drift:
            parts.append("DRIFT: " + "; ".join(self.drift))
        if self.blocked:
            parts.append("BLOCKED: " + "; ".join(self.blocked))
        if self.info:
            parts.append("; ".join(self.info))
        status = "DRIFT" if self.drift else ("ok*" if self.blocked else "ok")
        return f"{status:6} {self.repo}: " + (" | ".join(parts) if parts else "matches")


# ---------- desired ruleset ----------

def desired_ruleset(std, cfg):
    rules = [{"type": "deletion"}, {"type": "non_fast_forward"}]
    if cfg["profile"] == "standard":
        rules.append({"type": "pull_request", "parameters": {
            "required_approving_review_count": 0,
            "dismiss_stale_reviews_on_push": False,
            "require_code_owner_review": False,
            "require_last_push_approval": False,
            "required_review_thread_resolution": False,
            "allowed_merge_methods": ["squash"],
        }})
        rules.append({"type": "required_signatures"})
        checks = cfg.get("required_checks") or []
        if checks:
            rules.append({"type": "required_status_checks", "parameters": {
                "strict_required_status_checks_policy": False,
                "do_not_enforce_on_create": False,
                "required_status_checks": [
                    {"context": c, "integration_id": std["github_actions_integration_id"]} for c in checks],
            }})
    return {
        "name": std["ruleset_name"],
        "target": "branch",
        "enforcement": "active",
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "bypass_actors": [{"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "pull_request"}],
        "rules": rules,
    }


def ruleset_diff(want, have):
    """Differences between the wanted ruleset and the one GitHub returns (only keys we set)."""
    d = []
    for k in ("target", "enforcement"):
        if have.get(k) != want[k]:
            d.append(f"{k}={have.get(k)}")
    cond = (have.get("conditions") or {}).get("ref_name") or {}
    if sorted(cond.get("include", [])) != ["~DEFAULT_BRANCH"] or cond.get("exclude"):
        d.append(f"conditions={cond}")
    hb = sorted((b.get("actor_id"), b.get("actor_type"), b.get("bypass_mode")) for b in have.get("bypass_actors") or [])
    wb = sorted((b["actor_id"], b["actor_type"], b["bypass_mode"]) for b in want["bypass_actors"])
    if hb != wb:
        d.append(f"bypass={hb}")
    hr = {r["type"]: r.get("parameters") or {} for r in have.get("rules", [])}
    wr = {r["type"]: r.get("parameters") or {} for r in want["rules"]}
    for t in sorted(set(hr) - set(wr)):
        d.append(f"extra rule {t}")
    for t in sorted(set(wr) - set(hr)):
        d.append(f"missing rule {t}")
    for t in sorted(set(wr) & set(hr)):
        for k, v in wr[t].items():
            hv = hr[t].get(k)
            if k == "required_status_checks":
                hv = sorted((c.get("context"), c.get("integration_id")) for c in hv or [])
                v = sorted((c["context"], c["integration_id"]) for c in v)
            elif isinstance(v, list):
                hv, v = sorted(hv or []), sorted(v)
            if hv != v:
                d.append(f"{t}.{k}={hv}")
    return d


# ---------- per-area checks ----------

def do_settings(std, repo, meta, rep, apply):
    want = std["settings"]
    bad = {k: v for k, v in want.items() if meta.get(k) != v}
    if not bad:
        return
    if apply:
        gh("PATCH", f"repos/{std['owner']}/{repo}", bad)
        rep.fixed.append("settings " + ",".join(sorted(bad)))
    else:
        rep.drift.append("settings " + ",".join(f"{k}={meta.get(k)}" for k in sorted(bad)))


def do_security(std, repo, meta, rep, apply):
    o = std["owner"]
    # Dependabot alerts: 204 = on, 404 = off
    try:
        gh("GET", f"repos/{o}/{repo}/vulnerability-alerts")
        alerts = True
    except ApiError as e:
        if e.status != 404:
            raise
        alerts = False
    if not alerts:
        if apply:
            gh("PUT", f"repos/{o}/{repo}/vulnerability-alerts")
            rep.fixed.append("dependabot alerts")
        else:
            rep.drift.append("dependabot alerts off")
    fixes = gh("GET", f"repos/{o}/{repo}/automated-security-fixes") or {}
    if not fixes.get("enabled"):
        if apply:
            gh("PUT", f"repos/{o}/{repo}/automated-security-fixes")
            rep.fixed.append("dependabot security updates")
        else:
            rep.drift.append("dependabot security updates off")
    if meta.get("private"):
        rep.info.append("private: secret scanning/CodeQL n/a")
        return
    sa = meta.get("security_and_analysis") or {}
    want_sa = {}
    for k in ("secret_scanning", "secret_scanning_push_protection"):
        if (sa.get(k) or {}).get("status") != "enabled":
            want_sa[k] = {"status": "enabled"}
    if want_sa:
        if apply:
            gh("PATCH", f"repos/{o}/{repo}", {"security_and_analysis": want_sa})
            rep.fixed.append(",".join(want_sa))
        else:
            rep.drift.append(",".join(want_sa) + " off")
    try:
        ds = gh("GET", f"repos/{o}/{repo}/code-scanning/default-setup")
    except ApiError as e:
        rep.blocked.append(f"codeql default-setup unreadable ({e.status})")
        return
    if ds.get("state") == "configured":
        return
    if apply:
        try:
            gh("PATCH", f"repos/{o}/{repo}/code-scanning/default-setup", {"state": "configured"})
            rep.fixed.append("codeql default setup")
        except ApiError as e:
            if e.status in (403, 409, 422):
                rep.info.append(f"codeql n/a ({e.message[:80]})")
            else:
                raise
    else:
        # A repo with no CodeQL-supported language can't be configured: not drift.
        if ds.get("languages") == [] and not _has_supported_language(o, repo):
            rep.info.append("codeql n/a (no supported language)")
        else:
            rep.drift.append("codeql default setup not configured")


SUPPORTED = {"C", "C++", "C#", "Go", "Java", "Kotlin", "JavaScript", "TypeScript", "Python", "Ruby", "Swift", "Rust", "Vue"}


def _has_supported_language(o, repo):
    langs = gh("GET", f"repos/{o}/{repo}/languages") or {}
    if SUPPORTED & set(langs):
        return True
    try:  # GitHub Actions workflows are a supported language too
        gh("GET", f"repos/{o}/{repo}/contents/.github/workflows")
        return True
    except ApiError:
        return False


def do_ruleset(std, repo, cfg, rep, apply):
    o = std["owner"]
    if cfg["profile"] == "settings-only":
        rep.info.append("rulesets left as they are (settings-only)")
        return
    want = desired_ruleset(std, cfg)
    existing = gh("GET", f"repos/{o}/{repo}/rulesets?includes_parents=false") or []
    mine = [r for r in existing if r["name"] == std["ruleset_name"]]
    old = [r for r in existing if r["name"] in std["replaces_rulesets"]]
    rid = None
    if mine:
        rid = mine[0]["id"]
        have = gh("GET", f"repos/{o}/{repo}/rulesets/{rid}")
        diff = ruleset_diff(want, have)
        if diff:
            if apply:
                gh("PUT", f"repos/{o}/{repo}/rulesets/{rid}", want)
                rep.fixed.append(f"ruleset {rid} updated ({'; '.join(diff)})")
            else:
                rep.drift.append(f"ruleset {rid}: " + "; ".join(diff))
    else:
        if apply:
            try:
                created = gh("POST", f"repos/{o}/{repo}/rulesets", want)
            except ApiError as e:
                if plan_refusal(e) or e.status == 403:
                    rep.blocked.append(f"ruleset refused: {e.message[:120]}")
                    return
                raise
            rid = created["id"]
            rep.fixed.append(f"ruleset {rid} created")
        else:
            rep.drift.append("ruleset main-standard missing")
    if rid is None:
        if old:
            rep.drift.append("old ruleset " + ",".join(f"{r['name']}#{r['id']}" for r in old) + " still present")
        return
    # Verify before deleting anything old.
    have = gh("GET", f"repos/{o}/{repo}/rulesets/{rid}")
    diff = ruleset_diff(want, have)
    if diff:
        if apply:
            rep.drift.append(f"ruleset {rid} still differs after apply: " + "; ".join(diff))
        return
    rep.info.append(f"ruleset {rid}: " + ",".join(r["type"] for r in want["rules"]))
    for r in old:
        if apply:
            gh("DELETE", f"repos/{o}/{repo}/rulesets/{r['id']}")
            rep.fixed.append(f"deleted old ruleset {r['name']}#{r['id']}")
        else:
            rep.drift.append(f"old ruleset {r['name']}#{r['id']} still present")


def run(std, repo, cfg, apply):
    rep = Report(repo)
    o = std["owner"]
    try:
        meta = gh("GET", f"repos/{o}/{repo}")
    except ApiError as e:
        rep.drift.append(f"repo unreadable: {e}")
        return rep
    if meta.get("archived") or meta.get("fork"):
        rep.info.append("archived or fork: skipped")
        return rep
    for step in (do_settings, do_security):
        try:
            step(std, repo, meta, rep, apply)
        except ApiError as e:
            (rep.blocked if plan_refusal(e) else rep.drift).append(f"{step.__name__[3:]}: {e}")
    try:
        do_ruleset(std, repo, cfg, rep, apply)
    except ApiError as e:
        (rep.blocked if plan_refusal(e) else rep.drift).append(f"ruleset: {e}")
    return rep


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["check", "apply"])
    ap.add_argument("--repo", action="append", help="limit to this repo (repeatable)")
    ap.add_argument("--standard", default=STANDARD, help="path to standard.json")
    a = ap.parse_args()
    with open(a.standard) as f:
        std = json.load(f)
    repos = std["repos"]
    names = a.repo or list(repos)
    unknown = [n for n in names if n not in repos]
    if unknown:
        sys.exit(f"not in standard.json: {', '.join(unknown)}")
    drift = False
    for n in names:
        rep = run(std, n, repos[n], a.command == "apply")
        print(rep.line(), flush=True)
        drift = drift or bool(rep.drift)
    if a.command == "apply" and drift:
        print("some items could not be applied (see DRIFT above)")
    sys.exit(1 if drift else 0)


if __name__ == "__main__":
    main()
