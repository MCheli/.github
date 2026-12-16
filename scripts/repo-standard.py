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
  D) the security caller workflow (.github/workflows/security.yml calling MCheli/.github's
     reusable one) is on the default branch; once it is, its checks are required
     (in main-standard, or for RigReady added to its own protect-default-branch ruleset)
  E) Copilot code review only in the repos standard.json allows (RigReady): a
     copilot_code_review rule in any other repo's rulesets is removed (just that rule)
  F) public repos: a workflow run from any outside contributor's fork pull request
     waits for approval (Actions fork PR contributor approval policy), because public
     repos run CI on the self-hosted r630-public runners

Rulesets: the only rulesets it ever deletes are the old ones named in
"replaces_rulesets" (protect-default-branch), and only after main-standard exists and
reads back as wanted. Repos with profile "settings-only" (RigReady) keep their rulesets
untouched. Anything the API refuses for plan reasons (private repos without GitHub Pro)
is reported as BLOCKED and does not count as drift.
"""
import argparse
import base64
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

def wants_security_workflow(cfg):
    return cfg.get("security_workflow", True) and cfg["profile"] in ("standard", "settings-only")


def desired_ruleset(std, cfg, has_caller=False):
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
        checks = list(cfg.get("required_checks") or [])
        # The security checks are required only once the caller workflow is on the default
        # branch (a required check that never runs would block every PR).
        if has_caller and wants_security_workflow(cfg):
            checks += [c for c in std["security_workflow"]["required_checks"] if c not in checks]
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


def do_fork_approval(std, repo, meta, rep, apply):
    """F) Public repos: every outside contributor's fork PR run waits for approval."""
    if meta.get("private"):
        return
    o = std["owner"]
    want = std["fork_pr_approval"]["approval_policy"]
    path = f"repos/{o}/{repo}/actions/permissions/fork-pr-contributor-approval"
    have = (gh("GET", path) or {}).get("approval_policy")
    if have == want:
        return
    if apply:
        gh("PUT", path, {"approval_policy": want})
        rep.fixed.append(f"fork PR approval {have} -> {want}")
    else:
        rep.drift.append(f"fork PR approval {have} (want {want})")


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


def has_security_caller(std, repo, cfg, meta, rep):
    """True when the security caller workflow is on the default branch and calls the shared one."""
    if not wants_security_workflow(cfg):
        return False
    sw = std["security_workflow"]
    path = cfg.get("security_workflow_path", sw["path"])
    uses = cfg.get("security_workflow_uses", sw["uses"])
    try:
        f = gh("GET", f"repos/{std['owner']}/{repo}/contents/{path}?ref={meta.get('default_branch', 'main')}")
        text = base64.b64decode(f.get("content", "")).decode("utf-8", "replace")
    except ApiError as e:
        if e.status != 404:
            raise
        text = None
    if text is None:
        rep.drift.append(f"security caller {path} missing (add it by PR from MCheli/.github {sw['template']}; "
                         "its checks get required once it is on main)")
        return False
    if f"uses: {uses}" not in text:
        rep.drift.append(f"security caller {path} does not call {uses}")
        return False
    return True


def do_security_checks_foreign(std, repo, cfg, rep, apply, has_caller):
    """settings-only repos (RigReady): add the security checks to the named ruleset's
    required_status_checks rule. Only adds contexts; never removes or changes anything else."""
    name = cfg.get("security_checks_ruleset")
    if not name or not has_caller:
        return
    o = std["owner"]
    rs = [r for r in gh("GET", f"repos/{o}/{repo}/rulesets?includes_parents=false") or [] if r["name"] == name]
    if not rs:
        rep.drift.append(f"ruleset {name} (for the security checks) not found")
        return
    full = gh("GET", f"repos/{o}/{repo}/rulesets/{rs[0]['id']}")
    rsc = next((r for r in full["rules"] if r["type"] == "required_status_checks"), None)
    if rsc is None:
        rep.drift.append(f"ruleset {name} has no required_status_checks rule to add the security checks to")
        return
    have = {c["context"] for c in rsc["parameters"]["required_status_checks"]}
    missing = [c for c in std["security_workflow"]["required_checks"] if c not in have]
    if not missing:
        rep.info.append(f"security checks required in {name}")
        return
    if not apply:
        rep.drift.append(f"ruleset {name}: security checks not required: {', '.join(missing)}")
        return
    rsc["parameters"]["required_status_checks"] += [
        {"context": c, "integration_id": std["github_actions_integration_id"]} for c in missing]
    gh("PUT", f"repos/{o}/{repo}/rulesets/{full['id']}", ruleset_body(full))
    rep.fixed.append(f"ruleset {name}: required {', '.join(missing)}")


def ruleset_body(full):
    """A ruleset as GitHub returned it, reduced to the fields PUT accepts."""
    return {k: full[k] for k in ("name", "target", "enforcement", "conditions", "bypass_actors", "rules") if k in full}


def do_copilot(std, repo, cfg, rep, apply):
    """Copilot code review only where standard.json allows it (credits)."""
    o = std["owner"]
    allowed = repo in std["copilot_code_review"]["allowed_repos"]
    found = []
    for r in gh("GET", f"repos/{o}/{repo}/rulesets?includes_parents=false") or []:
        full = gh("GET", f"repos/{o}/{repo}/rulesets/{r['id']}")
        if any(x["type"] == "copilot_code_review" for x in full.get("rules", [])):
            found.append(full)
    if allowed:
        if found:
            rep.info.append("copilot review on (" + ",".join(f["name"] for f in found) + ")")
        else:
            rep.drift.append("copilot review expected but no ruleset has copilot_code_review (add it in RigReady's own ruleset)")
        return
    for full in found:
        if not apply:
            rep.drift.append(f"copilot review on in ruleset {full['name']}#{full['id']}")
            continue
        body = ruleset_body(full)
        body["rules"] = [x for x in body["rules"] if x["type"] != "copilot_code_review"]
        gh("PUT", f"repos/{o}/{repo}/rulesets/{full['id']}", body)
        rep.fixed.append(f"copilot review removed from ruleset {full['name']}#{full['id']}")


def do_ruleset(std, repo, cfg, rep, apply, has_caller=False):
    o = std["owner"]
    if cfg["profile"] == "settings-only":
        rep.info.append("rulesets left as they are (settings-only)")
        return
    want = desired_ruleset(std, cfg, has_caller)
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
    for step in (do_settings, do_security, do_fork_approval):
        try:
            step(std, repo, meta, rep, apply)
        except ApiError as e:
            (rep.blocked if plan_refusal(e) else rep.drift).append(f"{step.__name__[3:]}: {e}")
    has_caller = False
    try:
        has_caller = has_security_caller(std, repo, cfg, meta, rep)
    except ApiError as e:
        rep.drift.append(f"security caller: {e}")
    for step in (lambda: do_ruleset(std, repo, cfg, rep, apply, has_caller),
                 lambda: do_security_checks_foreign(std, repo, cfg, rep, apply, has_caller),
                 lambda: do_copilot(std, repo, cfg, rep, apply)):
        try:
            step()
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
