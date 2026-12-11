#!/usr/bin/env python3
"""Summarise OSV-Scanner JSON results and decide whether the deps check fails.

    osv_report.py --head head.json [--base base.json] [--min 7.0] [--fail-on new|all|none]

A finding is (ecosystem, package, version, vuln group). Severity is the group's max CVSS
score (OSV "max_severity"); when a vuln has no CVSS score, the GHSA database severity
(HIGH/CRITICAL) counts. With --base, only findings whose (ecosystem, package, vuln) is not
in the base scan are "new" (a version bump that keeps an old vuln is not new).
Writes a Markdown table to $GITHUB_STEP_SUMMARY when set; exit 1 when the check fails.
"""
import argparse
import json
import os
import sys

DB_SEVERITY = {"CRITICAL": 9.0, "HIGH": 7.0, "MODERATE": 5.0, "MEDIUM": 5.0, "LOW": 2.0}


def rel(src):
    """Path relative to the checkout (head) or the base worktree."""
    for root in (os.environ.get("RUNNER_TEMP", "") + "/base", os.environ.get("GITHUB_WORKSPACE", "")):
        if root and src.startswith(root + "/"):
            return src[len(root) + 1:]
    return src


def load(path):
    if not path or not os.path.exists(path) or os.path.getsize(path) == 0:
        return []
    with open(path) as f:
        data = json.load(f)
    out = []
    for res in data.get("results") or []:
        src = (res.get("source") or {}).get("path", "?")
        for pkg in res.get("packages") or []:
            p = pkg.get("package") or {}
            vulns = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            for g in pkg.get("groups") or []:
                ids = g.get("ids") or []
                aliases = sorted(set(ids) | set(g.get("aliases") or []))
                try:
                    score = float(g.get("max_severity") or 0)
                except ValueError:
                    score = 0.0
                fixed = set()
                for i in ids:
                    v = vulns.get(i) or {}
                    if not score:
                        sev = ((v.get("database_specific") or {}).get("severity") or "").upper()
                        score = max(score, DB_SEVERITY.get(sev, 0.0))
                    for aff in v.get("affected") or []:
                        if (aff.get("package") or {}).get("name") != p.get("name"):
                            continue
                        for r in aff.get("ranges") or []:
                            for ev in r.get("events") or []:
                                if "fixed" in ev:
                                    fixed.add(ev["fixed"])
                out.append({
                    "source": rel(src),
                    "ecosystem": p.get("ecosystem", "?"),
                    "name": p.get("name", "?"),
                    "version": p.get("version", "?"),
                    "id": min(ids) if ids else "?",
                    "aliases": aliases,
                    "score": score,
                    "fixed": ", ".join(sorted(fixed)) or "none",
                })
    return out


def key(f):
    return (f["ecosystem"], f["name"].lower(), tuple(f["aliases"]))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--head", required=True)
    ap.add_argument("--base")
    ap.add_argument("--min", type=float, default=7.0)
    ap.add_argument("--fail-on", choices=["new", "all", "none"], default="new")
    ap.add_argument("--title", default="Dependency vulnerabilities (OSV-Scanner)")
    a = ap.parse_args()

    head = load(a.head)
    base_keys = {key(f) for f in load(a.base)} if a.base else set()
    for f in head:
        f["new"] = bool(a.base) and key(f) not in base_keys
    high = [f for f in head if f["score"] >= a.min]
    if a.fail_on == "new":
        failing = [f for f in high if f["new"]]
    elif a.fail_on == "all":
        failing = high
    else:
        failing = []

    lines = [f"### {a.title}", ""]
    lines.append(f"{len(head)} known vulnerabilities in the scanned lockfiles; "
                 f"{len(high)} with severity >= {a.min} (HIGH/CRITICAL)"
                 + (f"; {sum(f['new'] for f in high)} of those new in this PR" if a.base else "") + ".")
    lines.append("")
    rows = sorted(head, key=lambda f: (-f["score"], f["name"]))
    if rows:
        lines.append("| severity | package | version | fixed in | vuln | file | new |")
        lines.append("|---|---|---|---|---|---|---|")
        for f in rows[:200]:
            lines.append(f"| {f['score']:.1f} | {f['ecosystem']}/{f['name']} | {f['version']} | {f['fixed']} | "
                         f"{f['id']} | {f['source']} | {'yes' if f['new'] else ''} |")
    text = "\n".join(lines) + "\n"
    print(text)
    summ = os.environ.get("GITHUB_STEP_SUMMARY")
    if summ:
        with open(summ, "a") as fh:
            fh.write(text + "\n")
    if failing:
        print(f"FAIL: {len(failing)} HIGH/CRITICAL vulnerabilities"
              + (" introduced by this change" if a.fail_on == "new" else ""), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
