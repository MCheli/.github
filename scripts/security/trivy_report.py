#!/usr/bin/env python3
"""Summarise Trivy image scans (JSON) and decide whether the check fails.

    trivy_report.py --label NAME --head head.json ... [--base base.json ...] [--fail-on new|none]

Counts HIGH/CRITICAL vulnerabilities that have a fixed version. With --base, a finding
(package, vuln id) also present in the base scan is not new. Exit 1 only with
--fail-on new and at least one new fixable HIGH/CRITICAL.
"""
import argparse
import json
import os
import sys


def load(path):
    if not path or not os.path.exists(path) or not os.path.getsize(path):
        return []
    with open(path) as f:
        data = json.load(f)
    out = []
    for res in data.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            if v.get("Severity") not in ("HIGH", "CRITICAL") or not v.get("FixedVersion"):
                continue
            out.append({"sev": v["Severity"], "pkg": v.get("PkgName"), "installed": v.get("InstalledVersion"),
                        "fixed": v.get("FixedVersion"), "id": v.get("VulnerabilityID"),
                        "target": res.get("Target", "")})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--label", required=True)
    ap.add_argument("--head", action="append", required=True)
    ap.add_argument("--base", action="append")
    ap.add_argument("--fail-on", choices=["new", "none"], default="none")
    a = ap.parse_args()
    head = [f for p in a.head for f in load(p)]
    base = {(f["pkg"], f["id"]) for p in a.base for f in load(p)} if a.base is not None else None
    for f in head:
        f["new"] = base is not None and (f["pkg"], f["id"]) not in base
    new = [f for f in head if f["new"]]
    lines = [f"### Image: {a.label}", "",
             f"{len(head)} fixable HIGH/CRITICAL vulnerabilities"
             + (f", {len(new)} new compared with the base" if base is not None else "") + ".", ""]
    if head:
        lines += ["| severity | package | installed | fixed in | vuln | new |", "|---|---|---|---|---|---|"]
        for f in sorted(head, key=lambda f: (f["sev"] != "CRITICAL", f["pkg"] or ""))[:200]:
            lines.append(f"| {f['sev']} | {f['pkg']} | {f['installed']} | {f['fixed']} | {f['id']} | "
                         f"{'yes' if f['new'] else ''} |")
    text = "\n".join(lines) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
            fh.write(text + "\n")
    if a.fail_on == "new" and new:
        print(f"FAIL: {len(new)} new fixable HIGH/CRITICAL vulnerabilities in {a.label}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
