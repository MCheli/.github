#!/usr/bin/env python3
"""Print gitleaks / TruffleHog findings WITHOUT their values.

    secrets_report.py gitleaks report.json
    secrets_report.py trufflehog results.jsonl

Only rule/detector, file, line, commit and (TruffleHog) verified are ever printed; the
secret, match and raw fields are dropped here, so neither the log nor the step summary
can carry a value. Appends a Markdown table to $GITHUB_STEP_SUMMARY; prints the count.
"""
import json
import os
import sys


def gitleaks(path):
    rows = []
    if os.path.exists(path) and os.path.getsize(path):
        with open(path) as f:
            for r in json.load(f) or []:
                rows.append({"rule": r.get("RuleID"), "file": r.get("File"), "line": r.get("StartLine"),
                             "commit": (r.get("Commit") or "")[:12], "fingerprint_no_secret":
                             f"{r.get('Commit')}:{r.get('File')}:{r.get('RuleID')}:{r.get('StartLine')}"})
    return rows


def trufflehog(path):
    rows, seen = [], set()
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    r = json.loads(line)
                except ValueError:
                    continue
                if "DetectorName" not in r:
                    continue
                g = ((r.get("SourceMetadata") or {}).get("Data") or {}).get("Git") or {}
                row = {"detector": r.get("DetectorName"), "verified": bool(r.get("Verified")),
                       "file": g.get("file"), "line": g.get("line"), "commit": (g.get("commit") or "")[:12]}
                k = tuple(row.values())
                if k not in seen:
                    seen.add(k)
                    rows.append(row)
    return rows


def main():
    kind, path = sys.argv[1], sys.argv[2]
    rows = gitleaks(path) if kind == "gitleaks" else trufflehog(path)
    title = "Secrets (gitleaks)" if kind == "gitleaks" else "Live secrets (TruffleHog, verified only)"
    out = [f"### {title}", "", f"{len(rows)} finding(s). Values are never shown.", ""]
    if rows:
        cols = list(rows[0])
        out.append("| " + " | ".join(cols) + " |")
        out.append("|" + "---|" * len(cols))
        for r in rows[:300]:
            out.append("| " + " | ".join(str(r[c]) for c in cols) + " |")
        if kind == "gitleaks":
            out += ["", "A false positive goes in `.gitleaksignore` as its fingerprint "
                    "(`commit:file:rule:line`, last column) with a comment saying why, "
                    "or gets a `gitleaks:allow` comment on the line."]
    text = "\n".join(out) + "\n"
    print(text)
    summ = os.environ.get("GITHUB_STEP_SUMMARY")
    if summ:
        with open(summ, "a") as fh:
            fh.write(text + "\n")
    print(len(rows), file=sys.stderr)


if __name__ == "__main__":
    main()
