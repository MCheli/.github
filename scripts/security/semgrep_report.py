#!/usr/bin/env python3
"""Summarise Semgrep JSON output without the matched code (it can contain secrets).

    semgrep_report.py results.json TITLE

Prints rule, file, line and message to the log and $GITHUB_STEP_SUMMARY; prints the
finding count to stderr.
"""
import json
import os
import sys


def main():
    path, title = sys.argv[1], sys.argv[2]
    data = {}
    if os.path.exists(path) and os.path.getsize(path):
        with open(path) as f:
            data = json.load(f)
    rows = []
    for r in data.get("results") or []:
        ex = r.get("extra") or {}
        msg = " ".join((ex.get("message") or "").split())[:200].replace("|", "/")
        rows.append((r.get("check_id", "?").rsplit(".", 1)[-1], r.get("path"), (r.get("start") or {}).get("line"),
                     ex.get("severity"), msg))
    errs = [e.get("message", "")[:200] for e in data.get("errors") or [] if e.get("level") == "error"]
    out = [f"### {title}", "", f"{len(rows)} finding(s).", ""]
    if rows:
        out += ["| rule | file | line | severity | message |", "|---|---|---|---|---|"]
        out += [f"| {a} | {b} | {c} | {d} | {e} |" for a, b, c, d, e in rows[:300]]
        out += ["", "False positive: add `# nosemgrep: <rule-id>` (or `// nosemgrep: ...`) on the line, with a reason."]
    if errs:
        out += ["", f"{len(errs)} file(s) Semgrep could not parse (not a failure)."]
    text = "\n".join(out) + "\n"
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as fh:
            fh.write(text + "\n")
    print(len(rows), file=sys.stderr)


if __name__ == "__main__":
    main()
