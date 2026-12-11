#!/usr/bin/env python3
"""Flag direct dependencies whose declared range excludes the latest major release.

    check-majors.py report [--root DIR]
    check-majors.py pr --base <ref> [--root DIR] [--warn-only]

Scans every package.json (dependencies, devDependencies, optionalDependencies; never inside
node_modules) and pyproject.toml ([project].dependencies, [project.optional-dependencies],
[dependency-groups], [tool.uv].dev-dependencies) in the repo. For each dependency it reads the
latest release from the registry (npm dist-tag `latest`; PyPI's newest final release) and decides
whether the declared range allows ANY version of that major. 0.x is its own major: ^0.165.0 with
latest 0.167.0 is fine, ^0.9.0 with latest 1.0.0 is behind.

report  lists every dependency that is behind a major. Always exits 0.
pr      compares with the base commit (git show <base>:<file>) and exits 1 only when a dependency
        the PR ADDS (or one in a manifest the PR adds) is behind a major. A changed range on an
        existing dependency is reported, never failed (Dependabot bumps inside an old major and
        security fixes are never blocked).
--warn-only  (pr mode) the same findings become GitHub ::warning annotations and the job summary
        says so, but it always exits 0. The shared security workflow runs it this way: the check
        is report-only (Mark: no more failing checks; the fix is looking versions up at the
        source when writing them).

Never fails on a registry or network error, a range it can't parse or a manifest it can't read:
those are reported as warnings/skipped. `.majors-allow` at the repo root exempts packages:
    npm:nuxt  needs Node 18 on the target device until 2027-03
    pypi:sqlalchemy  psycopg2 still imported directly
(`<ecosystem>:<package> <reason>`; the reason is required; # starts a comment).

Python 3.11+ stdlib only.
"""
import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request

NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", ".tox", "__pypackages__"}
USER_AGENT = "mcheli-check-majors/1 (+https://github.com/MCheli/.github)"
TIMEOUT = 15

INF = None  # unbounded side of an interval


# ---------------------------------------------------------------- intervals
# A version is a tuple that compares correctly; an interval is (lo, lo_incl, hi, hi_incl)
# with lo/hi None for unbounded. A range is a list of intervals (a union).

def intersect(x, y):
    lo, lo_i, hi, hi_i = x
    lo2, lo2_i, hi2, hi2_i = y
    if lo2 is not None and (lo is None or lo2 > lo or (lo2 == lo and not lo2_i)):
        lo, lo_i = lo2, lo2_i
    if hi2 is not None and (hi is None or hi2 < hi or (hi2 == hi and not hi2_i)):
        hi, hi_i = hi2, hi2_i
    return lo, lo_i, hi, hi_i


def nonempty(iv):
    lo, lo_i, hi, hi_i = iv
    if lo is None or hi is None:
        return True
    return lo < hi or (lo == hi and lo_i and hi_i)


ANY = (None, False, None, False)


# ---------------------------------------------------------------- npm (node-semver)
# npm version tuple: (major, minor, patch, phase); phase 0 = a prerelease, 1 = the release.
# Prerelease identifiers are not ordered among themselves: only the boundaries matter here.

NPM_SKIP_PREFIXES = ("workspace:", "file:", "link:", "git:", "git+", "github:", "gitlab:", "bitbucket:",
                     "http:", "https:", "npm:", "catalog:", "portal:", "patch:", "exec:")
_NPM_PART = r"(?:0|[1-9]\d*|[xX*])"
_NPM_VER = re.compile(rf"^v?({_NPM_PART})(?:\.({_NPM_PART}))?(?:\.({_NPM_PART}))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")
_NPM_COMP = re.compile(r"^(<=|>=|<|>|=|\^|~>|~)?\s*(.*)$")


class Unparsable(ValueError):
    pass


def npm_partial(s):
    """'1.2.x' -> ([1, 2, None], prerelease?) with None for missing/wildcard parts."""
    m = _NPM_VER.match(s)
    if not m:
        raise Unparsable(s)
    parts = []
    for p in m.group(1, 2, 3):
        if p is None or p in "xX*":
            parts.append(None)
        else:
            parts.append(int(p))
    # anything after a wildcard is a wildcard too
    for i in range(3):
        if parts[i] is None:
            parts[i + 1:] = [None] * (2 - i)
            break
    return parts, m.group(4) is not None


def _v(maj, mn=0, pt=0, phase=1):
    return (maj, mn, pt, phase)


def _floor(parts):  # first prerelease of the next value at the given precision: X.Y.Z-0
    return _v(*(parts + [0, 0, 0])[:3], 0)


def npm_comparator(op, ver):
    """One comparator -> one interval."""
    if ver in ("", "*", "x", "X"):
        return ANY
    parts, pre = npm_partial(ver)
    maj, mn, pt = parts
    if maj is None:
        return ANY if op in (None, "=", ">=", "<=", "^", "~", "~>") else (None, False, _v(0, 0, 0, 0), False)
    full = mn is not None and pt is not None
    exact = _v(maj, mn or 0, pt or 0, 0 if pre else 1)
    if op in (None, "="):
        if full:
            return (exact, True, exact, True)
        if mn is None:
            return (_v(maj, 0, 0, 0), True, _floor([maj + 1]), False)
        return (_v(maj, mn, 0, 0), True, _floor([maj, mn + 1]), False)
    if op == "^":
        lo = _v(maj, mn or 0, pt or 0, 0 if pre else 1) if full else _v(maj, mn or 0, 0, 0)
        if maj > 0 or mn is None:
            hi = _floor([maj + 1])
        elif mn > 0 or pt is None:
            hi = _floor([0, mn + 1])
        else:
            hi = _floor([0, 0, pt + 1])
        return (lo, True, hi, False)
    if op in ("~", "~>"):
        lo = _v(maj, mn or 0, pt or 0, 0 if pre else 1) if full else _v(maj, mn or 0, 0, 0)
        hi = _floor([maj + 1]) if mn is None else _floor([maj, mn + 1])
        return (lo, True, hi, False)
    if op == ">=":
        return (exact if full else _v(maj, mn or 0, 0, 0), True, None, False)
    if op == ">":
        if full:
            return (exact, False, None, False)
        return (_floor([maj + 1]) if mn is None else _floor([maj, mn + 1]), True, None, False)
    if op == "<":
        return (None, False, exact if full else _v(maj, mn or 0, 0, 0), False)
    if op == "<=":
        if full:
            return (None, False, exact, True)
        return (None, False, _floor([maj + 1]) if mn is None else _floor([maj, mn + 1]), False)
    raise Unparsable(op)


def npm_range(spec):
    """An npm range -> list of intervals. Raises Unparsable for what isn't a semver range."""
    spec = spec.strip()
    low = spec.lower()
    if low.startswith(NPM_SKIP_PREFIXES) or "://" in spec:
        raise Unparsable(spec.split(":", 1)[0] + ":")
    out = []
    for alt in spec.split("||"):
        alt = alt.strip()
        hy = re.match(r"^(\S+)\s+-\s+(\S+)$", alt)
        if hy:  # hyphen range: A - B
            # "1.2.3 - 2.3" means >=1.2.3 <2.4.0-0: exactly what the comparators below give
            out.append(intersect(npm_comparator(">=", hy.group(1)), npm_comparator("<=", hy.group(2))))
            continue
        # glue operators to their version: ">= 1.2" -> ">=1.2"
        alt = re.sub(r"(<=|>=|<|>|=|\^|~>|~)\s+", r"\1", alt)
        iv = ANY
        for tok in alt.split() or [""]:
            m = _NPM_COMP.match(tok)
            iv = intersect(iv, npm_comparator(m.group(1), m.group(2)))
        out.append(iv)
    return out


def npm_version(s):
    parts, pre = npm_partial(s)
    if None in parts:
        raise Unparsable(s)
    return _v(*parts, 0 if pre else 1)


def npm_major_window(major):
    """Every release of a major: [M.0.0, (M+1).0.0-0)."""
    return (_v(major, 0, 0, 1), True, _v(major + 1, 0, 0, 0), False)


# ---------------------------------------------------------------- Python (PEP 440, simplified)
# Python version tuple: release padded to 6 parts + phase (0 dev, 1 pre, 2 final, 3 post).

_PY_VER = re.compile(
    r"^v?(?:\d+!)?(\d+(?:\.\d+)*)"
    r"(?P<pre>[-_.]?(?:a|b|c|rc|alpha|beta|pre|preview)[-_.]?\d*)?"
    r"(?P<post>(?:-\d+)|(?:[-_.]?(?:post|rev|r)[-_.]?\d*))?"
    r"(?P<dev>[-_.]?dev[-_.]?\d*)?"
    r"(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?$", re.I)
PAD = 6


def py_parse(s):
    m = _PY_VER.match(s.strip())
    if not m:
        raise Unparsable(s)
    rel = [int(x) for x in m.group(1).split(".")]
    if m.group("dev") and not m.group("pre") and not m.group("post"):
        phase = 0
    elif m.group("pre") or m.group("dev"):
        phase = 1
    elif m.group("post"):
        phase = 3
    else:
        phase = 2
    return rel, phase


def _pv(rel, phase):
    return tuple((list(rel) + [0] * PAD)[:PAD]) + (phase,)


def _bump(rel):  # [1, 2] -> 1.3.dev0 (the lowest version above 1.2.*)
    rel = list(rel)
    rel[-1] += 1
    return _pv(rel, 0)


def py_is_prerelease(s):
    try:
        _, phase = py_parse(s)
    except Unparsable:
        return True
    return phase < 2


def py_specifier(spec):
    """'>=2.0,<3' -> (intervals, excluded_majors)."""
    iv, excluded = ANY, set()
    spec = spec.strip()
    if not spec:
        return [iv], excluded
    for clause in spec.split(","):
        clause = clause.strip()
        m = re.match(r"^(~=|===|==|!=|<=|>=|<|>)\s*(\S+)$", clause)
        if not m:
            raise Unparsable(clause)
        op, ver = m.groups()
        star = ver.endswith(".*")
        if star and op not in ("==", "!="):
            raise Unparsable(clause)
        rel, phase = py_parse(ver[:-2] if star else ver)
        v = _pv(rel, phase)
        if op == "!=":
            if star and len(rel) == 1:
                excluded.add(rel[0])
            continue
        if op in ("==", "==="):
            c = (_pv(rel, 0), True, _bump(rel), False) if star else (v, True, v, True)
        elif op == "~=":
            if len(rel) < 2:
                raise Unparsable(clause)
            c = (v, True, _bump(rel[:-1]), False)
        elif op == ">=":
            c = (v, True, None, False)
        elif op == ">":
            c = (v, False, None, False)
        elif op == "<=":
            c = (None, False, v, True)
        else:  # "<": excludes the prereleases of that version too
            c = (None, False, _pv(rel, 0) if phase == 2 else v, False)
        iv = intersect(iv, c)
    return [iv], excluded


def py_major_window(major):
    return (_pv([major], 2), True, _pv([major + 1], 0), False)


_PEP508 = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")


def py_requirement(req):
    """'fastapi[all]>=0.1,<1 ; python_version>"3"' -> (name, specifier) or raises Unparsable."""
    req = req.split(";", 1)[0].strip()
    m = _PEP508.match(req)
    if not m:
        raise Unparsable(req)
    name, rest = m.group(1), m.group(3).strip()
    if rest.startswith("@"):
        raise Unparsable("url")
    if rest.startswith("(") and rest.endswith(")"):
        rest = rest[1:-1].strip()
    return name, rest


def py_norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


# ---------------------------------------------------------------- manifests

class Dep:
    __slots__ = ("eco", "name", "spec", "file", "key")

    def __init__(self, eco, name, spec, file):
        self.eco, self.name, self.spec, self.file = eco, name, spec, file
        self.key = (eco, py_norm(name) if eco == "pypi" else name)


def parse_package_json(text, path):
    data = json.loads(text)
    deps = []
    if not isinstance(data, dict):
        return deps
    for sec in NPM_SECTIONS:
        for name, spec in (data.get(sec) or {}).items():
            if isinstance(spec, str):
                deps.append(Dep("npm", name, spec, path))
    return deps


def parse_pyproject(text, path):
    data = tomllib.loads(text)
    reqs = []
    proj = data.get("project") or {}
    reqs += proj.get("dependencies") or []
    for lst in (proj.get("optional-dependencies") or {}).values():
        reqs += lst or []
    for lst in (data.get("dependency-groups") or {}).values():
        reqs += lst or []
    reqs += ((data.get("tool") or {}).get("uv") or {}).get("dev-dependencies") or []
    deps, skipped = [], []
    for r in reqs:
        if not isinstance(r, str):  # {include-group = "..."}
            continue
        try:
            name, spec = py_requirement(r)
        except Unparsable:
            skipped.append((r, path))
            continue
        deps.append(Dep("pypi", name, spec, path))
    return deps, skipped


def parse_manifest(text, path):
    """-> (deps, skipped [(what, path)]). Raises on unreadable files."""
    if path.endswith("package.json"):
        return parse_package_json(text, path), []
    return parse_pyproject(text, path)


def list_manifests(root):
    names = ("package.json", "pyproject.toml")
    files = None
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True)
        files = [f for f in out.stdout.decode().split("\0") if f]
    except (OSError, subprocess.CalledProcessError):
        pass
    if files is None:
        files = []
        for d, dirs, fs in os.walk(root):
            dirs[:] = [x for x in dirs if x not in SKIP_DIRS]
            files += [os.path.relpath(os.path.join(d, f), root) for f in fs]
    return sorted(f for f in files
                  if os.path.basename(f) in names and not (set(f.split("/")) & SKIP_DIRS)
                  and os.path.isfile(os.path.join(root, f)))


def git_show(root, ref, path):
    r = subprocess.run(["git", "-C", root, "show", f"{ref}:{path}"], capture_output=True)
    return r.stdout.decode("utf-8", "replace") if r.returncode == 0 else None


# ---------------------------------------------------------------- registries

def _get_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # nosemgrep: dynamic-urllib-use-detected
        return json.load(r)


class NotFound(Exception):
    pass


def latest_npm(name):
    url = "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="@")
    return _get_json(url + "/latest")["version"]


def latest_pypi(name):
    data = _get_json(f"https://pypi.org/pypi/{urllib.parse.quote(py_norm(name))}/json")
    best, best_s = None, None
    for v, files in (data.get("releases") or {}).items():
        if py_is_prerelease(v):
            continue
        if files and all(f.get("yanked") for f in files):
            continue
        t = _pv(*py_parse(v))
        if best is None or t > best:
            best, best_s = t, v
    if best_s is None:
        v = (data.get("info") or {}).get("version")
        if v and not py_is_prerelease(v):
            return v
        raise NotFound("no final release")
    return best_s


def fetch_latest(eco, name):
    """-> (version or None, error or None). Never raises."""
    for attempt in range(2):
        try:
            return (latest_npm(name) if eco == "npm" else latest_pypi(name)), None
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None, "not on the registry (private or unpublished?)"
            err = f"HTTP {e.code}"
        except NotFound as e:
            return None, str(e)
        except Exception as e:  # network, timeout, bad JSON
            err = type(e).__name__
    return None, f"registry error: {err}"


def major_of(eco, version):
    if eco == "npm":
        return npm_version(version)[0]
    return py_parse(version)[0][0]


# ---------------------------------------------------------------- the check

def evaluate(dep, latest):
    """-> status: ok | behind | ahead | skipped. `latest` is the registry's version string."""
    try:
        major = major_of(dep.eco, latest)
        if dep.eco == "npm":
            ivs, excluded = npm_range(dep.spec), set()
            window, below = npm_major_window(major), (None, False, _v(major, 0, 0, 1), False)
        else:
            ivs, excluded = py_specifier(dep.spec)
            window, below = py_major_window(major), (None, False, _pv([major], 2), False)
    except Unparsable:
        return "skipped"
    if major not in excluded and any(nonempty(intersect(iv, window)) for iv in ivs):
        return "ok"
    if any(nonempty(intersect(iv, below)) for iv in ivs):
        return "behind"
    return "ahead"


def precheck(dep):
    """Skip without a registry call what can't be a registry range."""
    if dep.eco == "npm":
        try:
            npm_range(dep.spec)
        except Unparsable:
            return False
    return True


def read_allow(root):
    allow, problems = {}, []
    path = os.path.join(root, ".majors-allow")
    if not os.path.exists(path):
        return allow, problems
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split(None, 1)
            m = re.match(r"^(npm|pypi):(\S+)$", parts[0])
            if not m or len(parts) < 2 or not parts[1].strip():
                problems.append(f".majors-allow line {n}: want `<npm|pypi>:<package> <reason>`; ignored")
                continue
            eco, name = m.groups()
            allow[(eco, py_norm(name) if eco == "pypi" else name)] = parts[1].strip()
    return allow, problems


def run_check(root, mode, base=None, fetch=fetch_latest, workers=8):
    """Returns (rows, notes, failed). rows: dicts with status/eco/name/spec/latest/file/change."""
    notes = []
    allow, problems = read_allow(root)
    notes += problems
    if mode == "pr":
        ok = subprocess.run(["git", "-C", root, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}"],
                            capture_output=True).returncode == 0
        if not ok:
            notes.append(f"base {base} not found in this clone: report only")
            mode = "report"

    deps, skipped_rows = [], []
    for path in list_manifests(root):
        try:
            with open(os.path.join(root, path), encoding="utf-8") as f:
                head, sk = parse_manifest(f.read(), path)
        except Exception as e:
            notes.append(f"{path}: could not read ({type(e).__name__}); skipped")
            continue
        skipped_rows += [{"status": "skipped", "eco": "pypi", "name": r, "spec": "", "latest": "",
                          "file": p, "change": ""} for r, p in sk]
        if mode == "pr":
            old_text = git_show(root, base, path)
            old = None
            if old_text is not None:
                try:
                    old_deps, _ = parse_manifest(old_text, path)
                    old = {}
                    for d in old_deps:
                        old.setdefault(d.key, set()).add(d.spec)
                except Exception:
                    old = None
                    notes.append(f"{path}: the base version could not be read; treated as new")
            for d in head:
                if old is None:
                    deps.append((d, "new manifest"))
                elif d.key not in old:
                    deps.append((d, "added"))
                elif d.spec not in old[d.key]:
                    deps.append((d, "changed"))
        else:
            deps += [(d, "") for d in head]

    rows = list(skipped_rows)
    todo = {d.key: d for d, _ in deps if precheck(d)}
    latest = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fetch, d.eco, d.name): k for k, d in todo.items()}
        for fut in concurrent.futures.as_completed(futs):
            latest[futs[fut]] = fut.result()
    failed = False
    for d, change in deps:
        row = {"eco": d.eco, "name": d.name, "spec": d.spec or "(any)", "latest": "", "file": d.file,
               "change": change}
        if d.key not in todo:
            row["status"] = "skipped"
        else:
            ver, err = latest[d.key]
            if ver is None:
                row["status"], row["latest"] = "unknown", err
            else:
                row["latest"] = ver
                row["status"] = evaluate(d, ver)
                if row["status"] == "behind" and d.key in allow:
                    row["status"], row["reason"] = "allowed", allow[d.key]
                if row["status"] == "behind" and change in ("added", "new manifest"):
                    row["status"], failed = "FAIL", True
        rows.append(row)
    return rows, notes, failed, mode


# ---------------------------------------------------------------- output

def _cell(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def render(rows, notes, failed, mode, base, warn_only=False):
    gha = os.environ.get("GITHUB_ACTIONS") == "true"
    log, md = [], []
    shown = [r for r in rows if r["status"] in ("FAIL", "behind", "allowed")]
    if mode == "pr":
        title = f"Dependency majors: changes since {base[:12]}"
        shown = [r for r in rows if r["status"] != "ok" or r["change"]]
    else:
        title = "Dependency majors: every direct dependency behind its latest major (report only)"
    counts = {}
    for r in rows:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    summary = ", ".join(f"{v} {k}" for k, v in sorted(counts.items())) or "no dependencies found"
    md += [f"### {title}", "", summary + ".", ""]
    if shown:
        md += ["| status | package | declared | latest | file | change |", "|---|---|---|---|---|---|"]
        order = {"FAIL": 0, "behind": 1, "allowed": 2, "unknown": 3, "ahead": 4, "skipped": 5, "ok": 6}
        for r in sorted(shown, key=lambda r: (order.get(r["status"], 9), r["file"], r["name"])):
            label = "WARN" if warn_only and r["status"] == "FAIL" else r["status"]
            st = label + (f" ({r['reason']})" if r.get("reason") else "")
            md.append("| " + " | ".join(_cell(x) for x in (
                st, f"{r['eco']}:{r['name']}", f"`{r['spec']}`", r["latest"], r["file"], r["change"])) + " |")
            log.append(f"{label:8} {r['eco']}:{r['name']}  declared {r['spec']!r}  latest {r['latest']}  "
                       f"({r['file']}{', ' + r['change'] if r['change'] else ''})")
            if gha and r["status"] == "FAIL":
                level = "warning" if warn_only else "error"
                print(f"::{level} file={r['file']}::{r['name']} {r['spec']} excludes the latest major "
                      f"({r['latest']}). Add it at the current major (pnpm add / uv add), or list it in "
                      f".majors-allow with a reason.")
    skipped = [r for r in rows if r["status"] == "skipped"]
    if mode == "report" and skipped:
        md += ["", "Skipped (not a registry range): " + ", ".join(
            f"{r['eco']}:{r['name']} `{r['spec']}`" for r in skipped[:50])]
    unknown = [r for r in rows if r["status"] == "unknown"]
    if mode == "report" and unknown:
        md += ["", "Not checked: " + ", ".join(f"{r['eco']}:{r['name']} ({r['latest']})" for r in unknown[:50])]
    for n in notes:
        md += ["", f"Note: {n}"]
        if gha:
            print(f"::warning::{n}")
    if gha and unknown:
        print(f"::warning::{len(unknown)} package(s) not checked (registry): passed")
    if failed:
        md += ["", "**A dependency this PR adds excludes its latest major.** Add it at the current major "
                   "(`pnpm add <pkg>` / `uv add <pkg>`), or exempt it in `.majors-allow` "
                   "(`<npm|pypi>:<package> <reason>`)."
               + (" Report only: this check never fails the PR." if warn_only else "")]
    print(f"{title}\n{summary}")
    for line in log:
        print("  " + line)
    for n in notes:
        print("note: " + n)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write("\n".join(md) + "\n")
    return "\n".join(md)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("mode", choices=("report", "pr"))
    ap.add_argument("--base", help="pr mode: the base commit/ref to compare with")
    ap.add_argument("--root", default=".", help="repo root (default: .)")
    ap.add_argument("--warn-only", action="store_true",
                    help="pr mode: warn (::warning + summary) instead of failing; always exit 0")
    a = ap.parse_args(argv)
    if a.mode == "pr" and not a.base:
        ap.error("pr needs --base <ref>")
    try:
        rows, notes, failed, mode = run_check(a.root, a.mode, a.base)
        render(rows, notes, failed, mode, a.base or "", a.warn_only)
    except Exception as e:  # a bug here must never block a PR: warn and pass
        print(f"::warning::check-majors could not run ({type(e).__name__}: {e}); passed")
        return 0
    return 1 if failed and not a.warn_only else 0


if __name__ == "__main__":
    sys.exit(main())
