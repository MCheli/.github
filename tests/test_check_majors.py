"""Tests for scripts/check-majors.py. Registry responses are mocked; git runs for real in tmp dirs.

    uv run --no-project --with pytest==9.2.0 pytest -q tests
"""
import importlib.util
import io
import json
import pathlib
import subprocess
import urllib.error

import pytest

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "scripts" / "check-majors.py"
spec = importlib.util.spec_from_file_location("check_majors", SCRIPT)
cm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cm)

LATEST = {
    ("npm", "nuxt"): "4.7.1",
    ("npm", "vue"): "3.5.30",
    ("npm", "@nuxt/ui"): "4.13.2",
    ("npm", "lucide-vue-next"): "1.0.0",
    ("npm", "pinia"): "4.1.0",
    ("npm", "zod"): "0.9.2",
    ("pypi", "fastapi"): "0.167.0",
    ("pypi", "sqlalchemy"): "2.1.10",
    ("pypi", "SQLAlchemy"): "2.1.10",
    ("pypi", "pytest"): "9.2.0",
    ("pypi", "mcp"): "3.0.1",
    ("pypi", "Django"): "6.0.0",
}


def fake_fetch(eco, name):
    v = LATEST.get((eco, name))
    return (v, None) if v else (None, "not on the registry (private or unpublished?)")


def npm(spec, latest):
    return cm.evaluate(cm.Dep("npm", "x", spec, "package.json"), latest)


def py(spec, latest):
    return cm.evaluate(cm.Dep("pypi", "x", spec, "pyproject.toml"), latest)


# ------------------------------------------------------------ npm ranges

@pytest.mark.parametrize("spec,latest,want", [
    ("^3.17.0", "4.7.1", "behind"),            # the 83rr-control case
    ("^4.0.0", "4.7.1", "ok"),
    ("^4.9.0", "4.7.1", "ok"),                  # a range above latest inside the major still allows it
    ("~3.17.0", "4.7.1", "behind"),
    ("~4.1.0", "4.7.1", "ok"),
    ("~4", "4.7.1", "ok"),
    ("3.17.0", "4.7.1", "behind"),              # exact
    ("=4.0.0", "4.7.1", "ok"),
    ("v4.0.0", "4.7.1", "ok"),
    ("3.x", "4.7.1", "behind"),
    ("4.x", "4.7.1", "ok"),
    ("4", "4.7.1", "ok"),
    ("3.2.X", "4.7.1", "behind"),
    ("*", "4.7.1", "ok"),
    ("x", "4.7.1", "ok"),
    ("", "4.7.1", "ok"),
    (">=3.0.0", "4.7.1", "ok"),
    (">= 3.0.0 < 4", "4.7.1", "behind"),       # spaces after operators
    (">=3.0.0 <4.0.0", "4.7.1", "behind"),
    (">=3.0.0 <4.0.0-0", "4.7.1", "behind"),
    (">=3.0.0 <=4.0.0", "4.7.1", "ok"),
    (">=3 <=4", "4.7.1", "ok"),                 # <=4 means <5.0.0-0
    (">3", "4.7.1", "ok"),                      # >3 means >=4.0.0
    (">4", "4.7.1", "ahead"),
    ("<4", "4.7.1", "behind"),
    ("^3.0.0 || ^4.0.0", "4.7.1", "ok"),
    ("^2.0.0 || ^3.0.0", "4.7.1", "behind"),
    ("3.0.0 - 4.1", "4.7.1", "ok"),             # hyphen range
    ("2.0.0 - 3", "4.7.1", "behind"),
    ("^5.0.0", "4.7.1", "ahead"),
    ("^4.0.0-rc.1", "4.7.1", "ok"),
    ("^0.577.0", "1.0.0", "behind"),            # 0.x is its own major
    ("^0.9.0", "0.9.2", "ok"),
    ("^0.8.0", "0.9.2", "ok"),                  # 0.8 -> 0.9 is inside major 0: not flagged
    ("^0.0.3", "0.9.2", "ok"),
    ("~1.0.0", "1.0.0", "ok"),
    ("^1.0.0", "1.0.0", "ok"),
])
def test_npm_ranges(spec, latest, want):
    assert npm(spec, latest) == want


@pytest.mark.parametrize("spec", [
    "workspace:*", "workspace:^1.0.0", "file:../lib", "link:../lib", "git+https://github.com/a/b.git",
    "git://github.com/a/b.git", "github:a/b", "https://example.com/x.tgz", "npm:other@^1.0.0", "catalog:",
    "latest", "next", "a/b", "not a range",
])
def test_npm_unparsable_is_skipped(spec):
    assert npm(spec, "4.7.1") == "skipped"
    assert not cm.precheck(cm.Dep("npm", "x", spec, "package.json"))  # no registry call for these


# ------------------------------------------------------------ Python specifiers

@pytest.mark.parametrize("spec,latest,want", [
    (">=0.165.0,<1.0", "0.167.0", "ok"),       # 0.x latest, range inside major 0
    (">=0.165.0,<1.0", "1.0.0", "behind"),
    (">=2.0.58,<2.1", "2.1.10", "ok"),          # minor cap, same major
    (">=1.14,<2.0", "2.0.1", "behind"),
    ("<2", "2.0.1", "behind"),
    ("<=2.0", "2.0.1", "ok"),
    ("<3", "2.9.0", "ok"),
    (">=2", "9.0", "ok"),                       # no upper bound allows latest
    (">2", "2.5", "ok"),
    (">=3", "2.5", "ahead"),
    ("", "5.0", "ok"),                          # no specifier at all
    ("==2.3.0", "2.9.1", "ok"),
    ("==2.3.0", "3.0.1", "behind"),
    ("==2.*", "3.0.1", "behind"),
    ("==3.*", "3.0.1", "ok"),
    ("~=2.3", "2.9", "ok"),                     # ~=2.3 is >=2.3,<3
    ("~=2.3", "3.0", "behind"),
    ("~=2.3.1", "2.9", "ok"),                   # >=2.3.1,<2.4: still major 2
    ("~=2.3.1", "3.0", "behind"),
    (">=2.0,!=3.*", "3.1", "behind"),
    (">=2.0,!=3.0.0", "3.1", "ok"),
    (">=2.0rc1,<3", "2.1", "ok"),
    (">=2,<3.0.0.dev0", "3.0", "behind"),
    ("===2.3.0", "2.5", "ok"),
    ("~=2", "2.5", "skipped"),                  # ~= needs two components
    (">=two", "2.5", "skipped"),
])
def test_python_specifiers(spec, latest, want):
    assert py(spec, latest) == want


@pytest.mark.parametrize("req,name,spec", [
    ("fastapi>=0.165.0,<1.0", "fastapi", ">=0.165.0,<1.0"),
    ("uvicorn[standard]>=0.55.0,<1.0", "uvicorn", ">=0.55.0,<1.0"),
    ("pyjwt[crypto] >= 2.15.1", "pyjwt", ">= 2.15.1"),
    ("Django (>=5.0)", "Django", ">=5.0"),
    ("tomli>=2; python_version < '3.11'", "tomli", ">=2"),
    ("requests", "requests", ""),
])
def test_pep508(req, name, spec):
    assert cm.py_requirement(req) == (name, spec)


def test_pep508_url_is_unparsable():
    with pytest.raises(cm.Unparsable):
        cm.py_requirement("pkg @ https://example.com/pkg.whl")


def test_pypi_latest_ignores_prereleases_and_yanked(monkeypatch):
    data = {"info": {"version": "4.0.0"}, "releases": {
        "3.9.0": [{"yanked": False}], "4.0.0": [{"yanked": False}], "4.1.0rc1": [{"yanked": False}],
        "5.0.0a1": [{}], "4.2.0": [{"yanked": True}], "4.0.1.post1": [{"yanked": False}], "4.0.2": []}}
    monkeypatch.setattr(cm, "_get_json", lambda url: data)
    assert cm.latest_pypi("X_Y") == "4.0.2"


def test_npm_scoped_name_is_url_encoded(monkeypatch):
    seen = []
    monkeypatch.setattr(cm, "_get_json", lambda url: seen.append(url) or {"version": "4.13.2"})
    assert cm.latest_npm("@nuxt/ui") == "4.13.2"
    assert seen == ["https://registry.npmjs.org/@nuxt%2Fui/latest"]


def test_pypi_name_is_normalised(monkeypatch):
    seen = []
    monkeypatch.setattr(cm, "_get_json", lambda url: seen.append(url) or {"releases": {"1.0": [{}]}})
    cm.latest_pypi("Some_Package.Name")
    assert seen == ["https://pypi.org/pypi/some-package-name/json"]


# ------------------------------------------------------------ network failures

def test_fetch_latest_network_error_never_raises(monkeypatch):
    def boom(url):
        raise urllib.error.URLError("no network")
    monkeypatch.setattr(cm, "_get_json", boom)
    v, err = cm.fetch_latest("npm", "nuxt")
    assert v is None and "registry error" in err


def test_fetch_latest_404(monkeypatch):
    def nf(url):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, io.BytesIO())
    monkeypatch.setattr(cm, "_get_json", nf)
    v, err = cm.fetch_latest("pypi", "private-thing")
    assert v is None and "not on the registry" in err


# ------------------------------------------------------------ repos (git in tmp dirs)

def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)


def write(root, path, content):
    p = root / path
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(content, indent=2) if isinstance(content, dict) else content)


def commit(root, msg="c"):
    git(root, "add", "-A")
    git(root, "-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false", "commit", "-qm", msg)
    return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True,
                          text=True, check=True).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    write(tmp_path, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.0"}})
    write(tmp_path, "backend/pyproject.toml", """
[project]
name = "b"
dependencies = ["fastapi>=0.165.0,<1.0", "sqlalchemy>=2.0,<2.1"]
[dependency-groups]
dev = ["pytest>=8.0,<9", {include-group = "other"}]
""")
    base = commit(tmp_path)
    return tmp_path, base


def run(root, mode, base=None):
    return cm.run_check(str(root), mode, base, fetch=fake_fetch)


def by_name(rows):
    return {r["name"]: r for r in rows}


def test_report_lists_behind_and_never_fails(repo):
    root, _ = repo
    rows, notes, failed, mode = run(root, "report")
    r = by_name(rows)
    assert not failed and mode == "report"
    assert r["pinia"]["status"] == "behind" and r["pinia"]["latest"] == "4.1.0"
    assert r["pytest"]["status"] == "behind"
    assert r["vue"]["status"] == "ok" and r["fastapi"]["status"] == "ok" and r["sqlalchemy"]["status"] == "ok"


def test_report_skips_node_modules(repo):
    root, _ = repo
    write(root, "frontend/node_modules/x/package.json", {"dependencies": {"nuxt": "^2.0.0"}})
    rows, *_ = run(root, "report")
    assert "nuxt" not in by_name(rows)


def test_report_without_git(tmp_path):
    write(tmp_path, "package.json", {"devDependencies": {"nuxt": "^3.17.0"}})
    write(tmp_path, "node_modules/y/package.json", {"dependencies": {"vue": "^2.0.0"}})
    rows, _, failed, _ = run(tmp_path, "report")
    assert by_name(rows)["nuxt"]["status"] == "behind" and "vue" not in by_name(rows) and not failed


def test_pr_added_old_major_fails(repo):
    root, base = repo
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.0", "nuxt": "^3.17.0"}})
    commit(root)
    rows, _, failed, _ = run(root, "pr", base)
    r = by_name(rows)
    assert failed and r["nuxt"]["status"] == "FAIL" and r["nuxt"]["change"] == "added"
    assert "vue" not in r and "pinia" not in r          # unchanged: not looked at in pr mode


def test_pr_added_current_major_passes(repo):
    root, base = repo
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.0", "nuxt": "^4.7.1"}})
    commit(root)
    rows, _, failed, _ = run(root, "pr", base)
    assert not failed and by_name(rows)["nuxt"]["status"] == "ok"


def test_pr_added_python_old_major_fails(repo):
    root, base = repo
    p = root / "backend/pyproject.toml"
    p.write_text(p.read_text().replace('"sqlalchemy>=2.0,<2.1"', '"sqlalchemy>=2.0,<2.1", "mcp>=2.3,<3"'))
    commit(root)
    rows, _, failed, _ = run(root, "pr", base)
    assert failed and by_name(rows)["mcp"]["status"] == "FAIL"


def test_pr_changed_spec_in_old_major_passes(repo):
    root, base = repo
    # a Dependabot-style bump inside the old major
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.4"}})
    p = root / "backend/pyproject.toml"
    p.write_text(p.read_text().replace("pytest>=8.0,<9", "pytest>=8.4.2,<9"))
    commit(root)
    rows, _, failed, _ = run(root, "pr", base)
    r = by_name(rows)
    assert not failed
    assert r["pinia"]["status"] == "behind" and r["pinia"]["change"] == "changed"
    assert r["pytest"]["status"] == "behind" and r["pytest"]["change"] == "changed"


def test_pr_moving_between_sections_is_not_added(repo):
    root, base = repo
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0"}, "devDependencies": {"pinia": "^3.0.0"}})
    commit(root)
    rows, _, failed, _ = run(root, "pr", base)
    assert not failed and rows == []


def test_pr_python_name_normalisation_is_not_added(repo):
    root, base = repo
    p = root / "backend/pyproject.toml"
    p.write_text(p.read_text().replace('"sqlalchemy>=2.0,<2.1"', '"SQLAlchemy>=2.0,<2.1"'))
    commit(root)
    rows, _, failed, _ = run(root, "pr", base)
    assert not failed and rows == []


def test_pr_new_manifest_fails_on_old_major(repo):
    root, base = repo
    write(root, "site/package.json", {"dependencies": {"nuxt": "^3.17.0", "vue": "^3.5.0"}})
    commit(root)
    rows, _, failed, _ = run(root, "pr", base)
    r = by_name(rows)
    assert failed and r["nuxt"]["status"] == "FAIL" and r["nuxt"]["change"] == "new manifest"
    assert r["vue"]["status"] == "ok"


def test_pr_new_manifest_current_majors_passes(repo):
    root, base = repo
    write(root, "site/package.json", {"dependencies": {"nuxt": "^4.0.0", "@nuxt/ui": "^4.1.0"}})
    commit(root)
    _, _, failed, _ = run(root, "pr", base)
    assert not failed


def test_pr_added_unknown_package_passes(repo):
    root, base = repo
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.0",
                                                           "@mcheli/private": "^1.0.0",
                                                           "local": "workspace:*"}})
    commit(root)
    rows, _, failed, _ = run(root, "pr", base)
    r = by_name(rows)
    assert not failed
    assert r["@mcheli/private"]["status"] == "unknown" and r["local"]["status"] == "skipped"


def test_pr_registry_down_passes(repo):
    root, base = repo
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.0", "nuxt": "^3.17.0"}})
    commit(root)
    rows, _, failed, _ = cm.run_check(str(root), "pr", base, fetch=lambda e, n: (None, "registry error: URLError"))
    assert not failed and by_name(rows)["nuxt"]["status"] == "unknown"


def test_pr_registry_down_end_to_end(repo, monkeypatch, capsys):
    root, base = repo
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.0", "nuxt": "^3.17.0"}})
    commit(root)

    def boom(url):
        raise TimeoutError()
    monkeypatch.setattr(cm, "_get_json", boom)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert cm.main(["pr", "--base", base, "--root", str(root)]) == 0
    assert "::warning::" in capsys.readouterr().out


def test_pr_unknown_base_reports_and_passes(repo):
    root, _ = repo
    write(root, "frontend/package.json", {"dependencies": {"nuxt": "^3.17.0"}})
    rows, notes, failed, mode = run(root, "pr", "0" * 40)
    assert not failed and mode == "report" and any("not found" in n for n in notes)


def test_allow_file_exempts(repo):
    root, base = repo
    write(root, ".majors-allow", "# exemptions\nnpm:nuxt  the kiosk browser can't run Nuxt 4 yet\n"
                                 "pypi:MCP mcp_oauth needs 2.x\n")
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.0", "nuxt": "^3.17.0"}})
    p = root / "backend/pyproject.toml"
    p.write_text(p.read_text().replace('"sqlalchemy>=2.0,<2.1"', '"sqlalchemy>=2.0,<2.1", "mcp>=2.3,<3"'))
    commit(root)
    rows, notes, failed, _ = run(root, "pr", base)
    r = by_name(rows)
    assert not failed and not notes
    assert r["nuxt"]["status"] == "allowed" and "kiosk" in r["nuxt"]["reason"]
    assert r["mcp"]["status"] == "allowed"


def test_allow_file_reason_required(repo):
    root, base = repo
    write(root, ".majors-allow", "npm:nuxt\nnpm:vue   \nbogus line here\n")
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.0", "nuxt": "^3.17.0"}})
    commit(root)
    rows, notes, failed, _ = run(root, "pr", base)
    assert failed and by_name(rows)["nuxt"]["status"] == "FAIL"
    assert len(notes) == 3 and all("ignored" in n for n in notes)


def test_unreadable_manifest_is_skipped(repo):
    root, base = repo
    (root / "broken").mkdir()
    (root / "broken/package.json").write_text("{not json")
    commit(root)
    rows, notes, failed, _ = run(root, "pr", base)
    assert not failed and any("broken/package.json" in n for n in notes)


def test_main_exit_codes_and_summary(repo, monkeypatch, tmp_path_factory, capsys):
    root, base = repo
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.0", "nuxt": "^3.17.0"}})
    commit(root)
    monkeypatch.setattr(cm, "fetch_latest", fake_fetch)
    summary = tmp_path_factory.mktemp("s") / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert cm.main(["pr", "--base", base, "--root", str(root)]) == 1
    out = capsys.readouterr().out
    assert "::error file=frontend/package.json::nuxt ^3.17.0 excludes the latest major (4.7.1)" in out
    assert "| FAIL | npm:nuxt | `^3.17.0` | 4.7.1 | frontend/package.json | added |" in summary.read_text()
    assert cm.main(["report", "--root", str(root)]) == 0


def test_main_crash_passes(monkeypatch, capsys):
    def crash(*a, **k):
        raise RuntimeError("bug")
    monkeypatch.setattr(cm, "run_check", crash)
    assert cm.main(["pr", "--base", "HEAD"]) == 0
    assert "could not run" in capsys.readouterr().out


def test_warn_only_warns_and_passes(repo, monkeypatch, tmp_path_factory, capsys):
    root, base = repo
    write(root, "site/package.json", {"dependencies": {"nuxt": "^3.17.0", "vue": "^3.5.0"}})
    commit(root)
    monkeypatch.setattr(cm, "fetch_latest", fake_fetch)
    summary = tmp_path_factory.mktemp("s") / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert cm.main(["pr", "--base", base, "--root", str(root), "--warn-only"]) == 0
    out = capsys.readouterr().out
    assert "::warning file=site/package.json::nuxt ^3.17.0 excludes the latest major (4.7.1)" in out
    assert "::error" not in out
    text = summary.read_text()
    assert "| WARN | npm:nuxt | `^3.17.0` | 4.7.1 | site/package.json | new manifest |" in text
    assert "Report only: this check never fails the PR." in text


def test_warn_only_without_findings_passes(repo, monkeypatch, capsys):
    root, base = repo
    write(root, "site/package.json", {"dependencies": {"nuxt": "^4.0.0"}})
    commit(root)
    monkeypatch.setattr(cm, "fetch_latest", fake_fetch)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert cm.main(["pr", "--base", base, "--root", str(root), "--warn-only"]) == 0
    out = capsys.readouterr().out
    assert "::error" not in out and "::warning file=" not in out


def test_warn_only_registry_down_passes(repo, monkeypatch, capsys):
    root, base = repo
    write(root, "frontend/package.json", {"dependencies": {"vue": "^3.5.0", "pinia": "^3.0.0", "nuxt": "^3.17.0"}})
    commit(root)

    def boom(url):
        raise urllib.error.URLError("down")
    monkeypatch.setattr(cm, "_get_json", boom)
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    assert cm.main(["pr", "--base", base, "--root", str(root), "--warn-only"]) == 0
    out = capsys.readouterr().out
    assert "::warning::" in out and "::error" not in out


def test_warn_only_crash_passes(monkeypatch, capsys):
    def crash(*a, **k):
        raise RuntimeError("bug")
    monkeypatch.setattr(cm, "run_check", crash)
    assert cm.main(["pr", "--base", "HEAD", "--warn-only"]) == 0
    assert "could not run" in capsys.readouterr().out
