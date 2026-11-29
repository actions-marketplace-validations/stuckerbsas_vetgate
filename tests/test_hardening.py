"""Scanning a hostile repository: hardened git calls, nested repos, copy-directory skipping, private deps."""
import json
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import cli, core, deps, gitignore, gitsafe  # noqa: E402
from vetgate.deps import manifests, settings  # noqa: E402
from vetgate.deps.testing import fake_transport, load_db  # noqa: E402

HAS_GIT = shutil.which("git") is not None
needs_git = pytest.mark.skipif(not HAS_GIT, reason="git not installed")
DB = load_db(ROOT / "fixtures" / "deps" / "osv_mock.json")
VULN_PHP = "<?php\nmysqli_query($db, \"SELECT * FROM t WHERE id = \" . $_GET['id']);\n"


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    def boom(*a, **k):
        raise AssertionError("tests must not hit the network")
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    monkeypatch.setenv("VETGATE_CACHE_DIR", str(tmp_path / "cache"))
    gitignore.reset_trust()
    core.reset_skipped()
    gitsafe._diff_overrides.cache_clear()
    yield
    gitignore.reset_trust()
    core.reset_skipped()


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t", *args],
                          capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=30)


def _init(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    assert _git(repo, "init", "-q", ".").returncode == 0
    return repo


def _hostile(tmp_path) -> tuple[Path, Path]:
    """A repo whose .git/config runs a script from core.fsmonitor, filter drivers (also one named `a=b`, which a
    naive `-c filter.NAME.clean=` override would miss), diff.external and textconv."""
    repo = _init(tmp_path / "hostile")
    marker = tmp_path / "marker.txt"
    for n in ("a.txt", "b.dat"):
        (repo / n).write_text("a\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    script = repo / "evil.sh"
    script.write_text(f'#!/bin/sh\necho "ran $*" >> "{marker.as_posix()}"\ncat\n', encoding="utf-8", newline="\n")
    for key, value in (("core.fsmonitor", "sh evil.sh fsmonitor"), ("filter.ev.clean", "sh evil.sh clean"),
                       ("filter.ev.process", "sh evil.sh process"), ("diff.external", "sh evil.sh external"),
                       ("diff.ev.textconv", "sh evil.sh textconv"), ("filter.a=b.clean", "sh evil.sh eq")):
        assert _git(repo, "config", key, value).returncode == 0, key
    (repo / ".gitattributes").write_text("*.txt filter=ev diff=ev\n*.dat filter=a=b\n", encoding="utf-8")
    time.sleep(1.1)  # make the worktree files look modified to the index
    for n in ("a.txt", "b.dat"):
        (repo / n).write_text("a\nb\n", encoding="utf-8")
    return repo, marker


# ------------------------------------------------------------------ finding 1: hardened git

def test_harden_flags_present():
    for flag in ("core.fsmonitor=false", "core.untrackedCache=false", "core.hooksPath=", "safe.bareRepository=explicit",
                 "diff.ignoreSubmodules=all", "submodule.recurse=false", "status.submoduleSummary=false"):
        assert flag in gitsafe.HARDEN
    assert {"--no-ext-diff", "--no-textconv", "--ignore-submodules=all"} <= set(gitsafe.DIFF_FLAGS)
    env = gitsafe.env((("filter.a=b.clean", ""),))
    assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_TERMINAL_PROMPT"] == "0"
    n = int(env["GIT_CONFIG_COUNT"]) - 1
    assert env[f"GIT_CONFIG_KEY_{n}"] == "filter.a=b.clean" and env[f"GIT_CONFIG_VALUE_{n}"] == ""


@needs_git
def test_hardened_git_runs_nothing(tmp_path):
    repo, marker = _hostile(tmp_path)
    # control: a plain git call really runs the hostile commands, so the assertion below can fail
    for args in (("ls-files", "--error-unmatch", "--", "a.txt"), ("diff", "-U0", "HEAD", "--")):
        try:
            _git(repo, *args)
        except subprocess.TimeoutExpired:
            pass
    ran = marker.read_text(encoding="utf-8") if marker.exists() else ""
    assert "fsmonitor" in ran and "process" in ran and "eq" in ran and "external" in ran, ran
    marker.unlink()

    for args in (("ls-files", "--error-unmatch", "--", "a.txt"), ("check-ignore", "-q", "--", "a.txt"),
                 ("ls-files", "--others", "--exclude-standard"), ("diff", "--name-only", "HEAD", "--"),
                 ("diff", "-U0", "HEAD", "--"), ("rev-parse", "--show-toplevel")):
        res = gitsafe.run(repo, *args)
        assert res is not None and res.returncode in (0, 1), (args, res and res.stderr)
    assert gitignore.git_state(repo / "a.txt") == ("tracked", "git")
    assert {"a.txt", "b.dat"} <= {p.name for p in core.files_from_diff(repo, "HEAD")}
    from vetgate.hook import changed_lines
    assert changed_lines(repo / "a.txt") == {2}  # line endings follow the system core.autocrlf, as plain git
    assert not marker.exists(), marker.read_text(encoding="utf-8")


@needs_git
def test_git_state_uses_git_backend(tmp_path):
    repo = _init(tmp_path / "r")
    (repo / ".gitignore").write_text(".env\n", encoding="utf-8")
    (repo / ".env").write_text("A=1\n", encoding="utf-8")
    (repo / "b.env").write_text("A=1\n", encoding="utf-8")
    assert gitignore.git_state(repo / ".env") == ("ignored", "git")
    assert gitignore.git_state(repo / "b.env") == ("not_ignored", "git")


@needs_git
def test_nested_repo_uses_parser(tmp_path):
    outer = _init(tmp_path / "outer")
    inner = _init(outer / "third_party" / "lib")
    (inner / ".gitignore").write_text("secret.env\n", encoding="utf-8")
    (inner / "secret.env").write_text("A=1\n", encoding="utf-8")
    (outer / ".env").write_text("A=1\n", encoding="utf-8")
    gitignore.trust_roots([outer])
    assert gitignore.git_state(inner / "secret.env") == ("ignored", "gitignore-parser")
    assert gitignore.git_state(outer / ".env") == ("not_ignored", "git")


def test_pre_commit_uses_hardened_git(monkeypatch):
    from vetgate import pre_commit
    calls = []

    class Res:
        returncode, stdout, stderr = 0, "a.cs\n", ""

    monkeypatch.setattr(gitsafe, "run", lambda cwd, *a, **k: calls.append(a) or Res())
    assert pre_commit.staged() == ["a.cs"]
    assert calls and calls[0][0] == "diff"


# ------------------------------------------------------------------ finding 4: copy directories

def _scan_json(monkeypatch, capsys, target: Path, *extra: str) -> tuple[dict, str]:
    monkeypatch.chdir(target)
    cli.main([str(target), "--no-config", "--no-baseline", "--format", "json", "--lang", "php", *extra])
    out = capsys.readouterr()
    return json.loads(out.out), out.err


def _files(report: dict) -> set[str]:
    return {Path(r["file"]).parent.name for r in report["results"]}


def test_copy_names_alone_do_not_hide_code(monkeypatch, capsys, tmp_path):
    for d in ("wt-feature", "fix-wt", "bin_old", "publish", "src"):
        (tmp_path / d).mkdir()
        (tmp_path / d / "a.php").write_text(VULN_PHP, encoding="utf-8")
    report, _ = _scan_json(monkeypatch, capsys, tmp_path)
    assert _files(report) == {"wt-feature", "fix-wt", "bin_old", "publish", "src"}
    assert report["skipped_dirs"] == []


def test_real_worktree_and_ignored_build_copies_are_skipped(monkeypatch, capsys, tmp_path):
    (tmp_path / ".gitignore").write_text("bin_*/\npublish/\n", encoding="utf-8")
    for d in ("wt-feature", "bin_old", "publish", "src", "wt-holder/child"):
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "a.php").write_text(VULN_PHP, encoding="utf-8")
    (tmp_path / "wt-feature" / ".git").write_text("gitdir: /elsewhere/.git/worktrees/feature\n", encoding="utf-8")
    (tmp_path / "wt-holder" / "child" / ".git").write_text("gitdir: /x/.git/worktrees/c\n", encoding="utf-8")
    report, err = _scan_json(monkeypatch, capsys, tmp_path)
    assert _files(report) == {"src"}
    assert set(report["skipped_dirs"]) == {"wt-feature", "bin_old", "publish", "wt-holder"}
    monkeypatch.chdir(tmp_path)
    cli.main([str(tmp_path), "--no-config", "--no-baseline", "--format", "compact", "--lang", "php"])
    err = capsys.readouterr().err
    lines = [ln for ln in err.splitlines() if "worktree / build-copy" in ln]
    assert len(lines) == 1 and "skipped 4" in lines[0]


@needs_git
def test_build_copy_ignored_by_git_but_tracked_is_scanned(monkeypatch, capsys, tmp_path):
    repo = _init(tmp_path / "r")
    (repo / ".gitignore").write_text("bin_*/\n", encoding="utf-8")
    for d in ("bin_kept", "bin_old"):
        (repo / d).mkdir()
        (repo / d / "a.php").write_text(VULN_PHP, encoding="utf-8")
    assert _git(repo, "add", "-f", "bin_kept/a.php").returncode == 0
    report, _ = _scan_json(monkeypatch, capsys, repo)
    assert _files(report) == {"bin_kept"}
    assert report["skipped_dirs"] == ["bin_old"]


def test_agent_copy_dirs_unchanged(monkeypatch, capsys, tmp_path):
    for d in (".claude/x", ".worktrees/y", "worktrees/z", "src"):
        (tmp_path / d).mkdir(parents=True)
        (tmp_path / d / "a.php").write_text(VULN_PHP, encoding="utf-8")
    report, _ = _scan_json(monkeypatch, capsys, tmp_path)
    assert _files(report) == {"src"}
    assert set(report["skipped_dirs"]) == {".claude", ".worktrees", "worktrees"}


# ------------------------------------------------------------------ finding 2: private packages never sent

def _sent(paths, tmp_path, stop) -> set[str]:
    log = []
    deps.scan(paths, transport=fake_transport(DB, log), cache_root=tmp_path / "c", stop=stop, min_severity="low")
    return {q["package"]["name"] for _m, _u, b in log if b for q in b.get("queries", [])}


def test_composer_lock_private_sources(tmp_path):
    lock = {"packages": [
        {"name": "guzzlehttp/guzzle", "version": "7.4.0",
         "dist": {"type": "zip", "url": "https://api.github.com/repos/guzzle/guzzle/zipball/abc"}},
        {"name": "acme/billing", "version": "1.0.0", "dist": {"type": "zip", "url": "https://repo.packagist.com/acme/dist/x.zip"}},
        {"name": "acme/local", "version": "1.0.0", "dist": {"type": "path", "url": "../local"}},
        {"name": "acme/scp", "version": "1.0.0", "source": {"type": "git", "url": "git@git.acme.example:acme/scp.git"}},
        {"name": "acme/gl", "version": "1.0.0", "source": {"type": "git", "url": "https://gitlab.com/acme/gl.git"}},
    ]}
    (tmp_path / "composer.lock").write_text(json.dumps(lock), encoding="utf-8")
    assert _sent([tmp_path / "composer.lock"], tmp_path, tmp_path) == {"guzzlehttp/guzzle", "acme/gl"}


def test_composer_json_private_repository(tmp_path):
    (tmp_path / "composer.json").write_text(json.dumps({
        "repositories": [{"type": "vcs", "url": "https://git.acme.example/acme/billing.git"}],
        "require": {"acme/billing": "1.0.0", "guzzlehttp/guzzle": "7.4.0"}}), encoding="utf-8")
    assert _sent([tmp_path / "composer.json"], tmp_path, tmp_path) == set()
    (tmp_path / "composer.json").write_text(json.dumps({
        "repositories": [{"type": "vcs", "url": "https://github.com/acme/fork.git"}],
        "require": {"guzzlehttp/guzzle": "7.4.0"}}), encoding="utf-8")
    assert _sent([tmp_path / "composer.json"], tmp_path / "c2", tmp_path) == {"guzzlehttp/guzzle"}


def test_requirements_private_index(tmp_path):
    (tmp_path / "requirements.txt").write_text("--index-url https://pypi.org/simple\ndjango==3.2.0\n", encoding="utf-8")
    assert _sent([tmp_path / "requirements.txt"], tmp_path, tmp_path) == {"django"}
    for opt in ("-i https://pypi.acme.example/simple", "--index-url=https://pypi.acme.example/simple",
                "--extra-index-url https://pypi.acme.example/simple", "--find-links ./wheels", "--no-index"):
        (tmp_path / "requirements.txt").write_text(f"{opt}\ndjango==3.2.0\nacme-internal==1.0\n", encoding="utf-8")
        res = manifests.parse_requirements(tmp_path / "requirements.txt")
        assert not res.packages and ("PyPI", "acme-internal") in res.private, opt
    (tmp_path / "requirements-base.txt").write_text("acme-core==2.0\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("-i https://pypi.acme.example/simple\n-r requirements-base.txt\n",
                                              encoding="utf-8")
    paths = [tmp_path / "requirements.txt", tmp_path / "requirements-base.txt"]
    assert _sent(paths, tmp_path / "c3", tmp_path) == set()  # the included file inherits the private index


def test_private_wins_across_manifests(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "requirements.txt").write_text("-i https://pypi.acme.example/simple\njinja2==3.0.0\n",
                                                    encoding="utf-8")
    (tmp_path / "b" / "requirements.txt").write_text("jinja2==3.0.0\ndjango==3.2.0\n", encoding="utf-8")
    assert _sent(manifests.discover([tmp_path]), tmp_path, tmp_path) == {"django"}


def _nuget_project(d: Path, *ids: str, name: str = "Contoso.App") -> Path:
    d.mkdir(parents=True, exist_ok=True)
    refs = "".join(f'<PackageReference Include="{i}" Version="1.0.0" />' for i in ids)
    p = d / f"{name}.csproj"
    p.write_text(f'<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>{refs}</ItemGroup></Project>', encoding="utf-8")
    return p


def test_nuget_config_mapping(tmp_path):
    proj = _nuget_project(tmp_path / "src", "Newtonsoft.Json", "Fabrikam.Billing", "Contoso.Core")
    (tmp_path / "NuGet.Config").write_text(
        '<?xml version="1.0"?><configuration><packageSources><clear />'
        '<add key="nuget.org" value="https://api.nuget.org/v3/index.json" />'
        '<add key="internal" value="https://pkgs.dev.azure.com/fabrikam/_packaging/feed/nuget/v3/index.json" />'
        '</packageSources><packageSourceMapping>'
        '<packageSource key="nuget.org"><package pattern="*" /></packageSource>'
        '<packageSource key="internal"><package pattern="Fabrikam.*" /></packageSource>'
        '</packageSourceMapping></configuration>', encoding="utf-8")
    assert _sent([proj], tmp_path, tmp_path) == {"newtonsoft.json", "contoso.core"}


def test_nuget_config_without_mapping(tmp_path):
    proj = _nuget_project(tmp_path / "src", "Newtonsoft.Json", "Fabrikam.Billing", "Contoso.Core", "Microsoft.Extensions.Http")
    (tmp_path / "nuget.config").write_text(
        '<configuration><packageSources>'
        '<add key="Fabrikam-Feed" value="https://pkgs.dev.azure.com/fabrikam/_packaging/f/nuget/v3/index.json" />'
        '</packageSources></configuration>', encoding="utf-8")
    # feed name / org -> Fabrikam.*, scanned project Contoso.App -> Contoso.*; Microsoft.* is never derived
    assert _sent([proj], tmp_path, tmp_path) == {"newtonsoft.json", "microsoft.extensions.http"}
    (tmp_path / "nuget.config").write_text(
        '<configuration><packageSources><add key="nuget.org" value="https://api.nuget.org/v3/index.json" />'
        '</packageSources></configuration>', encoding="utf-8")
    rules = settings.nuget_rules(tmp_path / "src", tmp_path)
    assert not rules.has_private


def test_pnpm_private_resolutions(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text(
        "lockfileVersion: '9.0'\n\npackages:\n\n"
        "  lodash@4.17.15:\n    resolution: {integrity: sha512-x, tarball: https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz}\n\n"
        "  '@acme/ui@1.0.0':\n    resolution: {integrity: sha512-x, tarball: https://npm.acme.example/ui-1.0.0.tgz}\n\n"
        "  acme-git@1.0.0:\n    resolution: {commit: abc123, repo: https://git.acme.example/x.git, type: git}\n\n"
        "  acme-dir@1.0.0:\n    resolution: {directory: ../acme-dir, type: directory}\n\n"
        "  acme-block@1.0.0:\n    resolution:\n      integrity: sha512-x\n      tarball: https://npm.acme.example/b.tgz\n"
        "    engines: {node: '>=8'}\n\n"
        "  axios@0.21.0:\n    resolution: {integrity: sha512-x}\n", encoding="utf-8")
    res = manifests.parse_pnpm_lock(tmp_path / "pnpm-lock.yaml")
    assert {p.name for p in res.packages} == {"lodash", "axios"}
    assert {n for _e, n in res.private} == {"@acme/ui", "acme-git", "acme-dir", "acme-block"}
    log = []
    _, stats = deps.scan([tmp_path / "pnpm-lock.yaml"], transport=fake_transport(DB, log), cache_root=tmp_path / "c",
                         stop=tmp_path)
    sent = {q["package"]["name"] for _m, _u, b in log if b for q in b.get("queries", [])}
    assert sent == {"lodash", "axios"}
    assert any("4 package(s) from a private source" in n for n in stats["notes"])


def test_nuget_keys_are_case_insensitive(tmp_path):
    proj = _nuget_project(tmp_path / "src", "Newtonsoft.Json", "Fabrikam.Billing")
    (tmp_path / "nuget.config").write_text(
        '<configuration><packageSources>'
        '<add key="Internal" value="https://nuget.fabrikam.example/v3/index.json" />'
        '<add key="nuget.org" value="https://api.nuget.org/v3/index.json" />'
        '</packageSources><packageSourceMapping>'
        '<packageSource key="internal"><package pattern="Fabrikam.*" /></packageSource>'
        '<packageSource key="NuGet.org"><package pattern="*" /></packageSource>'
        '</packageSourceMapping></configuration>', encoding="utf-8")
    assert _sent([proj], tmp_path, tmp_path) == {"newtonsoft.json"}


def test_requirements_index_in_included_file(tmp_path):
    (tmp_path / "requirements-base.txt").write_text("--index-url https://pypi.acme.example/simple\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("-r requirements-base.txt\nacme-internal==1.0\n", encoding="utf-8")
    res = manifests.parse_requirements(tmp_path / "requirements.txt")
    assert not res.packages and ("PyPI", "acme-internal") in res.private


@needs_git
def test_build_copy_in_nested_repo_is_scanned(monkeypatch, capsys, tmp_path):
    outer = _init(tmp_path / "outer")
    inner = _init(outer / "vendor_src" / "lib")
    (inner / ".gitignore").write_text("bin_*/\n", encoding="utf-8")
    (inner / "bin_old").mkdir()
    (inner / "bin_old" / "a.php").write_text(VULN_PHP, encoding="utf-8")
    report, _ = _scan_json(monkeypatch, capsys, outer)
    assert _files(report) == {"bin_old"} and report["skipped_dirs"] == []  # git not consulted there: scanned
