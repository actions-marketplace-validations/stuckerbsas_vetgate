"""Pre-commit gate: package entry point (vetgate-pre-commit), legacy hooks/pre_commit.py wrapper, hook manifest."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VULN = 'using Microsoft.AspNetCore.Mvc;\nclass C : Controller {\n  [HttpGet] public IActionResult Run([FromQuery] string tool) {\n' \
       '    System.Diagnostics.Process.Start(tool); return Ok(); } }\n'

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")


def _repo(tmp_path: Path, content: str) -> Path:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True, env=env)
    (tmp_path / "Tools.cs").write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(tmp_path), "add", "Tools.cs"], check=True, env=env)
    return tmp_path


def _run(args: list[str], cwd: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONPATH": str(ROOT), "VETGATE_NO_LOG": "1"}
    return subprocess.run([sys.executable, *args], cwd=cwd, capture_output=True, text=True, env=env, timeout=120)


@pytest.mark.parametrize("entry", [["-m", "vetgate.pre_commit"], [str(ROOT / "hooks" / "pre_commit.py")]])
def test_blocks_medium_on_staged_files(tmp_path, entry):
    repo = _repo(tmp_path, VULN)
    res = _run(entry, repo)
    assert res.returncode == 1, res.stderr
    assert "CMD_INJ" in res.stdout and "commit blocked" in res.stderr


def test_clean_staged_file_passes(tmp_path):
    repo = _repo(tmp_path, "class C { int Add(int a, int b) => a + b; }\n")
    assert _run(["-m", "vetgate.pre_commit"], repo).returncode == 0


def test_console_script_and_hook_manifest():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'vetgate-pre-commit = "vetgate.pre_commit:main"' in pyproject
    manifest = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert "entry: vetgate-pre-commit" in manifest and "language: python" in manifest
    assert "pass_filenames: false" in manifest


def test_network_is_forced_off(tmp_path, monkeypatch):
    monkeypatch.setenv("VETGATE_NO_NETWORK", "0")  # restored by monkeypatch after the test
    monkeypatch.chdir(_repo(tmp_path, "class C { }\n"))
    from vetgate import pre_commit
    pre_commit.main()
    assert os.environ.get("VETGATE_NO_NETWORK") == "1"
