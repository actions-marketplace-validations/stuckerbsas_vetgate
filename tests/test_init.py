import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from vetgate import init as I

CS = "namespace App;\npublic static class Util {\n    public static string Slug(string s) { return s.Trim().ToLowerInvariant().Replace(' ', '-'); }\n}\n"


def git_repo(p: Path) -> Path:
    subprocess.run(["git", "init", "-q", str(p)], check=True)
    (p / "src").mkdir()
    (p / "src" / "Util.cs").write_text(CS, encoding="utf-8")
    return p


def run(root, tmp_path, *extra):
    user = tmp_path / "user-settings.json"
    return I.main([str(root), "--user-settings", str(user), *extra])


def snapshot(root: Path) -> dict:
    files = [root / ".claude" / "settings.json", root / ".claude" / "settings.local.json", root / ".mcp.json",
             root / ".claude" / "skills" / "vetgate" / "SKILL.md", root / ".git" / "info" / "exclude",
             *[root / ".git" / "hooks" / n for n in ("post-commit", "post-merge", "post-checkout", "post-rewrite")]]
    return {str(f): f.read_bytes() for f in files if f.is_file()}


def test_installs_everything_and_rerun_changes_nothing(tmp_path, capsys):
    root = git_repo(tmp_path / "repo")
    assert run(root, tmp_path) == 0
    s = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))
    post = [h["command"] for g in s["hooks"]["PostToolUse"] for h in g["hooks"]]
    pre = [h["command"] for g in s["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert any("post_edit_gate" in c or "vetgate.hook" in c for c in post)
    assert any("dupes_pre_edit" in c or "vetgate.dupes_hook" in c for c in pre)
    bash = {ev: [(g["matcher"], h["command"]) for g in s["hooks"][ev] for h in g["hooks"] if "bash_gate" in h["command"] or "bash_hook" in h["command"]]
            for ev in ("PreToolUse", "PostToolUse", "PostToolUseFailure")}
    assert [m for m, _ in bash["PreToolUse"]] == ["Bash"] and bash["PreToolUse"][0][1].endswith(" pre")
    assert [m for m, _ in bash["PostToolUse"]] == ["Bash"] and bash["PostToolUse"][0][1].endswith(" post")
    assert [m for m, _ in bash["PostToolUseFailure"]] == ["Bash"] and bash["PostToolUseFailure"][0][1].endswith(" post")
    assert Path(sys.executable).as_posix() in post[0]                       # the interpreter that has the grammars, never bare python
    m = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]["vetgate"]
    assert m["args"][-2:] == ["graph", "mcp"] and "--root" not in m["args"]
    assert "-m" not in m["args"] or m["args"][0] in ("-P", "-I")                # never the repo folder first on sys.path
    skill = (root / ".claude" / "skills" / "vetgate" / "SKILL.md").read_text(encoding="utf-8")
    assert skill.startswith("---\nname: vetgate\n") and "{VG}" not in skill and "{GRAPH}" not in skill and "callers X" in skill
    assert (root / ".vetgate" / "graph.db").is_file() and (root / ".vetgate" / "dupes.db").is_file()
    assert ".vetgate/" in (root / ".git" / "info" / "exclude").read_text(encoding="utf-8")
    assert "vetgate-graph" in (root / ".git" / "hooks" / "post-commit").read_text(encoding="utf-8")
    assert not (root / "CLAUDE.md").exists()
    before = snapshot(root)
    capsys.readouterr()
    assert run(root, tmp_path) == 0
    assert snapshot(root) == before
    out = capsys.readouterr().out
    assert "already in project settings" in out and "mcp: already" in out and "skill: up to date" in out


def test_foreign_entries_survive_and_existing_vetgate_hook_is_not_duplicated(tmp_path):
    root = git_repo(tmp_path / "repo")
    (root / ".claude").mkdir()
    (root / ".claude" / "settings.json").write_text(json.dumps({
        "permissions": {"allow": ["Bash(npm *)"]},
        "hooks": {"PreToolUse": [
            {"matcher": "Read|Glob", "hooks": [{"type": "command", "command": "graphify hook-guard read"}]},
            {"matcher": "Write|Edit|MultiEdit", "hooks": [{"type": "command", "command": "C:/other/venv/python.exe C:/x/vetgate/hooks/dupes_pre_edit.py"}]}]}}),
        encoding="utf-8")
    (root / ".mcp.json").write_text(json.dumps({"mcpServers": {"other": {"command": "node", "args": ["srv.js"]}}}), encoding="utf-8")
    user = tmp_path / "user-settings.json"
    user.write_text(json.dumps({"hooks": {"PostToolUse": [{"matcher": "Edit|Write", "hooks": [
        {"type": "command", "command": "py C:/Users/x/vetgate/hooks/post_edit_gate.py"}]}]}}), encoding="utf-8")
    assert I.main([str(root), "--user-settings", str(user), "--no-index"]) == 0
    s = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert s["permissions"] == {"allow": ["Bash(npm *)"]}
    cmds = [h["command"] for ev in s["hooks"].values() for g in ev for h in g["hooks"]]
    assert "graphify hook-guard read" in cmds
    assert sum("dupes" in c for c in cmds) == 1                                  # the existing one, other path: not added again
    assert not any("post_edit_gate" in h["command"] or "vetgate.hook" in h["command"]   # the gate already runs from user settings
               for g in s["hooks"].get("PostToolUse", []) for h in g["hooks"])
    servers = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]
    assert set(servers) == {"other", "vetgate"}


def test_unparseable_settings_left_untouched(tmp_path, capsys):
    root = git_repo(tmp_path / "repo")
    (root / ".claude").mkdir()
    bad = '{"hooks": {,}'
    (root / ".claude" / "settings.json").write_text(bad, encoding="utf-8")
    assert run(root, tmp_path, "--no-index") == 0
    assert (root / ".claude" / "settings.json").read_text(encoding="utf-8") == bad
    assert "does not parse" in capsys.readouterr().out


def test_local_flag_dry_run_and_non_git_folder(tmp_path, capsys):
    root = tmp_path / "plain"
    (root / "src").mkdir(parents=True)
    (root / "src" / "Util.cs").write_text(CS, encoding="utf-8")
    assert run(root, tmp_path, "--dry-run") == 0
    assert not (root / ".claude").exists() and not (root / ".mcp.json").exists() and not (root / ".vetgate").exists()
    assert run(root, tmp_path, "--local") == 0
    assert (root / ".claude" / "settings.local.json").is_file() and not (root / ".claude" / "settings.json").exists()
    assert "not a git repo" in capsys.readouterr().out


def test_quoted_repo_commands_cannot_inject_terminal_escapes(tmp_path):
    it = I.Init(tmp_path, tmp_path / "u.json")
    it.say("already: \x1b]0;pwned\x07 dupes_pre_edit")
    assert "\x1b" not in it.lines[0] and "\\x1b" in it.lines[0]


def test_hand_written_skill_is_kept(tmp_path):
    root = git_repo(tmp_path / "repo")
    p = root / ".claude" / "skills" / "vetgate" / "SKILL.md"
    p.parent.mkdir(parents=True)
    p.write_text("mine", encoding="utf-8")
    assert run(root, tmp_path, "--no-index") == 0
    assert p.read_text(encoding="utf-8") == "mine"


@pytest.mark.skipif(I.checkout() is None, reason="checkout launcher only")
def test_written_commands_actually_run(tmp_path):
    root = git_repo(tmp_path / "repo")
    assert run(root, tmp_path) == 0
    # MCP server as Claude Code would start it: from the project folder, with the entry's command/args/env
    m = json.loads((root / ".mcp.json").read_text(encoding="utf-8"))["mcpServers"]["vetgate"]
    (root / "vetgate").mkdir()
    (root / "vetgate" / "__init__.py").write_text("raise SystemExit('repo package ran')\n", encoding="utf-8")   # must not shadow the real one
    env = {**os.environ, **m.get("env", {})}
    req = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
    p = subprocess.run([m["command"], *m["args"]], input=req + "\n", capture_output=True, text=True, cwd=root, env=env, timeout=60)
    assert '"result"' in p.stdout and '"id": 1' in p.stdout.replace('"id":1', '"id": 1')
    # the CLI line the skill tells the agent to use
    vg = I.cli_cmd()
    q = subprocess.run(f'{vg} graph where Slug --root "{root}"', shell=True, capture_output=True, text=True, timeout=60)
    assert "Slug" in q.stdout, q.stderr
    # the Bash hooks as Claude Code runs them: a file written by a shell command between pre and post is reported
    s = json.loads((root / ".claude" / "settings.json").read_text(encoding="utf-8"))["hooks"]
    pre = next(h["command"] for g in s["PreToolUse"] if g["matcher"] == "Bash" for h in g["hooks"])
    post = next(h["command"] for g in s["PostToolUse"] if g["matcher"] == "Bash" for h in g["hooks"])
    env = {**os.environ, "VETGATE_HOME": str(tmp_path / "vh"), "VETGATE_NO_LOG": "1"}
    pay = json.dumps({"session_id": "s", "tool_use_id": "b1", "tool_name": "Bash", "cwd": str(root),
                      "hook_event_name": "PostToolUse", "tool_input": {"command": "x"}})
    r = subprocess.run(pre, shell=True, input=pay, capture_output=True, text=True, cwd=root, env=env, timeout=60)
    assert r.returncode == 0 and r.stdout == "", r.stderr
    (root / "src" / "run.js").write_text("const { exec } = require('child_process');\nmodule.exports = (req, res) => "
                                         "exec('ls ' + req.query.dir, (e, o) => res.send(o));\n", encoding="utf-8")
    r = subprocess.run(post, shell=True, input=pay, capture_output=True, text=True, cwd=root, env=env, timeout=60)
    assert "run.js: FAIL" in r.stdout, r.stdout + r.stderr
