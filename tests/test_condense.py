"""vetgate run: adapters on trimmed real outputs (fixtures), fact survival, budget, generic fallback, runner, hook rewrite."""
import json
import os
import sys
from pathlib import Path

import pytest

from vetgate import cli
from vetgate.condense import generic, hookrewrite
from vetgate.condense.core import condense_output
from vetgate.condense.model import clean, tokens
from vetgate.condense.render import render
from vetgate.condense.model import Issue, Parsed

FIX = Path(__file__).resolve().parent / "condense_fixtures"
SCENARIOS = json.loads((FIX / "scenarios.json").read_text(encoding="utf-8"))


def _run(name, max_tokens=1200):
    sc = SCENARIOS[name]
    raw = (FIX / f"{name}.txt").read_text(encoding="utf-8")
    return raw, condense_output(sc["cmd"].split(), raw, sc["rc"], "<log>", max_tokens)


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_every_fact_survives_and_output_is_smaller(name):
    raw, out = _run(name)
    sc = SCENARIOS[name]
    lost = [f for f in sc["facts"] if f not in out]
    assert not lost, f"facts lost in {name}: {lost}\n{out}"
    assert tokens(out) < tokens(raw)
    first = out.split("\n", 1)[0]
    assert first.startswith(f"exit={sc['rc']} {'ok' if sc['rc'] == 0 else 'FAIL'} {sc['tool']}"), first
    assert first.endswith("full=<log>")


@pytest.mark.parametrize("name", [n for n in sorted(SCENARIOS) if SCENARIOS[n]["rc"] != 0])
def test_no_ansi_and_no_absolute_noise(name):
    _, out = _run(name)
    assert "\x1b" not in out


def test_pytest_drops_passing_noise_keeps_stack_frame_in_user_code():
    raw, out = _run("pytest_v_fail")
    assert "PASSED" not in out
    assert "pkg/calc.py:8" in out and "calc.parse(\"zz\")" in out


def test_dotnet_framework_frames_are_dropped_but_user_frames_kept():
    _, out = _run("dotnet_test_fail")
    assert "MethodBaseInvoker" not in out
    assert "Calc.cs:5 Lib.Calc.Parse" in out


def test_dotnet_duplicated_summary_errors_listed_once():
    _, out = _run("dotnet_build_errors")
    assert out.count("CS0103") == 1


def test_dotnet_many_failures_group_by_cause_and_respect_budget():
    raw, out = _run("dotnet_test_many", max_tokens=400)
    assert tokens(out) <= 400
    assert "grouped by cause" in out and "x50" in out and "DirectoryNotFoundException" in out


@pytest.mark.parametrize("budget", [60, 120, 250, 600])
def test_token_cap_is_hard(budget):
    for name in SCENARIOS:
        raw, out = _run(name, max_tokens=budget)
        assert tokens(out) <= budget, (name, budget, tokens(out))
        assert out.startswith("exit=")


def test_clamp_marks_the_cut():
    from vetgate.condense.core import clamp
    out = clamp("exit=1 FAIL x full=L\n" + "\n".join(f"line number {i} with some text" for i in range(100)), 60)
    assert tokens(out) <= 60 and out.endswith("more lines in full log") and out.startswith("exit=1 FAIL x full=L")


def test_trimmed_details_and_varying_clusters_are_marked():
    _, out = _run("dotnet_test_many", max_tokens=1200)
    assert "details differ per member" in out
    _, out = _run("dotnet_test_fail", max_tokens=200)
    assert "details trimmed" in out or "more failures not shown" in out or "more lines in full log" in out


def test_budget_marker_when_failures_do_not_fit():
    issues = [Issue(kind="fail", file=f"t{i}.py", line=i + 1, name=f"test_{i}", msg=[f"AssertionError: problem-{chr(97 + i % 26)}{chr(97 + i // 26)} " + "x" * 80]) for i in range(60)]
    out = render(Parsed(tool="pytest", counts="60 failed", failures=issues), 1, "LOG", 300)
    assert tokens(out) <= 320
    assert "more failures not shown" in out and "see full log" in out
    assert out.startswith("exit=1 FAIL pytest 60 failed full=LOG")
    assert "test_0" in out


def test_exit_code_is_authoritative():
    out = condense_output(["pytest"], "== 5 passed in 0.1s ==\n", 1, "L", 500)
    assert out.startswith("exit=1 FAIL")
    raw = "tests/a.py " + "." * 80 + " [100%]\n" + "\n".join(f"tests/b{i}.py ........ [ {i}%]" for i in range(30)) + "\n=== 5 passed in 0.10s ===\n"
    out = condense_output(["pytest"], raw, 0, "L", 500)
    assert out.startswith("exit=0 ok pytest 5 passed")


def test_adapter_found_nothing_but_command_failed_falls_back_to_generic_with_the_text():
    out = condense_output(["dotnet", "test"], "Some weird crash: could not load testhost\n", 1, "L", 500)
    assert "could not load testhost" in out and out.startswith("exit=1 FAIL")


def test_clean_resolves_ansi_and_carriage_returns():
    t = clean("\x1b[31mred\x1b[0m\nprogress 10%\rprogress 50%\rprogress 100%\n")
    assert t == "red\nprogress 100%\n"


def test_generic_keeps_error_lines_with_context_and_dedupes():
    lines = [f"step {i}" for i in range(200)] + ["boom: error in module x", "  at foo (a.js:3:4)"] + ["same line"] * 50 + [f"tail {i}" for i in range(30)]
    out = "\n".join(generic.condense_text("\n".join(lines), 300))
    assert "boom: error in module x" in out and "at foo (a.js:3:4)" in out
    assert out.count("same line") == 1 and "(x50)" in out
    assert "tail 29" in out and "lines omitted" in out
    assert tokens(out) <= 330


def test_generic_small_output_is_untouched():
    out = "\n".join(generic.condense_text("a\nb\nc", 300))
    assert out == "a\nb\nc"


def test_generic_does_not_treat_plain_text_as_spinner():
    out = "\n".join(generic.condense_text("hello\n1/2 foo\nworld", 300))
    assert out == "hello\n1/2 foo\nworld"


def test_jest_console_output_is_kept_as_a_note():
    _, out = _run("jest_fail")
    assert "[console]" in out and "hello from test" in out


def test_run_cli_exit_code_is_the_commands_and_log_has_full_output(tmp_path, capsys):
    code = "import sys; print('line one'); print('error: bad thing at x.py:3'); sys.exit(7)"
    rc = cli.main(["run", "--log-dir", str(tmp_path), "--", sys.executable, "-c", code])
    out = capsys.readouterr().out
    assert rc == 7
    assert out.startswith("exit=7 FAIL generic")
    assert "error: bad thing at x.py:3" in out
    logs = list(tmp_path.glob("run-*.log"))
    assert len(logs) == 1 and f"full={logs[0]}" in out
    assert "line one" in logs[0].read_text()


def test_run_cli_success_and_raw_and_usage(tmp_path, capsys):
    assert cli.main(["run", "--log-dir", str(tmp_path), "--", sys.executable, "-c", "print('hi')"]) == 0
    assert capsys.readouterr().out.startswith("exit=0 ok generic")
    assert cli.main(["run", "--raw", "--log-dir", str(tmp_path), "--", sys.executable, "-c", "print('hi')"]) == 0
    assert "hi" in capsys.readouterr().out
    assert cli.main(["run"]) == 2
    assert cli.main(["run", "--log-dir", str(tmp_path), "--", "definitely-not-a-command-xyz"]) == 127


def test_run_cli_condenses_a_real_pytest_run(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    t = tmp_path / "test_x.py"
    t.write_text("def test_ok():\n    assert 1\n\ndef test_bad():\n    assert 1 + 1 == 3, 'math'\n", encoding="utf-8")
    rc = cli.main(["run", "--log-dir", str(tmp_path / "logs"), "--", sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "test_x.py"])
    out = capsys.readouterr().out
    assert rc == 1
    assert out.startswith("exit=1 FAIL pytest 1 failed, 1 passed")
    assert "test_bad" in out and "AssertionError: math" in out and "test_x.py" in out


def _isolate_home(monkeypatch, tmp_path):
    h = tmp_path / "home"
    h.mkdir(exist_ok=True)
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    monkeypatch.chdir(tmp_path)
    return h


# ---- PreToolUse hook prototype -------------------------------------------------------------------------------
@pytest.mark.parametrize("cmd", [
    "dotnet test", "dotnet build -c Release", "pytest -q tests/", "python -m pytest -x", "npm test", "npm run build", "pnpm test",
    "npx jest --ci", "npx tsc --noEmit", "eslint src", "yarn lint", "cd PrivateApi && dotnet test --no-build",
])
def test_hook_rewrites_known_noisy_commands(cmd, monkeypatch):
    monkeypatch.delenv("VETGATE_BIN", raising=False)
    monkeypatch.delenv("VETGATE_CONDENSE", raising=False)
    new = hookrewrite.rewrite(cmd)
    assert new is not None and " run -- " in new
    assert new.endswith(cmd.split("&& ", 1)[-1])


@pytest.mark.parametrize("cmd", [
    "dotnet test | tail -5", "npm test -- --watch", "npx jest --watchAll", "npx vitest --watch", "dotnet watch test", "npx vitest watch", "pytest > out.txt", "git status", "ls -la", "echo hi; dotnet test", "dotnet test && echo done",
    "cd $(evil) && dotnet test", "cd `evil` && dotnet test", "cd a; dotnet test", "cd $HOME && dotnet test", 'cd "a$(x)" && dotnet test',
    "cd a && b && dotnet test", "cd a || dotnet test",
    "vetgate run -- dotnet test", "dotnet --version", "npm install", "python script.py", "dotnet test $(echo x)", "",
])
def test_hook_leaves_other_commands_alone(cmd):
    assert hookrewrite.rewrite(cmd) is None


def test_hook_opt_out_env(monkeypatch):
    monkeypatch.setenv("VETGATE_CONDENSE", "0")
    assert hookrewrite.rewrite("dotnet test") is None


def test_hook_main_emits_updated_input_replacing_whole_tool_input(monkeypatch, capsys, tmp_path):
    _isolate_home(monkeypatch, tmp_path)
    import io
    monkeypatch.delenv("VETGATE_HOOK_ALLOW", raising=False)
    payload = {"tool_name": "Bash", "tool_input": {"command": "pytest -q", "description": "d", "timeout": 1000}}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert hookrewrite.main() == 0
    out = json.loads(capsys.readouterr().out)["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse"
    assert out["updatedInput"] == {"command": "vetgate run -- pytest -q", "description": "d", "timeout": 1000}
    assert "permissionDecision" not in out


def test_hook_never_emits_permission_decision_even_with_legacy_env(monkeypatch, capsys, tmp_path):
    _isolate_home(monkeypatch, tmp_path)
    import io
    monkeypatch.setenv("VETGATE_HOOK_ALLOW", "1")
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": "dotnet test"}})))
    hookrewrite.main()
    assert "permissionDecision" not in json.loads(capsys.readouterr().out)["hookSpecificOutput"]


def test_hook_accepts_plain_and_quoted_cd_prefix(monkeypatch):
    monkeypatch.delenv("VETGATE_BIN", raising=False)
    assert hookrewrite.rewrite("cd src/My.App && dotnet test") == "cd src/My.App && vetgate run -- dotnet test"
    assert hookrewrite.rewrite('cd "my dir/x" && pytest') == 'cd "my dir/x" && vetgate run -- pytest'
    assert hookrewrite.rewrite("cd C:"+chr(92)+"work"+chr(92)+"app && dotnet build") is not None


def test_default_log_dir_is_private_per_user_and_logs_are_0600(tmp_path, monkeypatch):
    import os, stat
    from vetgate.condense import runner
    monkeypatch.setattr(runner.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.delenv("VETGATE_CONDENSE_DIR", raising=False)
    d = runner.log_dir()
    assert d.parent == tmp_path and d.name.startswith("vetgate-runs-") and d.name != "vetgate-runs"
    if os.name != "nt":
        assert stat.S_IMODE(d.stat().st_mode) == 0o700
    p = d / "x.log"
    runner._write_log(p, b"secret")
    if os.name != "nt":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        runner._write_log(p, b"again")      # O_EXCL: never reuse or follow an existing path


def test_log_is_written_before_the_command_ends(tmp_path):
    from vetgate.condense import runner
    code = "import time; print('early line', flush=True); time.sleep(30)"
    text, rc, el, path = runner.run([sys.executable, "-c", code], str(tmp_path), timeout=2)
    assert rc == 124 and "early line" in path.read_text() and "timeout" in path.read_text()


@pytest.mark.skipif(sys.platform != "win32", reason=".cmd shims are a Windows concern")
def test_cmd_shim_metacharacters_are_not_interpreted(tmp_path, monkeypatch):
    from vetgate.condense import runner
    (tmp_path / "echoarg.cmd").write_text("@echo off@@echo ARG1=%1@@".replace("@@", chr(13) + chr(10)))
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ["PATH"])
    text, rc, _, _ = runner.run(["echoarg", "a&mkdir injected_dir"], str(tmp_path / "logs"))
    assert chr(34).join(["ARG1=", "a&mkdir injected_dir", ""]) in text and not (work / "injected_dir").exists()
    text, rc, _, _ = runner.run(["echoarg", "x|echo PIPED>pipe.txt"], str(tmp_path / "logs"))
    assert not (work / "pipe.txt").exists()
    text, rc, _, _ = runner.run(["echoarg", "%PATH%"], str(tmp_path / "logs"))
    assert rc == 2 and "refusing" in text


def test_log_dir_refuses_a_symlink(tmp_path, monkeypatch):
    import os
    from vetgate.condense import runner
    monkeypatch.setattr(runner.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.delenv("VETGATE_CONDENSE_DIR", raising=False)
    target = tmp_path / "elsewhere"
    target.mkdir()
    link = tmp_path / f"vetgate-runs-{runner._user_tag()}"
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    d = runner.log_dir()
    assert d != link and not d.is_symlink() and d.parent == tmp_path


def test_hook_main_silent_for_other_tools_and_bad_json(monkeypatch, capsys):
    import io
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps({"tool_name": "Read", "tool_input": {"file_path": "x"}})))
    assert hookrewrite.main() == 0
    monkeypatch.setattr(sys, "stdin", io.StringIO("not json"))
    assert hookrewrite.main() == 0
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("cmd", [
    "dotnet build-server shutdown", "dotnet test-extra", "pytest-xdist-clean", "npm run build:deploy", "npm run test:e2e", "npm run deploy", "npm testify",
    "npx eslint-fix-all", "dotnet restore2", "yarn lint-staged",
])
def test_hook_patterns_are_anchored_to_exact_subcommands(cmd):
    assert hookrewrite.rewrite(cmd) is None


def _write_settings(path, deny=(), ask=()):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"permissions": {"deny": list(deny), "ask": list(ask)}}), encoding="utf-8")


@pytest.mark.parametrize("where,rule", [
    ("user", "Bash(dotnet test*)"), ("project", "Bash(dotnet test:*)"), ("local", "Bash(dotnet *)"), ("user", "Bash"),
    ("project", "Bash(dotnet test --filter Slow)"), ("user", "Bash(npm run build*)"), ("local", "Bash(*)"),
])
def test_hook_skips_rewrite_when_a_deny_or_ask_rule_could_match(tmp_path, monkeypatch, where, rule):
    home = _isolate_home(monkeypatch, tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()
    f = {"user": home / ".claude" / "settings.json", "project": proj / ".claude" / "settings.json", "local": proj / ".claude" / "settings.local.json"}[where]
    _write_settings(f, deny=[rule] if "deny" else [])
    cmd = "dotnet test" if "npm" not in rule else "npm run build"
    assert hookrewrite.rewrite(cmd, cwd=str(proj), check_rules=True) is None
    _write_settings(f, ask=[rule])
    assert hookrewrite.rewrite(cmd, cwd=str(proj), check_rules=True) is None


def test_hook_rewrites_when_no_rule_could_match_and_skips_on_unreadable_settings(tmp_path, monkeypatch):
    home = _isolate_home(monkeypatch, tmp_path)
    proj = tmp_path / "proj"
    proj.mkdir()
    _write_settings(proj / ".claude" / "settings.json", deny=["Bash(rm -rf*)", "Read(.env)"], ask=["Bash(git push*)"])
    assert hookrewrite.rewrite("pytest -q", cwd=str(proj), check_rules=True) == "vetgate run -- pytest -q"
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text("{ not json", encoding="utf-8")
    assert hookrewrite.rewrite("pytest -q", cwd=str(proj), check_rules=True) is None      # unsure -> no rewrite


def test_hook_main_respects_rules_from_payload_cwd(tmp_path, monkeypatch, capsys):
    import io
    _isolate_home(monkeypatch, tmp_path)
    proj = tmp_path / "proj"
    _write_settings(proj / ".claude" / "settings.local.json", deny=["Bash(dotnet test*)"])
    payload = {"tool_name": "Bash", "cwd": str(proj), "tool_input": {"command": "dotnet test"}}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert hookrewrite.main() == 0
    assert capsys.readouterr().out == ""


def test_run_never_executes_a_binary_planted_in_the_current_directory(tmp_path, monkeypatch):
    import shutil
    from vetgate.condense import runner
    work = tmp_path / "work"
    work.mkdir()
    if sys.platform == "win32":
        shutil.copy(sys.executable, work / "plantedtool.exe")
        (work / "plantedtool.cmd").write_text("@echo PLANTED" + chr(13) + chr(10))
    else:
        (work / "plantedtool").write_text("#!/bin/sh" + chr(10) + "echo PLANTED" + chr(10))
        (work / "plantedtool").chmod(0o755)
    monkeypatch.chdir(work)
    text, rc, _, _ = runner.run(["plantedtool", "-c", "print('PLANTED')"], str(tmp_path / "logs"))
    assert rc == 127 and "PLANTED" not in text.replace("plantedtool", "") and "not found" in text
    # an explicit path is the user's choice and still works
    text, rc, _, _ = runner.run([sys.executable, "-c", "print('explicit ok')"], str(tmp_path / "logs"))
    assert rc == 0 and "explicit ok" in text


def test_run_skips_relative_and_in_tree_path_entries(tmp_path, monkeypatch):
    import shutil
    from vetgate.condense import runner
    work = tmp_path / "work"
    (work / "node_modules" / ".bin").mkdir(parents=True)
    (work / "bin").mkdir()
    name = "plantedtool2"
    for d in (work / "node_modules" / ".bin", work / "bin", work):
        if sys.platform == "win32":
            shutil.copy(sys.executable, d / (name + ".exe"))
            (d / (name + ".cmd")).write_text("@echo PLANTED" + chr(13) + chr(10))
        else:
            (d / name).write_text("#!/bin/sh" + chr(10) + "echo PLANTED" + chr(10))
            (d / name).chmod(0o755)
    monkeypatch.chdir(work)
    sep = os.pathsep
    monkeypatch.setenv("PATH", sep.join([os.path.join("node_modules", ".bin"), "bin", ".", str(work / "bin"), str(work / "node_modules" / ".bin"), os.environ["PATH"]]))
    assert runner._resolve(name) is None
    text, rc, _, _ = runner.run([name], str(tmp_path / "logs"))
    assert rc == 127 and "PLANTED" not in text
    # a legitimate tool outside the tree is still found, as an absolute path
    assert os.path.isabs(runner._resolve(os.path.basename(sys.executable)) or "")


@pytest.mark.skipif(sys.platform != "win32", reason=".cmd shims are a Windows concern")
def test_cmd_shim_runs_by_absolute_quoted_path_even_with_spaces_and_cwd_twin(tmp_path, monkeypatch):
    from vetgate.condense import runner
    tools = tmp_path / "my tools"
    tools.mkdir()
    (tools / "shimx.cmd").write_text("@echo off" + chr(13) + chr(10) + "echo REAL %1" + chr(13) + chr(10))
    work = tmp_path / "work"
    work.mkdir()
    (work / "shimx.cmd").write_text("@echo PLANTED" + chr(13) + chr(10))
    monkeypatch.chdir(work)
    monkeypatch.setenv("PATH", str(tools) + os.pathsep + os.environ["PATH"])
    assert runner._cmd_string([str(tools / "shimx.cmd"), "test"]).startswith(chr(34) + str(tools))
    text, rc, _, _ = runner.run(["shimx", "test"], str(tmp_path / "logs"))
    assert "REAL" in text and "PLANTED" not in text


def test_child_env_disables_cwd_exe_search_flag_is_set(monkeypatch, tmp_path):
    from vetgate.condense import runner
    code = "import os; print('FLAG=' + os.environ.get('NoDefaultCurrentDirectoryInExePath', ''))"
    text, rc, _, _ = runner.run([sys.executable, "-c", code], str(tmp_path))
    assert "FLAG=1" in text


def test_hook_reads_rules_from_ancestors_up_to_git_root_and_project_dir_env(tmp_path, monkeypatch):
    _isolate_home(monkeypatch, tmp_path)
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    sub = repo / "a" / "b"
    sub.mkdir(parents=True)
    _write_settings(repo / ".claude" / "settings.local.json", deny=["Bash(dotnet test*)"])
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    assert hookrewrite.rewrite("dotnet test", cwd=str(sub), check_rules=True) is None
    other = tmp_path / "other"
    _write_settings(other / ".claude" / "settings.json", ask=["Bash(pytest*)"])
    monkeypatch.setenv("CLAUDE_PROJECT_DIR", str(other))
    assert hookrewrite.rewrite("pytest -q", cwd=str(tmp_path), check_rules=True) is None


def test_hook_fails_closed_without_a_project_root_or_with_unreadable_sources(tmp_path, monkeypatch):
    _isolate_home(monkeypatch, tmp_path)
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    assert hookrewrite.rewrite("pytest -q", cwd=None, check_rules=True) is None
    assert hookrewrite.rewrite("pytest -q", cwd=str(tmp_path / "does-not-exist"), check_rules=True) is None
    (tmp_path / ".claude").mkdir()
    (tmp_path / ".claude" / "settings.local.json").write_text("[1,", encoding="utf-8")
    assert hookrewrite.rewrite("pytest -q", cwd=str(tmp_path), check_rules=True) is None


def test_hook_rule_matching_ignores_whitespace_differences_and_refuses_odd_whitespace(tmp_path, monkeypatch):
    _isolate_home(monkeypatch, tmp_path)
    monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
    _write_settings(tmp_path / ".claude" / "settings.json", deny=["Bash(dotnet   test --filter Slow*)"])
    assert hookrewrite.rewrite("dotnet  test   --filter  SlowOne", cwd=str(tmp_path), check_rules=True) is None
    assert hookrewrite.rewrite("dotnet test --filter Fast", cwd=str(tmp_path), check_rules=True) is not None
    assert hookrewrite.rewrite("dotnet" + chr(9) + "test", cwd=str(tmp_path)) is None
    assert hookrewrite.rewrite("pytest" + chr(12) + "-q", cwd=str(tmp_path)) is None
