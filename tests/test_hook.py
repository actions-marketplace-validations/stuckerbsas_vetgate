"""PostToolUse hook output: gate status, grouping with cause/fix, session dedup of lows, no identifier truncation."""
import io
import json
import sys
from pathlib import Path

import pytest

from vetgate import hook, hookfmt, hookstate

ROOT = Path(__file__).resolve().parents[1]

CONTROLLER = """using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

public class OrdersController : ControllerBase
{
    private readonly AppDb _db;

    [HttpGet("search")]
    public async Task<IActionResult> Search([FromQuery] string search)
    {
        var rows = await _db.Orders.FromSqlRaw($"SELECT * FROM Orders WHERE Name = '{search}'").ToListAsync();
        return Ok(rows);
    }

    [HttpGet("list")]
    public async Task<IActionResult> List()
    {
        var rows = await _db.Orders.ToListAsync();
        return Ok(rows);
    }
}
"""
CLEAN_ASYNC = """public class Fetcher : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        return await http.GetStringAsync("https://example.org/");
    }
}
"""
EXTRA_METHOD = """
    [HttpGet("count")]
    public async Task<IActionResult> Count()
    {
        var n = await _db.Orders.CountAsync();
        return Ok(n);
    }
}
"""


def f(rule, line, severity="high", **kw):
    return {"file": "x.cs", "rule": rule, "line": line, "severity": severity, "source": kw.get("source"),
            "guard": kw.get("guard"), "sink": kw.get("sink"), "reason": kw.get("reason", "")}


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "vghome"
    monkeypatch.setenv("VETGATE_HOME", str(h))
    monkeypatch.setenv("VETGATE_NO_LOG", "1")
    return h


@pytest.fixture
def project(tmp_path):
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    return proj


def run_hook(monkeypatch, capsys, file: Path, cwd: Path, session: str | None = "s-1") -> str:
    payload = {"hook_event_name": "PostToolUse", "tool_name": "Edit", "cwd": str(cwd),
               "tool_input": {"file_path": str(file)}}
    if session:
        payload["session_id"] = session
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert hook.main() == 0
    out = capsys.readouterr().out.strip()
    return json.loads(out)["hookSpecificOutput"]["additionalContext"] if out else ""


# ------------------------------------------------------------------ pure rendering

def test_fail_groups_high_and_medium_with_cause_and_fix():
    blocking = [dict(f("SQL_INJ", n, guard="unparameterized string interpolation"), module="csharp-security")
                for n in (174, 40, 49)]
    blocking += [f("OPEN_REDIRECT", 12, "medium", guard="redirect target not checked against an allow-list",
                   reason="An attacker-controlled redirect sends users to a phishing site. "
                          "Redirect only to relative paths or allow-listed hosts.")]
    text, shown = hookfmt.render("OrdersController.cs", "src/OrdersController.cs", blocking, [])
    lines = text.splitlines()
    assert lines[0] == "vetgate OrdersController.cs: FAIL 3H 1M. Resolve blocking issues now."
    assert lines[1] == "  H SQL_INJ x3 @ L40, L49, L174"
    assert lines[2].startswith("    cause: ") and lines[3].startswith("    fix: pass values as parameters")
    assert lines[4] == "  M OPEN_REDIRECT x1 @ L12"
    assert lines[5] == "    cause: redirect target not checked against an allow-list"
    assert lines[6] == "    fix: redirect only to relative paths or allow-listed hosts"
    assert lines[-1] == "  details: vetgate src/OrdersController.cs --focus all --format text"
    assert shown == []


def test_pass_never_asks_to_fix_and_lists_new_lows():
    lows = [f("ASYNC_NO_TRY_CATCH", n, "low") for n in (14, 30, 45, 60, 75)] + [f("EMPTY_CATCH_BLOCK", 26, "low")]
    text, shown = hookfmt.render("Fetcher.cs", "src/Fetcher.cs", [], lows)
    assert text.splitlines()[0] == "vetgate Fetcher.cs: PASS. No blocking fixes required."
    assert "Resolve" not in text and "Fix medium+" not in text
    assert "low (new, non-blocking): ASYNC_NO_TRY_CATCH x5 @ L14, L30, L45 +2; EMPTY_CATCH_BLOCK x1 @ L26" in text
    assert len(shown) == 6
    assert hookfmt.render("Fetcher.cs", "src/Fetcher.cs", [], []) == ("", [])
    assert hookfmt.render("Fetcher.cs", "src/Fetcher.cs", [], [], announce_pass=True)[0] == \
        "vetgate Fetcher.cs: PASS. No blocking fixes required."


def test_high_only_blocking_header():
    text, _ = hookfmt.render("a.cs", "a.cs", [f("SQL_INJ", 3)], [f("WEAK_CRYPTO", 9, "medium")],
                             blocking_severity="high")
    assert text.startswith("vetgate a.cs: FAIL 1H. Resolve") and "M WEAK_CRYPTO x1 @ L9" in text


def test_no_truncation_of_identifiers_and_overflow_counts():
    long_rule = "VERY_LONG_RULE_IDENTIFIER_THAT_MUST_NEVER_BE_CUT_ANYWHERE"
    path = "src/" + "deeply/nested/" * 8 + "Some Controller With Spaces.cs"
    blocking = [f(f"{long_rule}_{i}", 100 + i, guard="x " * 120, reason="Use " + "word " * 80) for i in range(8)]
    text, _ = hookfmt.render("Some Controller With Spaces.cs", path, blocking, [])
    for i in range(hookfmt.MAX_BLOCKING_GROUPS):
        assert f"{long_rule}_{i} x1 @ L{100 + i}" in text
    assert "+3 more groups" in text
    assert f'details: vetgate "{path}" --focus all --format text' in text
    assert "..." in text and all(len(ln) < 160 for ln in text.splitlines() if "cause:" in ln or "fix:" in ln)
    many = [f("SQL_INJ", n) for n in range(1, 40)]
    text, _ = hookfmt.render("a.cs", "a.cs", many, [])
    assert "L15 +24" in text and "L16" not in text


def test_clip_cuts_only_at_word_boundaries():
    text = "use ProcessStartInfo.ArgumentList.Add(value) per argument with a fixed executable"
    out = hookfmt.clip(text, 40)
    assert out.endswith("...") and text.startswith(out[:-3]) and text[len(out) - 3] == " "
    assert hookfmt.clip("A" * 300, 50) == "A" * 300  # one giant identifier is kept whole


def test_derive_fix_from_reason_shapes():
    d = hookfmt.derive_fix
    assert d("Leftover debug output bypasses log levels. Use ILogger<T> or remove it.") == "use ILogger<T> or remove it"
    assert d("Silently swallowed exceptions hide failures; log, rethrow, or add a comment.") == "log, rethrow, or add a comment"
    assert d("ADD from a URL is not verified. Use ADD --checksum=sha256:... instead.") == "use ADD --checksum=sha256:... instead"
    assert d("Root is bad. Add a non-root user (e.g. `USER app`) after installs.") == "add a non-root user (e.g. `USER app`) after installs"
    assert d("The caller's text runs as code inside the server process.") == ""


def test_every_fixture_rule_gets_a_cause_and_fix():
    from vetgate import languages
    from vetgate.core import finalize
    groups: dict[str, list[dict]] = {}
    for p in sorted((ROOT / "fixtures").rglob("*")):
        lang = languages.for_path(p) if p.is_file() else None
        if lang is None:
            continue
        try:
            src = p.read_bytes()
            raw, _ = lang.analyze(p, src, list(lang.FOCUSES), {})
        except Exception:  # noqa: BLE001  (pack errors are covered by the fixture tests)
            continue
        for x in finalize(p, raw, "low", src):
            groups.setdefault(x["rule"], []).append(x)
    assert groups
    missing = sorted({(x["rule"], x["reason"][:60]) for fs in groups.values() for x in fs
                      if not hookfmt.fix_of(hookfmt.Group(x["rule"], x["severity"], [1], [x]))
                      or not hookfmt.cause_of(hookfmt.Group(x["rule"], x["severity"], [1], [x]))})
    assert not missing, f"add an imperative sentence to the reason or a RULE_FIX entry: {missing}"


def test_fix_follows_the_language_of_the_finding():
    php = f("SQL_INJ", 3, guard="string concatenation into SQL",
            reason="Request data in SQL text changes the query. Use prepared statements with bound parameters (PDO ?/:name).")
    php["language"] = "php"
    text, _ = hookfmt.render("a.php", "a.php", [php], [])
    assert "fix: use prepared statements with bound parameters (PDO ?/:name)" in text and "SqlParameter" not in text
    cs = dict(php, language=None, module="csharp-security")
    assert "SqlParameter" in hookfmt.render("a.cs", "a.cs", [cs], [])[0]


# ------------------------------------------------------------------ hook end to end

def test_hook_fail_then_session_dedup_of_lows(home, project, monkeypatch, capsys):
    src = project / "src" / "OrdersController.cs"
    src.write_text(CONTROLLER, encoding="utf-8")
    first = run_hook(monkeypatch, capsys, src, project)
    assert first.startswith("vetgate OrdersController.cs: FAIL 1H 0M. Resolve blocking issues now.")
    assert "  H SQL_INJ x1 @ L11" in first and "    fix: " in first
    assert "low (new, non-blocking): " in first and "ASYNC_NO_TRY_CATCH x2 @ L8, L15" in first
    assert "details: vetgate src/OrdersController.cs --focus all --format text" in first
    assert str(project) not in first  # relative path only

    second = run_hook(monkeypatch, capsys, src, project)
    assert "H SQL_INJ x1 @ L11" in second  # blocking is never deduplicated
    assert "low (new" not in second

    # shift every line down and add one method: only the new method's lows are new
    src.write_text("// header\n" + CONTROLLER.rstrip().rstrip("}") + EXTRA_METHOD, encoding="utf-8")
    third = run_hook(monkeypatch, capsys, src, project)
    assert "H SQL_INJ x1 @ L12" in third
    assert "ASYNC_NO_TRY_CATCH x1 @ L23" in third and "L9" not in third.split("low (new")[1]

    other = run_hook(monkeypatch, capsys, src, project, session="s-2")
    assert "ASYNC_NO_TRY_CATCH x3" in other  # a new session starts fresh


def test_hook_pass_and_repo_fallback_without_session(home, project, monkeypatch, capsys):
    src = project / "src" / "Fetcher.cs"
    src.write_text(CLEAN_ASYNC, encoding="utf-8")
    first = run_hook(monkeypatch, capsys, src, project, session=None)
    assert first.splitlines()[0] == "vetgate Fetcher.cs: PASS. No blocking fixes required."
    assert "ASYNC_NO_TRY_CATCH x1 @ L3" in first
    second = run_hook(monkeypatch, capsys, src, project, session=None)
    assert second == "vetgate Fetcher.cs: PASS. No blocking fixes required."


def test_hook_pass_after_fix(home, project, monkeypatch, capsys):
    src = project / "src" / "Clean.cs"
    src.write_text(CONTROLLER, encoding="utf-8")
    run_hook(monkeypatch, capsys, src, project)
    src.write_text("public class Clean { public int Add(int a, int b) { return a + b; } }\n", encoding="utf-8")
    assert run_hook(monkeypatch, capsys, src, project) == "vetgate Clean.cs: PASS. No blocking fixes required."
    assert run_hook(monkeypatch, capsys, src, project) == ""  # clean and already confirmed: silent


def test_hook_tolerates_broken_state(tmp_path, project, monkeypatch, capsys):
    monkeypatch.setenv("VETGATE_NO_LOG", "1")
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    monkeypatch.setenv("VETGATE_HOME", str(blocker))  # state dir cannot be created
    src = project / "src" / "OrdersController.cs"
    src.write_text(CONTROLLER, encoding="utf-8")
    out = run_hook(monkeypatch, capsys, src, project)
    assert "FAIL 1H" in out and "low (new" in out

    good = tmp_path / "home2"
    monkeypatch.setenv("VETGATE_HOME", str(good))
    scope = hookstate.scope_id("s-1", project)
    (good / "hook-state").mkdir(parents=True)
    for garbage in ("{not json", "[]", '{"files": {"x": 1}, "created": "?"}', '{"files": []}'):
        (good / "hook-state" / f"{scope}.json").write_text(garbage, encoding="utf-8")
        out = run_hook(monkeypatch, capsys, src, project)
        assert "FAIL 1H" in out


def test_hook_internal_error_prints_nothing(home, project, monkeypatch, capsys):
    src = project / "src" / "OrdersController.cs"
    src.write_text(CONTROLLER, encoding="utf-8")

    def boom(*a, **k):
        raise RuntimeError("bad")
    monkeypatch.setattr(hook, "scan", boom)
    assert run_hook(monkeypatch, capsys, src, project) == ""
    assert capsys.readouterr().err == ""


def test_state_is_small_hashed_and_pruned(home, monkeypatch, tmp_path):
    scope = hookstate.scope_id("../../etc/passwd", tmp_path)
    assert all(c in "0123456789abcdef" for c in scope)
    st = hookstate.load(scope, by_session=True)
    st = hookstate.update(st, "k", ["a", "b", "a"], 2)
    hookstate.save(scope, st)
    assert hookstate.file_entry(hookstate.load(scope, by_session=True), "k") == ({"a", "b"}, 2)
    import os
    import time
    old = home / "hook-state" / "old.json"
    old.write_text("{}", encoding="utf-8")
    past = time.time() - hookstate.TTL_SECONDS - 10
    os.utime(old, (past, past))
    hookstate.save(scope, st)
    assert not old.exists()
    # repo-scoped state resets after the TTL even when it is touched continuously
    st = {"created": time.time() - hookstate.TTL_SECONDS - 10, "files": {"k": {"seen": ["a"], "blocking": 0}}}
    hookstate.save(scope, st)
    assert hookstate.load(scope, by_session=False)["files"] == {}
    assert hookstate.load(scope, by_session=True)["files"]


@pytest.mark.skipif(__import__("shutil").which("git") is None, reason="git not installed")
def test_hook_git_scopes_lows_to_changed_lines(home, project, monkeypatch, capsys):
    import subprocess
    def git(*a):
        subprocess.run(["git", "-c", "user.email=t@example.org", "-c", "user.name=t", *a], cwd=project,
                       check=True, capture_output=True)
    git("init", "-q", ".")
    src = project / "src" / "OrdersController.cs"
    src.write_text(CONTROLLER, encoding="utf-8", newline="\n")
    git("add", ".")
    git("commit", "-qm", "init")
    assert run_hook(monkeypatch, capsys, src, project) == "vetgate OrdersController.cs: FAIL 1H 0M. " \
        "Resolve blocking issues now.\n  H SQL_INJ x1 @ L11\n    cause: request data concatenated / interpolated " \
        "into SQL text\n    fix: pass values as parameters (@p / SqlParameter / FromSqlInterpolated); whitelist " \
        "column/table names\n  details: vetgate src/OrdersController.cs --focus all --format text"
    src.write_text(CONTROLLER.rstrip().rstrip("}") + EXTRA_METHOD, encoding="utf-8", newline="\n")
    out = run_hook(monkeypatch, capsys, src, project)
    assert "SQL_INJ x1 @ L11" in out and "ASYNC_NO_TRY_CATCH x1 @ L22" in out and "L8" not in out.split("low (new")[1]


DUP_CATCH = """public class Jobs
{
    public void A()
    {
        try { Run(); }
        catch (Exception) { }
    }

    public void B()
    {
        try { Run(); }
        catch (Exception) { }
    }
}
"""


@pytest.mark.skipif(__import__("shutil").which("git") is None, reason="git not installed")
def test_hook_dedup_keys_stable_for_identical_lines(home, project, monkeypatch, capsys):
    import subprocess

    def git(*a):
        subprocess.run(["git", "-c", "user.email=t@example.org", "-c", "user.name=t", *a], cwd=project,
                       check=True, capture_output=True)

    def write(lines):
        src.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

    git("init", "-q", ".")
    src = project / "src" / "Jobs.cs"
    write(DUP_CATCH.splitlines())
    git("add", ".")
    git("commit", "-qm", "init")
    second = DUP_CATCH.splitlines()
    second[11] = "        catch (Exception) { }  "  # touch the second empty catch only (line 12)
    write(second)
    out = run_hook(monkeypatch, capsys, src, project)
    assert "EMPTY_CATCH_BLOCK x1 @ L12" in out
    second[5] = "        catch (Exception) { }  "  # now the first one too: it is new, the second is not
    write(second)
    out = run_hook(monkeypatch, capsys, src, project)
    assert "EMPTY_CATCH_BLOCK x1 @ L6" in out and "L12" not in out
