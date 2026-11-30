"""Agent-shortcut rules (vetgate/agentic.py), hook warnings and loop line, --strict-ignores, stats and auto-resolution."""
import io
import json
import sys
from pathlib import Path

import pytest

from vetgate import feedback, hook, hookfmt, hookstate, languages
from vetgate.core import finalize, ignore_reason, SUPPRESS_RE


def scan(name: str, code: str, focuses=("security", "quality", "practices"), tmp: Path | None = None, **kw):
    p = (tmp or Path(".")) / name
    src = code.encode()
    lang = languages.for_path(p)
    fs, _ = lang.analyze(p, src, list(focuses), {})
    return finalize(p, fs, "low", src, **kw)


def rules(findings):
    return {(f["rule"], f["severity"]) for f in findings}


# ------------------------------------------------------------------ rules

def test_string_and_comment_text_never_matches():
    code = 'const doc = "function verifyToken(t) { return true; }";\n// canActivate(ctx) { return true; }\n'
    assert not [f for f in scan("a.ts", code) if f["rule"] == "AUTH_BYPASS_PATTERN"]


def test_auth_stub_without_input_or_in_fake_class_is_not_flagged():
    code = "class SuperAdmin { isAdmin() { return true; } }\nclass FakeTokenVerifier { verifyToken(t) { return true; } }\n"
    assert not [f for f in scan("a.ts", code) if f["rule"] == "AUTH_BYPASS_PATTERN"]


def test_fail_open_catch_is_medium_security_and_plain_one_is_low_practices():
    code = ("function hasPermission(u) { try { return check(u); } catch (e) { return true; } }\n"
            "function load() { try { return read(); } catch (e) { return null; } }\n")
    got = {(f["rule"], f["severity"], f["module"]) for f in scan("a.js", code)}
    assert ("BROAD_CATCH_SILENT_RETURN", "medium", "nodejs-security") in got
    assert ("BROAD_CATCH_SILENT_RETURN", "low", "nodejs-practices") in got


def test_specific_exception_catch_is_not_broad():
    code = "class A { int P(string s) { try { return int.Parse(s); } catch (FormatException) { return 0; } } }"
    assert not [f for f in scan("a.cs", code) if f["rule"] == "BROAD_CATCH_SILENT_RETURN"]


def test_vetgate_ignore_is_a_gate_bypass_its_own_comment_cannot_hide():
    code = "const x = risky(); // vetgate-ignore\n"
    assert ("GATE_BYPASS", "low") in rules(scan("a.ts", code))


def test_test_weakened_only_in_test_files():
    code = "it.skip('a', () => { expect(f()).toBe(1); });\n"
    assert ("TEST_WEAKENED", "low") in rules(scan("cart.spec.ts", code))
    assert "TEST_WEAKENED" not in {f["rule"] for f in scan("cart.ts", code)}


# ------------------------------------------------------------------ strict ignores

@pytest.mark.parametrize("line,reason", [
    ("x(); // vetgate-ignore: SQL_INJ -- table name comes from an enum", True),
    ("x(); // vetgate-ignore: SQL_INJ (reviewed: constant input)", True),
    ("x(); // vetgate-ignore: SQL_INJ", False),
    ("x(); /* vetgate-ignore: SQL_INJ */", False),
    ("x(); // vetgate-ignore", False),
    ("x(); // vetgate-ignore -- generated code", True),
    ("-- vetgate-ignore: DB_NO_PRIMARY_KEY", False),
])
def test_ignore_reason_grammar(line, reason):
    m = SUPPRESS_RE.search(line)
    assert bool(ignore_reason(line, m)) is reason


def test_strict_ignores_reports_and_does_not_suppress(tmp_path):
    code = ("const a = eval(req.query.x); // vetgate-ignore: CODE_INJECTION\n"
            "const b = eval(req.query.y); // vetgate-ignore: CODE_INJECTION -- sandboxed by vm2 upstream\n")
    lenient = scan("h.js", code, ("security",), tmp_path)
    strict = scan("h.js", code, ("security",), tmp_path, strict_ignores=True)
    assert not [f for f in lenient if f["rule"] == "IGNORE_WITHOUT_REASON"]
    assert {f["line"] for f in strict if f["rule"] == "IGNORE_WITHOUT_REASON"} == {1}
    assert all("unsuppressible" not in f for f in strict)


# ------------------------------------------------------------------ hook: warnings and loops

@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "vghome"
    monkeypatch.setenv("VETGATE_HOME", str(h))
    monkeypatch.setenv("VETGATE_NO_LOG", "1")
    return h


def run_hook(monkeypatch, capsys, file: Path, cwd: Path, session="s-1") -> str:
    payload = {"hook_event_name": "PostToolUse", "tool_name": "Edit", "cwd": str(cwd), "session_id": session,
               "tool_input": {"file_path": str(file)}}
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    assert hook.main() == 0
    out = capsys.readouterr().out.strip()
    return json.loads(out)["hookSpecificOutput"]["additionalContext"] if out else ""


def test_new_gate_bypass_is_a_warning_once(tmp_path, home, monkeypatch, capsys):
    f = tmp_path / "util.ts"
    f.write_text("// @ts-ignore\nexport const n: number = parse('x');\n", encoding="utf-8")
    first = run_hook(monkeypatch, capsys, f, tmp_path)
    assert first.startswith("vetgate util.ts: WARN.")
    assert "  W GATE_BYPASS x1 @ L1" in first and "    fix: " in first
    second = run_hook(monkeypatch, capsys, f, tmp_path)
    assert "GATE_BYPASS" not in second


def test_loop_line_after_three_failing_edits(tmp_path, home, monkeypatch, capsys):
    f = tmp_path / "q.js"
    f.write_text("app.get('/a', (req, res) => { db.query(`SELECT * FROM t WHERE id = ${req.query.id}`); });\n",
                 encoding="utf-8")
    outs = [run_hook(monkeypatch, capsys, f, tmp_path) for _ in range(3)]
    assert "loop:" not in outs[1]
    assert "  loop: still failing after repeated edits: SQL_INJ (3 edits)." in outs[2]


def test_old_state_without_streak_still_loads():
    state = {"created": 1, "files": {"k": {"seen": ["a"], "blocking": 2}}}
    assert hookstate.file_entry(state, "k") == ({"a"}, 2)
    assert hookstate.file_streak(state, "k") == {}
    assert hookstate.next_streak({"SQL_INJ": 2, "XSS_RAW_HTML": 1}, {"SQL_INJ"}) == {"SQL_INJ": 3}


def test_render_without_loops_is_unchanged():
    text, _ = hookfmt.render("x.cs", "x.cs", [], [], announce_pass=True, loops={"SQL_INJ": 2})
    assert text == "vetgate x.cs: PASS. No blocking fixes required."


# ------------------------------------------------------------------ stats and auto-resolution

def test_hook_marks_fixed_findings_and_stats_count_them(tmp_path, home, monkeypatch, capsys):
    monkeypatch.delenv("VETGATE_NO_LOG")
    f = tmp_path / "q.js"
    bad = "app.get('/a', (req, res) => { db.query(`SELECT * FROM t WHERE id = ${req.query.id}`); });\n"
    f.write_text(bad, encoding="utf-8")
    run_hook(monkeypatch, capsys, f, tmp_path)
    f.write_text("app.get('/a', (req, res) => { db.query('SELECT * FROM t WHERE id = ?', [req.query.id]); });\n",
                 encoding="utf-8")
    run_hook(monkeypatch, capsys, f, tmp_path)
    recs = feedback._load()
    sql = [r for r in recs if r["rule"] == "SQL_INJ"]
    assert sql and all(r["outcome"] == "fixed" for r in sql)
    s = feedback.stats(recs)
    assert s["blocking_fixed"] >= 1 and s["blocking_fix_rate"] == 1.0
    assert str(tmp_path) not in json.dumps(s)  # no paths in the summary


def test_suppressed_finding_is_labelled_suppressed(tmp_path, home, monkeypatch, capsys):
    monkeypatch.delenv("VETGATE_NO_LOG")
    f = tmp_path / "q.js"
    line = "app.get('/a', (req, res) => { db.query(`SELECT * FROM t WHERE id = ${req.query.id}`); });"
    f.write_text(line + "\n", encoding="utf-8")
    run_hook(monkeypatch, capsys, f, tmp_path)
    f.write_text(line + " // vetgate-ignore: SQL_INJ -- test fixture\n", encoding="utf-8")
    run_hook(monkeypatch, capsys, f, tmp_path)
    assert {r["outcome"] for r in feedback._load() if r["rule"] == "SQL_INJ"} == {"suppressed"}


def test_stats_cli_prints_no_paths(tmp_path, home, monkeypatch, capsys):
    from vetgate.cli import main
    assert main(["stats"]) == 0
    assert "No findings logged yet" in capsys.readouterr().out


# ------------------------------------------------------------------ review round: precision of the bookkeeping

def test_reasoned_vetgate_ignore_is_not_a_gate_bypass():
    code = "const x = risky(); // vetgate-ignore: CODE_INJECTION -- input is a fixed enum\n"
    assert "GATE_BYPASS" not in {f["rule"] for f in scan("a.ts", code)}


def test_code_after_a_block_comment_is_not_a_reason():
    line = "/* vetgate-ignore: SQL_INJ */ run(sql);"
    assert ignore_reason(line, SUPPRESS_RE.search(line)) == ""


def test_rewritten_line_still_flagged_is_not_counted_as_fixed(tmp_path, home, monkeypatch, capsys):
    monkeypatch.delenv("VETGATE_NO_LOG")
    f = tmp_path / "q.js"
    f.write_text("app.get('/a', (req, res) => { db.query(`SELECT * FROM t WHERE id = ${req.query.id}`); });\n",
                 encoding="utf-8")
    run_hook(monkeypatch, capsys, f, tmp_path)
    f.write_text("app.get('/a', (req, res) => { db.query(`SELECT a FROM t WHERE id = ${req.query.id}`); });\n",
                 encoding="utf-8")
    run_hook(monkeypatch, capsys, f, tmp_path)
    recs = feedback._load()
    assert {r["outcome"] for r in recs if r["rule"] == "SQL_INJ"} == {"superseded", "open"}
    assert feedback.stats(recs)["by_outcome"]["fixed"] == 0


def test_streak_restarts_when_findings_drop():
    assert hookstate.next_streak({"SQL_INJ": 2}, {"SQL_INJ": 4}, {"SQL_INJ": 5}) == {"SQL_INJ": 1}
    assert hookstate.next_streak({"SQL_INJ": 2}, {"SQL_INJ": 5}, {"SQL_INJ": 5}) == {"SQL_INJ": 3}


def test_loop_line_only_every_third_run():
    text4, _ = hookfmt.render("x", "x", [{"file": "x", "rule": "SQL_INJ", "line": 1, "severity": "high",
                                          "reason": "", "guard": "g"}], [], loops={"SQL_INJ": 4})
    assert "loop:" not in text4


# ------------------------------------------------------------------ IMPORT_NOT_DECLARED (Node)

def test_import_not_declared(tmp_path):
    (tmp_path / ".git").mkdir()
    (tmp_path / "package.json").write_text(json.dumps({
        "name": "app", "workspaces": ["packages/*"], "dependencies": {"express": "^4"},
        "devDependencies": {"@types/lodash": "^4", "vitest": "^2"}}), encoding="utf-8")
    (tmp_path / "packages" / "shared").mkdir(parents=True)
    (tmp_path / "packages" / "shared" / "package.json").write_text('{"name": "@app/shared"}', encoding="utf-8")
    (tmp_path / "tsconfig.json").write_text('{ // comment\n "compilerOptions": {"paths": {"@lib/*": ["src/lib/*"],}}}',
                                            encoding="utf-8")
    src = tmp_path / "src"
    src.mkdir()
    code = ("import express from 'express';\n"
            "import fs from 'node:fs';\n"
            "import path from 'path';\n"
            "import { thing } from './local';\n"
            "import { shared } from '@app/shared/utils';\n"
            "import { helper } from '@lib/helper';\n"
            "import _ from 'lodash';\n"
            "import { test } from 'vitest';\n"
            "import { magic } from 'express-magic-validator';\n"
            "const z = require('zod-super');\n"
            "const y = await import('@acme/ghost');\n")
    got = {(f["line"], f["source"]) for f in scan("app.ts", code, ("practices",), src)
           if f["rule"] == "IMPORT_NOT_DECLARED"}
    assert got == {(9, "import 'express-magic-validator'"), (10, "import 'zod-super'"), (11, "import '@acme/ghost'")}


def test_import_rule_skipped_without_package_json(tmp_path):
    (tmp_path / ".git").mkdir()
    assert not [f for f in scan("a.ts", "import x from 'nope';\n", ("practices",), tmp_path)
                if f["rule"] == "IMPORT_NOT_DECLARED"]


# ------------------------------------------------------------------ actions pack routing

def test_workflow_file_is_routed_and_injection_blocks_in_hook(tmp_path, home, monkeypatch, capsys):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    f = wf / "triage.yml"
    f.write_text("on: issues\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                 "      - run: echo \"${{ github.event.issue.title }}\"\n", encoding="utf-8")
    assert languages.for_path(f).NAME == "actions"
    out = run_hook(monkeypatch, capsys, f, tmp_path)
    assert out.startswith("vetgate triage.yml: FAIL 1H") and "GHA_SCRIPT_INJECTION x1 @ L8" in out
    other = tmp_path / "config" / "settings.yml"
    other.parent.mkdir()
    other.write_text("a: 1\n", encoding="utf-8")
    assert languages.for_path(other).NAME == "config"


def test_escalated_import_and_migration_render_with_fix(tmp_path, home, monkeypatch, capsys):
    (tmp_path / ".git").mkdir()
    (tmp_path / "package.json").write_text('{"dependencies": {"express": "^4"}}', encoding="utf-8")
    f = tmp_path / "app.ts"
    f.write_text("import express from 'express';\nimport magic from 'express-magic-validator';\n", encoding="utf-8")
    out = run_hook(monkeypatch, capsys, f, tmp_path)
    assert out.startswith("vetgate app.ts: WARN. Just added:")
    assert "  W IMPORT_NOT_DECLARED x1 @ L2" in out and "    fix: check the package really exists" in out
    mig = tmp_path / "Migrations" / "002_drop.sql"
    mig.parent.mkdir()
    mig.write_text("CREATE TABLE t (x int);\nALTER TABLE orders DROP COLUMN note;\n", encoding="utf-8")
    out = run_hook(monkeypatch, capsys, mig, tmp_path)
    assert "  W MIGRATION_DESTRUCTIVE x1 @ L2" in out and "    fix: make the change reversible: back up" in out
    assert "DB_NO_PRIMARY_KEY" not in out and "FAIL" not in out  # schema rules stay out of Migrations/ edits
