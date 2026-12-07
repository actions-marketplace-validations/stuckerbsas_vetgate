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
            "function isValid(x) { try { return read(x); } catch (e) { return true; } }\n")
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


# ------------------------------------------------------------------ GATE_BYPASS noise

def gb(name: str, code: str, diff: bool = False) -> list[dict]:
    p = Path(name)
    lang = languages.for_path(p)
    fs, _ = lang.analyze(p, code.encode(), ["practices"], {"scope": "diff"} if diff else {})
    return [f for f in fs if f["rule"] == "GATE_BYPASS"]


@pytest.mark.parametrize("name,code", [
    ("src/a.ts", "// eslint-disable-next-line\nfoo();\n"),  # one line: only the hook reports it
    ("src/a.ts", "foo(); // eslint-disable-line\n"),
    ("src/a.ts", "// eslint-disable-next-line no-console\nconsole.log(1);\n"),  # a rule is named
    ("src/a.ts", "// the SDK types this as never, see the vendor issue\n// @ts-ignore\nfoo();\n"),  # explained above
    ("src/a.ts", "// @ts-ignore\n// TODO: widen the SDK type once it ships\nfoo();\n"),  # explained below
    ("src/a.ts", "// eslint-disable-next-line @typescript-eslint/ban-ts-comment\n// @ts-ignore\nfoo();\n"),
    ("src/a.test.ts", "// @ts-ignore\nfoo(1);\n"),  # tests pass wrong types on purpose
    ("src/types.generated.ts", "// @ts-ignore\ndeclare const x: number;\n"),
    ("src/vendor/lib.js", "/* eslint-disable */\nvar a = 1;\n"),
    ("public/mockServiceWorker.js", "/* eslint-disable */\nvar a = 1;\n"),
    ("src/gql/gql.ts", "/* eslint-disable */\nexport const a = 1;\n"),
    ("src/model.ts", "// This file is auto-generated by the schema tool\n/* eslint-disable */\nexport const a = 1;\n"),
    ("src/a.php", "<?php\n// @phpstan-ignore-next-line\nf();\n"),
    ("src/a.php", "<?php\n/** @phpstan-ignore return.type */\nf();\n"),  # scoped by identifier
    ("src/a.cs", "class A { }\n// NOSONAR\n"),
    ("src/a.cs", "class A { }\n// NOSONAR: deliberately global-namespaced, see above\n"),
])
def test_normal_silences_stay_quiet_on_a_full_scan(name, code):
    assert not gb(name, code)


@pytest.mark.parametrize("name,code", [
    ("src/a.ts", "// eslint-disable-next-line\nfoo();\n"),
    ("src/a.ts", "foo(); // eslint-disable-line\n"),
    ("src/a.php", "<?php\n// @phpstan-ignore-next-line\nf();\n"),
    ("src/a.cs", "class A { }\n// NOSONAR\n"),
])
def test_line_scoped_silences_are_reported_when_the_hook_sees_them_added(name, code):
    assert gb(name, code, diff=True)


@pytest.mark.parametrize("name,code", [
    ("src/a.ts", "/* eslint-disable */\nfoo();\n"),  # whole file / block
    ("src/a.ts", "// eslint-disable\nfoo();\n"),
    ("src/a.ts", "// @ts-nocheck\nfoo();\n"),
    ("src/a.ts", "// @ts-ignore\nreturn rates[code].amount;\n"),
    ("src/a.php", "<?php\n/* phpcs:disable */\nf();\n"),
    ("src/a.php", "<?php\n/** @psalm-suppress all */\nf();\n"),
    ("src/a.cs", "#pragma warning disable\nclass A { }\n"),
    ("src/a.ts", "exec('git commit --no-verify -m x');\n"),
])
def test_wide_silences_still_fire_on_a_full_scan(name, code):
    assert gb(name, code)


def test_bare_ts_ignore_is_one_finding_per_file_in_a_full_scan_and_one_per_line_in_the_hook():
    code = "// @ts-ignore\na = 1;\n// @ts-ignore\nb = 2;\n// @ts-ignore\nc = 3;\n"
    full = gb("src/a.ts", code)
    assert len(full) == 1 and full[0]["line"] == 1 and "+2 more" in full[0]["source"]
    assert sorted(f["line"] for f in gb("src/a.ts", code, diff=True)) == [1, 3, 5]


def wf(steps: str, head: str = "jobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n") -> list[dict]:
    return gb(".github/workflows/ci.yml", "on: push\npermissions: read-all\n" + head + steps)


@pytest.mark.parametrize("steps", [
    "      - name: Unit tests\n        run: npm test\n        continue-on-error: true\n",
    "      - run: pytest -q\n        continue-on-error: true\n",
    "      - name: Lint\n        continue-on-error: true\n        run: npx eslint .\n",
    "      - name: Security scan\n        uses: some-org/audit-action@v1\n        continue-on-error: true\n",
    "      - run: npm test || true\n",
    "      - run: |\n          npm ci\n          npx tsc --noEmit || exit 0\n",
])
def test_ci_gate_turned_off_still_fires(steps):
    assert wf(steps)


def test_continue_on_error_at_job_level_fires_when_the_job_runs_tests():
    head = "jobs:\n  ci:\n    runs-on: ubuntu-latest\n    continue-on-error: true\n    steps:\n"
    assert wf("      - run: npm test\n", head)
    assert not wf("      - run: echo hi\n", head)


@pytest.mark.parametrize("steps", [
    "      - name: Upload coverage\n        uses: codecov/codecov-action@v4\n        continue-on-error: true\n",
    "      - name: Test report summary\n        run: node report.js\n        continue-on-error: true\n",
    "      - name: Run tests (1st attempt)\n        run: npm test\n        continue-on-error: true\n",
    "      - name: Semgrep\n        run: semgrep --sarif --output out.sarif\n        continue-on-error: true\n",
    "      - run: npm test\n        continue-on-error: true # flaky upstream mirror, tracked in the infra repo\n",
    "      # the registry is unreliable on weekends so this may fail\n      - run: npm test\n        continue-on-error: true\n",
    "      - run: npm test\n        continue-on-error: ${{ matrix.experimental }}\n",
    "      - run: rm -rf cache || true\n",
    "      - run: npm test || true # flaky on the free runners, see the issue tracker\n",
    "      - run: echo done\n        continue-on-error: true\n",
])
def test_optional_ci_steps_stay_quiet(steps):
    assert not wf(steps)


def test_experimental_job_is_quiet_but_its_name_is_all_that_matters():
    head = "jobs:\n  nightly-tests:\n    runs-on: ubuntu-latest\n    continue-on-error: true\n    steps:\n"
    assert not wf("      - run: npm test\n", head)


def test_continue_on_error_with_an_outcome_check_is_handled_explicitly():
    steps = ("      - name: E2E tests\n        id: e2e\n        run: npm test\n        continue-on-error: true\n"
             "      - name: Fail if tests failed\n        if: steps.e2e.outcome == 'failure'\n        run: exit 1\n")
    assert not wf(steps)
    assert wf("      - name: E2E tests\n        id: e2e\n        run: npm test\n        continue-on-error: true\n")


@pytest.mark.parametrize("steps", [
    "      - run: vetgate . --min-severity high\n",
    "      - run: python -m vetgate src --focus all --min-severity=high --format compact\n",
])
def test_vetgate_threshold_raised_in_ci_fires(steps):
    assert wf(steps)


def test_vetgate_default_or_stricter_threshold_stays_quiet():
    assert not wf("      - run: vetgate . --min-severity medium\n")
    assert not wf("      - run: vetgate . --min-severity low\n")
    assert not wf("      - run: other-tool --min-severity high\n")


def test_vetgate_threshold_raised_in_shell_script_and_code_string():
    assert gb("scripts/check.sh", "vetgate . --min-severity high\n")
    assert gb("src/ci.js", "exec('vetgate . --min-severity high');\n")
    assert not gb("src/ci.js", "exec('vetgate . --min-severity low');\n")


def test_no_verify_in_release_automation_is_hook_only():
    code = "run(['git', 'push', '--no-verify']);\n"
    assert not gb("scripts/release.js", code)
    assert gb("scripts/release.js", code, diff=True)
    assert gb("src/deploy.js", code)


def _prt(step: str) -> list[str]:
    from pathlib import Path
    from vetgate.languages import actions
    text = ("on:\n  pull_request_target:\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n" + step)
    fs, _ = actions.analyze(Path("w.yml"), text.encode(), ["security"], {})
    return [f["rule"] for f in fs if f["rule"] == "GHA_PR_TARGET_CHECKOUT"]


def test_pr_target_checkout_of_head_fires():
    assert _prt("      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n")


def test_pr_target_checkout_skipped_by_if_is_quiet():
    assert not _prt("      - name: c\n        if: github.event_name != 'pull_request_target'\n"
                    "        uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n")


def test_ref_input_of_another_action_is_quiet():
    assert not _prt("      - uses: org/sanitize-tag@main\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n")


def _catch(name, code):
    return [f for f in scan(name, code) if f["rule"] == "BROAD_CATCH_SILENT_RETURN"]


def test_catch_returning_a_failure_value_stays_quiet_in_every_pack():
    ts = ("export function safeHttpsUrl(url) { if (!url) return undefined; try { const p = new URL(url); return p.href; } "
          "catch { return undefined; } }\n"
          "export function parseResult(v) { try { return JSON.parse(v); } catch { return null; } }\n"
          "function isValidUrl(u) { try { new URL(u); return true; } catch { return false; } }\n"
          "function validateAll(x) { try { return run(x); } catch { return []; } }\n"
          "function verifySignature(s) { try { return run(s); } catch { return false; } }\n")
    cs = ('class A { public static string SafeHost(string? url) { try { return new Uri(url!).Host; } catch { return "<invalid>"; } }\n'
          "public bool IsAllowed(string u) { try { return P(u); } catch { return default; } }\n"
          "public bool ValidateX(string u) { try { return P(u); } catch { return false; } }\n"
          "public string[] CheckNames() { try { return P(); } catch { return Array.Empty<string>(); } }\n"
          'public string ValidateName(string n) { try { return P(n); } catch { return ""; } } }\n')
    php = ("<?php\nfunction validateUrl($u) { try { return p($u); } catch (\\Throwable $e) { return null; } }\n"
           "function isValid($u) { try { return p($u); } catch (\\Exception $e) { return false; } }\n"
           "function checkAll($u) { try { return p($u); } catch (\\Exception $e) { return []; } }\n")
    assert not _catch("a.ts", ts)
    assert not _catch("a.cs", cs)
    assert not _catch("a.php", php)


def test_catch_returning_an_allow_value_fires_in_check_functions():
    ts = ("function isValid(u) { try { return run(u); } catch { return true; } }\n"
          "function validateUrl(url) { try { return run(url); } catch { return url; } }\n")
    cs = ("class A { public Result ValidateX(string u) { try { return P(u); } catch { return Result.Success; } }\n"
          "public IActionResult CheckX(string u) { try { return P(u); } catch { return Ok(); } } }\n")
    php = "<?php\nfunction validateUrl($u) { try { return p($u); } catch (\\Throwable $e) { return true; } }\n"
    assert {f["line"] for f in _catch("a.ts", ts)} == {1, 2}
    assert len(_catch("a.cs", cs)) == 2
    assert len(_catch("a.php", php)) == 1
    assert all(f["severity"] == "low" for f in _catch("a.ts", ts))


def test_catch_returning_true_outside_a_check_function_is_quiet_and_auth_still_fires():
    assert not _catch("a.ts", "function load() { try { return read(); } catch { return true; } }\n")
    got = _catch("a.ts", "function verifySignature(s) { try { return run(s); } catch { return true; } }\n"
                         "function verifyToken(t) { try { return run(t); } catch { return t; } }\n"
                         "function _isJWTExpired(t) { try { return run(t); } catch { return true; } }\n")
    assert [f["severity"] for f in got] == ["medium"] * 3
    assert len(_catch("a.cs", "class A { bool IsAuthorized(string u) { try { return P(u); } catch { return Allow; } } }")) == 1


def test_returning_a_parameter_counts_only_in_a_check_function_and_types_are_not_parameters():
    quiet = ("function getName(name: string) { try { return run(name); } catch { return name; } }\n"
             "function verifyIt(id: string | null | undefined) { try { return run(id); } catch { return null; } }\n"
             "async function pick(item, allowedVerbs: string[] = []) { try { return run(item); } catch { return allowedVerbs; } }\n")
    assert not _catch("a.ts", quiet)
    assert len(_catch("a.ts", "function checkUrl(url: string) { try { return run(url); } catch { return url; } }\n")) == 1
