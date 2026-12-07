"""vetgate sessions: extract / index / search / show / redaction. Fixtures are synthetic (no real transcripts)."""
import json
import os
import tempfile
import unittest
from pathlib import Path

from unittest import mock

from vetgate.memory.util import tok
from vetgate.sessions import api
from vetgate.sessions.cli import main
from vetgate.sessions.db import index_dir
from vetgate.sessions.extract import extract, sig
from vetgate.sessions.redact import redact
from vetgate.sessions.search import fts_query, search
from vetgate.sessions.summarize import Config, summarize_db


def ts(n):
    return f"2026-03-{1 + n // 60:02d}T10:{n % 60:02d}:00.000Z"


class T:
    """builds a synthetic transcript"""

    def __init__(self, cwd="/proj", start=0):
        self.cwd, self.n, self.lines, self.k = cwd, start, [], 0

    def _r(self, ty, **kw):
        self.n += 1
        self.lines.append({"type": ty, "timestamp": ts(self.n), "cwd": self.cwd, **kw})

    def human(self, text):
        self._r("user", origin={"kind": "human"}, message={"role": "user", "content": text})

    def harness(self, text):
        self._r("user", message={"role": "user", "content": text})

    def say(self, text):
        self._r("assistant", message={"role": "assistant", "content": [{"type": "text", "text": text}]})

    def tool(self, name, inp, result, err=False, tur=None):
        self.k += 1
        tid = f"t{self.k}"
        self._r("assistant", message={"role": "assistant", "content": [{"type": "tool_use", "id": tid, "name": name, "input": inp}]})
        self._r("user", message={"role": "user", "content": [{"type": "tool_result", "tool_use_id": tid, "content": result, "is_error": err}]},
                toolUseResult=tur)

    def save(self, d, name):
        p = Path(d) / f"{name}.jsonl"
        p.write_text("\n".join(json.dumps(x) for x in self.lines), encoding="utf-8")
        return p


def build_corpus(d):
    a = T(start=0)
    a.human("Fix the widget parser crash when the invoice total is empty")
    a.tool("Read", {"file_path": "/proj/src/widget_parser.py"}, "code")
    a.tool("Bash", {"command": "pytest tests/test_widget.py"}, "Exit code 1\nFAILED test_empty_total - KeyError: 'total_amount_cents'", err=True)
    a.say("The key is missing from the payload, so the parser must default the total to zero.")
    a.tool("Edit", {"file_path": "/proj/src/widget_parser.py", "old_string": "x", "new_string": "y"}, "ok",
           tur={"structuredPatch": [{"oldStart": 40, "oldLines": 3, "newStart": 40, "newLines": 21}]})
    a.tool("Bash", {"command": "pytest tests/test_widget.py -q"}, "3 passed")
    a.say("Fixed: the parser now defaults the total to zero when the key is missing, tests pass.")
    a.save(d, "aaaaaaaa-0000")
    b = T(start=200)
    b.human("Add dark mode toggle to the settings page")
    b.tool("Edit", {"file_path": "/proj/ui/settings.tsx", "old_string": "a", "new_string": "b"}, "ok")
    b.say("Added the dark mode toggle component and wired it to the theme provider and storage.")
    b.save(d, "bbbbbbbb-0000")
    c = T(start=400)
    c.harness("You are the ticket triage bot of Acme. Ticket 4411: connection refused")
    c.say("Clasificacion: infraestructura, prioridad media, sin accion requerida del equipo de producto.")
    c.save(d, "cccccccc-0000")
    s = T(start=600)
    s.human("conectar a la base: password=Sup3rS3cretValue and token ghp_abcdefghijklmnopqrstuvwxyz0123456789AB")
    s.tool("Bash", {"command": "psql 'Server=db;Password=Hunter2Hunter2;'"}, "ok")
    s.say("Listo, conectado.")
    s.save(d, "dddddddd-0000")


CALLS = []


def fake(prompt):
    CALLS.append(prompt)
    return {"text": '{"summary": "Se arreglo el parser zorbulax: el usuario pidio el fix y el modelo propuso default cero.", "tags": ["parser", "invoice"], "outcome": "done"}',
            "cost": 0.01, "model": "fake", "in": 100, "out": 20}


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.d = Path(self.tmp.name)
        self.src = self.d / "src"
        self.src.mkdir()
        build_corpus(self.src)
        self.db = str(self.d / "x.db")
        index_dir(str(self.src), self.db)
        CALLS.clear()
        os.environ.pop("VETGATE_SESSIONS_SUMMARIES", None)
        Config(self.db).set(summaries="on")           # explicit opt-in step

    def tearDown(self):
        self.tmp.cleanup()

    def test_summaries_stored_searched_cached_interactive_only(self):
        r = summarize_db(self.db, f"{__name__}:fake", limit=10, log=open(os.devnull, "w"))
        self.assertEqual(r["summarized"], 3)                 # 3 interactive sessions; the automated one is not summarized
        self.assertEqual(len(CALLS), 3)
        out = search(self.db, "zorbulax", max_tokens=500)["text"]
        self.assertIn("summary[model", out)
        self.assertIn("zorbulax", out)
        r = summarize_db(self.db, f"{__name__}:fake", limit=10)
        self.assertEqual((r["summarized"], r["skipped_cached"]), (0, 3))
        self.assertEqual(len(CALLS), 3)

    def test_stale_after_change_and_resummarize(self):
        summarize_db(self.db, f"{__name__}:fake", limit=10, log=open(os.devnull, "w"))
        t = T(start=0)
        t.human("Fix the widget parser crash when the invoice total is empty")
        t.say("changed ending, longer now with extra words about nothing in particular")
        t.save(self.src, "aaaaaaaa-0000")
        index_dir(str(self.src), self.db)
        out = search(self.db, "zorbulax", max_tokens=500)["text"]
        self.assertIn("stale", out)
        r = summarize_db(self.db, f"{__name__}:fake", limit=10)
        self.assertEqual(r["summarized"], 1)

    def test_dry_run_off_and_no_backend_send_nothing(self):
        r = summarize_db(self.db, f"{__name__}:fake", dry_run=True)
        self.assertTrue(r["dry_run"])
        self.assertGreater(r["input_tokens"], 0)
        os.environ["VETGATE_SESSIONS_SUMMARIES"] = "off"
        self.assertFalse(summarize_db(self.db, f"{__name__}:fake")["enabled"])
        os.environ.pop("VETGATE_SESSIONS_SUMMARIES")
        Config(self.db).set(summaries="off")
        self.assertEqual(summarize_db(self.db, f"{__name__}:fake")["summarized"], 0)
        Config(self.db).set(summaries="on")
        with mock.patch("vetgate.sessions.summarize.shutil.which", return_value=None), mock.patch.dict(os.environ, {}, clear=False):
            for k in ("VETGATE_SUMMARY_URL", "ANTHROPIC_API_KEY"):
                os.environ.pop(k, None)
            r = summarize_db(self.db)
            self.assertEqual((r["backend"], r["summarized"]), (None, 0))
        self.assertEqual(CALLS, [])

    def test_digest_is_redacted_and_not_raw_transcript(self):
        summarize_db(self.db, f"{__name__}:fake", limit=10, log=open(os.devnull, "w"))
        blob = " ".join(CALLS)
        self.assertNotIn("Sup3rS3cretValue", blob)
        self.assertNotIn("Hunter2Hunter2", blob)
        self.assertNotIn("ghp_abcdefghijklmnop", blob)
        self.assertIn("DIGEST", blob)

    def test_max_cost_stops(self):
        r = summarize_db(self.db, f"{__name__}:fake", limit=10, max_cost=0.015, log=open(os.devnull, "w"))
        self.assertEqual(r["summarized"], 2)
        self.assertEqual(r.get("stopped"), "max cost")

    def test_off_by_default_until_explicit_config(self):
        import contextlib
        import io
        Config(self.db).set(summaries="off")
        os.remove(Config(self.db).path)                   # fresh install: no config file
        self.assertFalse(Config(self.db).on)
        r = summarize_db(self.db, f"{__name__}:fake", limit=5)
        self.assertEqual((r["enabled"], r["summarized"], len(CALLS)), (False, 0, 0))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(main(["--db", self.db, "config", "--summaries", "on"]), 0)
        self.assertIn("digest", err.getvalue())           # the notice is the consent step
        self.assertTrue(Config(self.db).on)

    def test_bad_model_output_is_skipped(self):
        r = summarize_db(self.db, f"{__name__}:bad", limit=5, log=open(os.devnull, "w"))
        self.assertEqual((r["summarized"], r["failed"]), (0, 3))


def bad(prompt):
    return {"text": "sorry, no json", "cost": 0}


class SessionsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.d = Path(self.tmp.name)
        self.src = self.d / "src"
        self.src.mkdir()
        build_corpus(self.src)
        self.db = str(self.d / "x.db")

    def tearDown(self):
        self.tmp.cleanup()

    def idx(self, **kw):
        return index_dir(str(self.src), self.db, **kw)

    def test_extract_docs_files_error_fix(self):
        r = extract(self.src / "aaaaaaaa-0000.jsonl")
        kinds = [d["kind"] for d in r["docs"]]
        self.assertIn("U", kinds)
        self.assertIn("A", kinds)
        e = [d for d in r["docs"] if d["kind"] == "E"][0]
        self.assertEqual(e["ok"], 1)                       # a similar command later passed
        self.assertIn("widget_parser.py", e["fix"])
        ed = [f for f in r["files"] if f["op"] == "edit"][0]
        self.assertEqual((ed["path"], ed["lo"], ed["hi"]), ("src/widget_parser.py", 40, 60))
        self.assertEqual(r["meta"]["kind"], "human")
        self.assertEqual(extract(self.src / "cccccccc-0000.jsonl")["meta"]["kind"], "auto")

    def test_index_incremental_and_before(self):
        self.assertEqual(self.idx()["indexed"], 4)
        r = self.idx()
        self.assertEqual((r["indexed"], r["unchanged"]), (0, 4))
        t = T(start=900)
        t.human("another thing about invoices")
        t.save(self.src, "eeeeeeee-0000")
        r = self.idx()
        self.assertEqual((r["indexed"], r["unchanged"]), (1, 4))
        os.remove(self.db)
        r = self.idx(before="2026-03-01T10:05:00.000Z")     # only sessions starting before the cutoff
        self.assertEqual(r["indexed"], 1)

    def test_search_finds_session_user_quote_and_file(self):
        self.idx()
        r = search(self.db, "widget parser crash invoice total", max_tokens=400)
        self.assertEqual(r["hits"][0]["sid"], "aaaaaaaa-0000")
        self.assertIn("aaaaaa@", r["text"])
        self.assertIn("edit F1 L40-60", r["text"])
        self.assertIn("src/widget_parser.py", r["text"])
        self.assertIn("ok", r["text"])
        r2 = search(self.db, "dark mode", max_tokens=400)
        self.assertEqual(r2["hits"][0]["sid"], "bbbbbbbb-0000")

    def test_model_only_claims_are_marked(self):
        self.idx()
        r = search(self.db, "theme provider storage component", max_tokens=400)
        self.assertIn("[model-only]", r["text"])

    def test_error_query_returns_fix(self):
        self.idx()
        r = search(self.db, error="FAILED test_empty_total - KeyError: 'total_amount_cents'", max_tokens=300)
        self.assertEqual(r["hits"][0]["sid"], "aaaaaaaa-0000")
        self.assertIn("fix(observed)", r["text"])
        self.assertIn("edited src/widget_parser.py L40-60", r["text"])
        self.assertIn("why[model@", r["text"])
        self.assertIn("default the total to zero", r["text"])

    def test_unseen_error_is_not_presented_as_seen(self):
        self.idx()
        r = search(self.db, error="FAILED test_empty_total - KeyError: 'completely_other_field' while parsing", max_tokens=300)
        self.assertIn("DIFFERENT", r["text"])
        self.assertNotIn("fix(observed)", r["text"])

    def test_none_gate(self):
        self.idx()
        weak = search(self.db, "quantum blockchain spreadsheet widget", min_score=0.5, min_cov=0.6, max_tokens=300)
        self.assertEqual(weak["hits"], [])
        self.assertIn("none", weak["text"])
        self.assertLessEqual(weak["tokens"], 60)
        good = search(self.db, "widget parser crash invoice total", min_score=0.5, min_cov=0.6, max_tokens=300)
        self.assertEqual(good["hits"][0]["sid"], "aaaaaaaa-0000")
        named = search(self.db, "please look at src/widget_parser.py", min_score=1e9, min_cov=1.0)   # a named file bypasses the gate
        self.assertEqual(named["hits"][0]["sid"], "aaaaaaaa-0000")
        self.assertNotEqual(search(self.db, "dark mode")["hits"], [])                              # small corpus: default gate off

    def test_file_query(self):
        self.idx()
        r = search(self.db, file="ui/settings.tsx", max_tokens=300)
        self.assertEqual([h["sid"] for h in r["hits"]], ["bbbbbbbb-0000"])
        self.assertEqual(search(self.db, file="nope.py")["hits"], [])

    def test_before_filter_excludes_later_sessions(self):
        self.idx()
        r = search(self.db, "dark mode toggle", before="2026-03-01T10:02:00.000Z")
        self.assertEqual(r["hits"], [])

    def test_token_budget_is_hard(self):
        t = T(start=1000)
        for i in range(30):
            t.human(f"widget parser invoice total crash variant number {i} " + "lorem ipsum dolor " * 40)
            t.say("widget parser invoice total fixed " * 30)
        t.save(self.src, "ffffffff-0000")
        self.idx()
        for budget in (60, 150, 400, 1200):
            r = search(self.db, "widget parser invoice total crash", max_tokens=budget)
            self.assertLessEqual(tok(r["text"]), budget, budget)

    def test_secrets_never_stored(self):
        self.idx()
        import sqlite3
        c = sqlite3.connect(self.db)
        blob = " ".join(r[0] or "" for r in c.execute("SELECT text FROM fts")) + " ".join(r[0] or "" for r in c.execute("SELECT fix FROM fts"))
        for s in ("Sup3rS3cretValue", "ghp_abcdefghijklmnop", "Hunter2Hunter2"):
            self.assertNotIn(s, blob)
        self.assertIn("[REDACTED]", blob)
        # meta (rerun command of an error fix, explanations) and the automated-prompt template must be clean too
        t = T(start=1300)
        t.human("run the deploy")
        t.tool("Bash", {"command": "deploy.sh --token ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"}, "Exit code 1" + chr(10) + "boom failed hard", err=True)
        t.say("retrying with the connection string Server=db;Password=Hunter2Hunter2; now, that should work fine")
        t.tool("Bash", {"command": "deploy.sh --token ghp_abcdefghijklmnopqrstuvwxyz0123456789AB again"}, "ok")
        t.save(self.src, "mmmmmmmm-0000")
        a = T(start=1400)
        a.harness("Auto job Password=Hunter2Hunter2 for ticket")
        a.say("done with the automated classification of the ticket, nothing to do")
        a.save(self.src, "nnnnnnnn-0000")
        self.idx()
        c = sqlite3.connect(self.db)
        meta = " ".join(r[0] or "" for r in c.execute("SELECT meta FROM docs")) + " ".join(r[0] or "" for r in c.execute("SELECT template||title||cwd FROM sessions"))
        self.assertIn("deploy.sh", meta)
        for s in ("ghp_abcdefghijklmnop", "Hunter2Hunter2"):
            self.assertNotIn(s, meta)

    def test_redact_is_bounded_on_pathological_input(self):
        import time
        for u in ("a.", "a-", "a-b.", "1.", "aa.", "token.", "a@", "ab:", "x_token="):
            x = u * (100000 // len(u))
            t0 = time.perf_counter()
            redact(x)
            self.assertLess(time.perf_counter() - t0, 0.1, u)

    def test_token_straddling_a_cut_is_not_leaked(self):
        tok_ = "ghp_abcdefghijklmnopqrstuvwxyz0123456789AB"
        for pad in (60, 79, 80, 100, 130, 139):     # the token starts before the 80 / 140 char cuts
            t = T(start=1500 + pad)
            t.human("run it")
            cmd = "x" * pad + " --token " + tok_ + " tail"
            t.tool("Bash", {"command": cmd}, "Exit code 1" + chr(10) + "boom failed hard", err=True)
            t.say("fixed it by changing the command line arguments for the deploy script run")
            t.tool("Bash", {"command": cmd + " again"}, "ok")
            t.save(self.src, f"cut{pad:05d}-0000")
        self.idx()
        import sqlite3
        c = sqlite3.connect(self.db)
        blob = " ".join(" ".join(str(x) for x in r) for r in c.execute("SELECT f.text, f.fix, d.meta FROM fts f JOIN docs d ON d.id=f.rowid"))
        self.assertNotIn("ghp_", blob)
        self.assertNotIn("abcdefghij", blob)

    def test_long_no_whitespace_token_becomes_placeholder(self):
        secret = "ghp_" + "Ab3dEf9hIj" * 1200                  # 12k chars, no whitespace
        out = redact("run " + secret)
        self.assertNotIn("ghp_", out)
        self.assertNotIn("Ab3dEf9", out)
        self.assertEqual(redact(secret), "[long-token]")
        from vetgate.sessions.redact import cut
        self.assertTrue(cut("word " * 3000, 100).endswith("word"))

    def test_redact_patterns(self):
        for raw, secret in [("Server=a;Database=b;User Id=sa;Password=Hunter22xx;", "Hunter22xx"),
                            ("Authorization: Bearer abcdefghijklmnop1234567890", "abcdefghijklmnop1234567890"),
                            ("postgres://u:s3cr3tpw@host/db", "s3cr3tpw"), ("export API_TOKEN=abc123xyz789", "abc123xyz789"),
                            ("run --password hunter2x now", "hunter2x"), ('{"client_secret": "zzTop9988"}', "zzTop9988"),
                            ("k AbCdEf0123456789xYzQwErTyUiOpAsDfGhJkLz987 e", "AbCdEf0123456789xYzQwErTyUiOpAsDfGhJkLz987"),
                            ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc")]:
            self.assertNotIn(secret, redact(raw), raw)
        for keep in ("ideas/migracion-desde-cero-por-ficha-20261105.md", "commit 3f2a9c1d3f2a9c1d3f2a9c1d3f2a9c1d3f2a9c1d", "src/widget_parser.py"):
            self.assertEqual(redact(keep), keep)

    def test_pii_masked_in_index_and_digest(self):
        t = T(start=1100)
        t.human("mail ana.lopez@example.com server 10.1.2.3 and fe80::1ff:fe23:4567:890a host db01.corp.local phone +54 11 4567-8901")
        t.tool("Bash", {"command": "ssh root@10.1.2.3 cat C:/Users/Lucia/notes.txt"}, "ok")
        t.say("done with C:/Users/Lucia/notes.txt and a long enough sentence to be indexed as an answer")
        t.save(self.src, "pppppppp-0000")
        self.idx()
        import sqlite3
        c = sqlite3.connect(self.db)
        blob = " ".join(r[0] or "" for r in c.execute("SELECT text FROM fts"))
        for leak in ("ana.lopez", "10.1.2.3", "fe80::1ff", "db01.corp.local", "4567-8901", "Lucia"):
            self.assertNotIn(leak, blob)
        for ph in ("<email>", "<ip>", "<host>", "<phone>", "<user>"):
            self.assertIn(ph, blob)
        for keep in ("2026-11-05", "12:30:45", "v1.1054.2", "src/widget_parser.py"):
            self.assertEqual(redact(keep), keep)

    def test_auto_sessions_collapse_and_are_tagged(self):
        for i in range(5):
            t = T(start=300 + i)
            t.harness(f"You are the ticket triage bot of Acme. Ticket {i}: timeout upstream gateway")
            t.say("Clasificacion: infraestructura gateway timeout, prioridad alta, escalar a operaciones.")
            t.save(self.src, f"auto000{i}-0000")
        self.idx()
        r = search(self.db, "timeout upstream gateway", max_tokens=600)
        self.assertLessEqual(len(r["hits"]), 2)             # at most 2 sessions per automated template
        self.assertIn("[auto:", r["text"])
        self.assertEqual(search(self.db, "timeout upstream gateway", include_auto=False)["hits"], [])

    def test_sig_and_fts_query(self):
        self.assertEqual(sig("Exit code 1\nError at C:\\a\\b.cs:12: item 5 failed"), sig("Error at /x/y/z.cs:99: item 7 failed"))
        self.assertEqual(sig("Exit code 1"), "")
        q = fts_query("el parser crash de invoices 123")
        self.assertIn('"parser"', q)
        self.assertNotIn('"123"', q)
        self.assertNotIn('"el"', q)

    def test_show_around_and_cli(self):
        self.idx()
        out = api.sessions_show("aaaaaa", 3, 300, db=self.db)
        self.assertIn("#3", out)
        self.assertLessEqual(tok(out), 300)
        self.assertEqual(main(["--db", self.db, "search", "dark mode", "--max-tokens", "200"]), 0)
        self.assertEqual(main(["--db", self.db, "show", "bbbbbb", "--around", "1"]), 0)
        self.assertEqual(main(["--db", str(self.d / "missing.db"), "search", "x"]), 2)
        out = api.call_tool("sessions_search", {"query": "dark mode"}, db=self.db)
        self.assertIn("bbbbbb@", out)
        with self.assertRaises(ValueError):
            api.sessions_show("zzzz", db=self.db)

    def test_bad_transcript_does_not_stop_index(self):
        (self.src / "garbage.jsonl").write_bytes(b"\xff\xfe not json\n{{{")
        r = self.idx()
        self.assertEqual(r["failed"] + r["indexed"], 5)
        self.assertGreaterEqual(r["indexed"], 4)


if __name__ == "__main__":
    unittest.main()
