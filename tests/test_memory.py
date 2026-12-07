"""vetgate memory: distill / show / check / import safeguards. Fixtures are synthetic (no real transcripts)."""
import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from vetgate.memory.cli import main, quote_confirms
from vetgate.memory.show import select
from vetgate.memory.store import Item, Store
from vetgate.memory.util import tok

NOW = datetime(2026, 1, 10, tzinfo=timezone.utc)


def rec(ty, **kw):
    return {"type": ty, "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "cwd": kw.pop("cwd", ""), "sessionId": "s1", **kw}


def human(text, cwd=""):
    return rec("user", cwd=cwd, origin={"kind": "human"}, message={"role": "user", "content": text})


def atext(text):
    return rec("assistant", message={"role": "assistant", "content": [{"type": "text", "text": text}]})


def write_transcript(path, lines):
    Path(path).write_text("﻿" + "\n".join(json.dumps(x) for x in lines), encoding="utf-8")


class MemoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.d = Path(self.tmp.name)
        self.mem = str(self.d / "mem")
        (self.d / "proj").mkdir()
        self.code = self.d / "proj" / "svc.py"
        self.code.write_text("import os\n\ndef parse_widget(x):\n    return x * 2\n\ndef other():\n    return 1\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def distill(self, lines, name="s1.jsonl", *extra):
        t = self.d / name
        write_transcript(t, lines)
        return main(["--dir", self.mem, "distill", str(t), *extra])

    def test_user_words_confirm_and_bom_utf8(self):
        cwd = str(self.d / "proj")
        self.distill([human("siempre usa tabs, nunca espacios, por favor áéí", cwd), atext("ok")])
        st = Store(self.mem)
        p = [i for i in st.items.values() if i.type == "preference"]
        self.assertEqual(len(p), 1)
        self.assertEqual((p[0].status, p[0].ev, p[0].origin["who"]), ("confirmed", "user", "user"))

    def test_bare_assent_approves_action_not_claim(self):
        cwd = str(self.d / "proj")
        self.distill([human("hacelo", cwd), atext("La base esta rota. Los backups estan vencidos. Borro los viejos ahora?"), human("si")])
        st = Store(self.mem)
        d = [i for i in st.items.values() if i.type == "decision"]
        self.assertEqual(len(d), 1)
        self.assertTrue(d[0].text.startswith("user approved:"))
        self.assertFalse([i for i in st.items.values() if "backups estan vencidos" in i.text and i.status == "confirmed"])

    def test_model_prose_never_confirmed_by_literal_but_located_answers_are(self):
        cwd = str(self.d / "proj")
        txt = "Causa: `parse_widget` en svc.py multiplica por dos porque ignora el offset."
        self.distill([human("mira esto", cwd), atext(txt)])
        st = Store(self.mem)
        c = [i for i in st.items.values() if "parse_widget" in i.text]
        self.assertEqual(len(c), 1)
        self.assertEqual((c[0].status, c[0].ev), ("proposed", ""))            # a literal in a file proves a location, not a claim
        _, body, _, _, hid = select(st, datetime.now(timezone.utc), max_tokens=500)
        self.assertEqual((body, hid["unverified"]), ([], 1))
        from vetgate.memory.anchors import Anchorer, lits_from
        an = Anchorer([cwd]).make("svc.py", 3, 4, lits_from("parse_widget doubles"))
        good = Item(type="fact", text="where: widget parsing => svc.py:3-4 parse_widget", key="nav:q1", anchors=[an], root=cwd.replace("\\", "/"),
                    origin={"t": "2026-01-09T00:00:00Z", "who": "model"}, last="2026-01-09T00:00:00Z", ttl=0)
        an2 = dict(an, lits=["ghost_helper"])
        bad = Item(type="fact", text="where: other => svc.py:3-4 ghost_helper", key="nav:q2", anchors=[an2], root=cwd.replace("\\", "/"),
                   origin={"t": "2026-01-09T00:00:00Z", "who": "model"}, last="2026-01-09T00:00:00Z", ttl=0)
        st.add(good)
        st.add(bad)
        st.save()
        main(["--dir", self.mem, "check", "--now", "2026-01-10T00:00:00Z"])
        st = Store(self.mem)
        self.assertEqual((st.items[good.id].status, st.items[good.id].ev), ("confirmed", "code"))
        self.assertEqual(st.items[bad.id].status, "proposed")

    def test_approvals_carry_no_model_text_and_load_only_when_relevant(self):
        cwd = str(self.d / "proj")
        self.distill([human("hacelo", cwd), atext("Los backups estan vencidos y son 40 GB. Borro los viejos ahora?"), human("si")])
        it = next(i for i in Store(self.mem).items.values() if i.type == "decision")
        self.assertEqual(it.why, "")
        _, body, _, _, _ = select(Store(self.mem), datetime.now(timezone.utc))
        self.assertEqual(body, [])

    def test_budget_never_exceeded(self):
        st = Store(self.mem)
        for i in range(60):
            st.add(Item(type="rule", text=f"rule number {i} says always do thing {i} with care and detail", status="confirmed", ev="user",
                        origin={"s": "x", "t": "2026-01-09T00:00:00Z", "who": "user"}, last="2026-01-09T00:00:00Z"))
        for n in (5, 40, 120, 400, 1200):
            hdr, body, total, _, _ = select(st, NOW, max_tokens=n)
            self.assertLessEqual(tok("\n".join([hdr, *body])), n)
            self.assertLessEqual(total, n)

    def test_check_invalidates_on_change_and_relocates_moved_block(self):
        st = Store(self.mem)
        from vetgate.memory.anchors import Anchorer
        an = Anchorer([str(self.d / "proj")]).make("svc.py", 3, 4)
        st.add(Item(type="fact", text="parse_widget doubles", status="confirmed", ev="tool", anchors=[an], root=str(self.d / "proj").replace("\\", "/"),
                    origin={"t": "2026-01-09T00:00:00Z", "who": "tool"}, last="2026-01-09T00:00:00Z"))
        st.save()
        self.assertEqual(main(["--dir", self.mem, "check", "--now", "2026-01-10T00:00:00Z"]), 0)
        self.assertEqual(Store(self.mem).items[next(iter(Store(self.mem).items))].stale, "")
        self.code.write_text("# new header\n# more\n" + self.code.read_text(encoding="utf-8"), encoding="utf-8")   # block moves down
        main(["--dir", self.mem, "check"])
        it = next(iter(Store(self.mem).items.values()))
        self.assertEqual((it.stale, it.anchors[0]["l"]), ("", [5, 6]))
        self.code.write_text("def parse_widget(x):\n    return x * 3\n", encoding="utf-8")                   # block changes
        main(["--dir", self.mem, "check"])
        self.assertTrue(next(iter(Store(self.mem).items.values())).stale.startswith("changed:"))
        st = Store(self.mem)
        _, body, _, _, hid = select(st, NOW)
        self.assertEqual(body, [])
        self.assertEqual(hid["stale"], 1)

    def test_expiry(self):
        st = Store(self.mem)
        st.add(Item(type="fact", text="rollout is at stage one", status="confirmed", ev="tool", ttl=2, vol=True,
                    origin={"t": "2026-01-01T00:00:00Z", "who": "tool"}, last="2026-01-01T00:00:00Z"))
        _, body, _, _, hid = select(st, NOW)
        self.assertEqual((body, hid["stale"]), ([], 1))

    def test_contradiction_flagged_and_proposed_loser_hidden(self):
        st = Store(self.mem)
        a = Item(type="rule", text="tickets close when the fix is in prod and the watchdog stays quiet", status="confirmed", ev="user",
                 origin={"t": "2026-01-09T00:00:00Z", "who": "user"}, last="2026-01-09T00:00:00Z")
        b = Item(type="rule", text="tickets never close when the fix is in prod and the watchdog stays quiet", origin={"t": "2026-01-10T00:00:00Z", "who": "model"},
                 last="2026-01-10T00:00:00Z")
        st.add(a)
        st.add(b)
        self.assertTrue(a.conflicts and b.conflicts)
        _, body, _, _, hid = select(st, NOW, include_proposed=True)
        self.assertEqual(hid["conflict-loser"], 1)
        self.assertEqual(len(body), 1)

    def test_known_text_is_not_duplicated(self):
        cwd = str(self.d / "proj")
        known = self.d / "CLAUDE.md"
        known.write_text("Answers must be short and the first line is the conclusion never context.\n", encoding="utf-8")
        self.distill([human("go", cwd), atext("Respuesta: the Answers must be short and the first line is the conclusion never context `x_y`.")], "k.jsonl",
                     "--known", str(known))
        self.assertFalse([i for i in Store(self.mem).items.values() if "Answers must be short" in i.text])

    def test_known_text_dedups_user_items_too(self):
        cwd = str(self.d / "proj")
        known = self.d / "CLAUDE2.md"
        known.write_text("Always keep answers short and put the conclusion in the first line please.\n", encoding="utf-8")
        self.distill([human("always keep answers short and put the conclusion in the first line please", cwd), atext("ok")], "u.jsonl", "--known", str(known))
        self.assertEqual([i for i in Store(self.mem).items.values() if i.type == "preference"], [])

    def test_quote_confirmation_is_strict(self):
        humans = ["yes please use it for the billing module and keep the old path for now thanks a lot", "ok"]
        item = "billing must use the new path only after migration"
        self.assertFalse(quote_confirms("yes", item, humans))                                   # short quote
        self.assertFalse(quote_confirms("use it", item, humans))
        self.assertFalse(quote_confirms("please use it for the billing module and keep the old path", "tax rounding is bankers rounding", humans))   # unrelated
        self.assertTrue(quote_confirms("use it for the billing module and keep the old path for now", "use it for the billing module and keep old path", humans))
        self.assertFalse(quote_confirms("us it for the billing module and keep the old path for now thanks", "use it for the billing module", humans))  # not word-bounded

    def test_import_never_confirms_rules_or_loose_quotes(self):
        cwd = str(self.d / "proj")
        t = self.d / "h.jsonl"
        write_transcript(t, [human("yes please use it for the billing module and keep the old path for now thanks a lot", cwd)])
        f = self.d / "imp.jsonl"
        f.write_text("\n".join(json.dumps(x) for x in [
            {"type": "rule", "text": "use it for the billing module and keep the old path", "quote": "use it for the billing module and keep the old path for now"},
            {"type": "decision", "text": "billing: use it, keep the old path", "quote": "yes"},
            {"type": "decision", "text": "use it for the billing module and keep the old path for now",
             "quote": "use it for the billing module and keep the old path for now"}]), encoding="utf-8")
        main(["--dir", self.mem, "import", str(f), "--transcript", str(t), "--root", str(self.d / "proj")])
        by = {i.type + str(i.text[:12]): i for i in Store(self.mem).items.values()}
        st = [i.status for i in Store(self.mem).items.values()]
        self.assertEqual(sorted(st), ["confirmed", "proposed", "proposed"])
        self.assertTrue(all(i.status == "proposed" for i in Store(self.mem).items.values() if i.type == "rule"))
        main(["--dir", self.mem, "confirm", next(i.id for i in Store(self.mem).items.values() if i.type == "rule")])
        self.assertTrue(any(i.type == "rule" and i.status == "confirmed" for i in Store(self.mem).items.values()))

    def test_show_for_path_ranks_anchored_first(self):
        st = Store(self.mem)
        from vetgate.memory.anchors import Anchorer
        an = Anchorer([str(self.d / "proj")]).make("svc.py", 3, 4)
        st.add(Item(type="fact", text="widget parsing lives here", status="confirmed", ev="tool", anchors=[an], root=str(self.d / "proj").replace("\\", "/"),
                    origin={"t": "2026-01-09T00:00:00Z", "who": "tool"}, last="2026-01-09T00:00:00Z"))
        st.add(Item(type="fact", text="unrelated infra gotcha about docker", status="confirmed", ev="tool",
                    origin={"t": "2026-01-09T00:00:00Z", "who": "tool"}, last="2026-01-09T00:00:00Z"))
        _, body, _, _, _ = select(st, NOW, for_="svc.py")
        self.assertEqual(len(body), 1)
        self.assertIn("widget", body[0])

    def test_graph_link_is_optional_and_names_symbol(self):
        from vetgate.cli import main as vg
        from vetgate.memory.anchors import Anchorer, GraphLink
        g = self.d / "gproj"
        g.mkdir()
        (g / "a.js").write_text("function alpha(x) {\n  return x + 1;\n}\nfunction beta() {\n  return alpha(2);\n}\n", encoding="utf-8")
        self.assertEqual("sym" in Anchorer([str(g)]).make("a.js", 4, 5), False)          # no graph: still works
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            vg(["graph", "build", str(g)])
        self.assertEqual(Anchorer([str(g)], GraphLink(str(g))).make("a.js", 4, 5).get("sym"), "beta")


if __name__ == "__main__":
    unittest.main()
