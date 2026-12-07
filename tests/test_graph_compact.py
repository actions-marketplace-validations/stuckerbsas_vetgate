"""Compact graph output: long column lists, legend after truncation, `none` with a hint."""
import sqlite3
import types
import unittest

from vetgate.graph import fmt, xquery
from vetgate.graph.cli import none_table, none_tests


class ColsText(unittest.TestCase):
    def tearDown(self):
        xquery.COLS_FULL = False

    def test_long_list_is_cut(self):
        cols = ",".join(f"c{i}" for i in range(23))
        self.assertEqual(xquery.cols_text(cols), "(c0,c1,c2,+20)")
        self.assertEqual(xquery.cols_text(cols + "~"), "(c0,c1,c2,+20)~")

    def test_short_list_kept(self):
        self.assertEqual(xquery.cols_text("a,b,c,d"), "(a,b,c,d)")
        self.assertEqual(xquery.cols_text(""), "")

    def test_full_flag(self):
        xquery.COLS_FULL = True
        cols = ",".join(f"c{i}" for i in range(23))
        self.assertEqual(xquery.cols_text(cols), "(" + cols + ")")


class LegendAfterBudget(unittest.TestCase):
    def test_clipped_ref_drops_from_legend(self):
        sym = {"path": "a/One.cs", "start": 1, "end": 9, "kind": "method", "name": "M", "qname": "One.M", "sig": "M()"}
        outs = [fmt.ref({"path": f"b/F{i}.cs", "qname": "X" * 40}) for i in range(6)]
        text = fmt.render([fmt.item(sym, outs=outs)], "c", max_tokens=60)
        for line in text.splitlines():
            if line.startswith("F") and "=" in line:
                fid = line.split("=")[0]
                body = text.split(line, 1)[1]
                self.assertTrue(f"@{fid}" in body or f"{fid}:" in body, f"{fid} in legend but never used:\n{text}")

    def test_full_answer_keeps_legend(self):
        sym = {"path": "a/One.cs", "start": 1, "end": 9, "kind": "method", "name": "M", "qname": "One.M", "sig": "M()"}
        text = fmt.render([fmt.item(sym, outs=[fmt.ref({"path": "b/Two.cs", "qname": "Two.N"})])], "c", max_tokens=800)
        self.assertIn("F1=a/One.cs", text)
        self.assertIn("F2=b/Two.cs", text)


class NoneHints(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE x_tab(id INTEGER, name TEXT)")
        self.db.execute("CREATE TABLE symbols(id INTEGER, name TEXT, is_test INTEGER)")

    def test_table(self):
        self.assertEqual(none_table(self.db, "pedido"), "none (0 tables in graph)")
        self.db.executemany("INSERT INTO x_tab VALUES(?,?)", [(1, "portal_users"), (2, "orders"), (3, "order_items")])
        self.assertIn("closest: orders", none_table(self.db, "ordres"))
        self.assertTrue(none_table(self.db, "pedido").startswith("none (3 tables"))

    def test_tests(self):
        a = types.SimpleNamespace(target="AuthEndpoints", file=None, diff=None, all=False)
        self.assertEqual(none_tests(self.db, a), "none (0 tests in graph)")
        self.db.executemany("INSERT INTO symbols VALUES(?,?,?)", [(1, "LoginTest", 1), (2, "Login", 0)])
        self.assertEqual(none_tests(self.db, a), "none (no symbol 'AuthEndpoints': where AuthEndpoints)")
        a.target = "Auth.Login"
        self.assertEqual(none_tests(self.db, a), "none (1 tests in graph; none reach it)")


if __name__ == "__main__":
    unittest.main()
