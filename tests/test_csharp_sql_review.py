"""Regression: per-call FromSql decision and exact helper-call exemption (security review follow-up)."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate.languages import csharp  # noqa: E402

HEAD = "using Microsoft.EntityFrameworkCore;\nclass C : Controller {\n  Db db;\n"


def sql_lines(body: str) -> set[int]:
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "C.cs"
        p.write_text(HEAD + body + "}\n", encoding="utf-8")
        findings, _ = csharp.analyze(p, p.read_bytes(), ["security"], {})
        return {f["line"] for f in findings if f["rule"] == "SQL_INJ"}


class CsharpSqlReviewTests(unittest.TestCase):
    def test_fromsql_string_concat_flagged_even_if_file_mentions_formattablestring(self):
        lines = sql_lines(
            "  // FormattableString is used elsewhere\n"
            "  public object A(string q) { return db.Users.FromSql(\"SELECT * FROM u WHERE n = '\" + q + \"'\"); }\n")
        self.assertIn(5, lines)

    def test_fromsql_interpolated_is_parameterized(self):
        self.assertEqual(sql_lines("  public object A(string q) { return db.Users.FromSql($\"SELECT * FROM u WHERE n = {q}\"); }\n"), set())

    def test_helper_call_with_member_access_is_not_exempt(self):
        lines = sql_lines(
            "  static string Cols() { return \"id, name\"; }\n"
            "  public object A(string q) { return db.Users.FromSqlRaw(\"SELECT \" + Cols().Replace(\"id\", q) + \" FROM u\"); }\n")
        self.assertIn(5, lines)


if __name__ == "__main__":
    unittest.main()
