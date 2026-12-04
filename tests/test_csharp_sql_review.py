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


def sql_sev(body: str) -> dict[int, str]:
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "C.cs"
        p.write_text(HEAD + body + "}\n", encoding="utf-8")
        findings, _ = csharp.analyze(p, p.read_bytes(), ["security"], {})
        return {f["line"]: f["severity"] for f in findings if f["rule"] == "SQL_INJ"}


class CsharpSqlSeverityTests(unittest.TestCase):
    """SQL_INJ is high only when the SQL text can carry outside input; constant-only text is low."""

    def test_constant_only_interpolation_is_low(self):
        sev = sql_sev(
            "  public void A() {\n"
            "    var table = \"users\";\n"
            "    db.Database.ExecuteSqlRaw($\"DELETE FROM {table}\");\n"
            "  }\n")
        self.assertEqual(list(sev.values()), ["low"])

    def test_public_method_string_param_is_high(self):
        sev = sql_sev("  public void A(string t) { db.Database.ExecuteSqlRaw($\"DELETE FROM {t}\"); }\n")
        self.assertEqual(list(sev.values()), ["high"])

    def test_private_helper_called_only_with_literals_is_low(self):
        sev = sql_sev(
            "  private void Del(string t) { db.Database.ExecuteSqlRaw($\"DELETE FROM {t}\"); }\n"
            "  public void A() { Del(\"users\"); Del(\"orders\"); }\n")
        self.assertEqual(list(sev.values()), ["low"])

    def test_private_helper_called_with_request_data_is_high(self):
        sev = sql_sev(
            "  private void Del(string t) { db.Database.ExecuteSqlRaw($\"DELETE FROM {t}\"); }\n"
            "  public void A() { Del(Request.Query[\"t\"]); }\n")
        self.assertEqual(list(sev.values()), ["high"])

    def test_recursive_private_helper_stays_high(self):
        sev = sql_sev(
            "  private void Del(string t, int n) { db.Database.ExecuteSqlRaw($\"DELETE FROM {t}\"); if (n > 0) Del(t, n - 1); }\n"
            "  public void A() { Del(\"users\", 2); }\n")
        self.assertEqual(list(sev.values()), ["high"])

    def test_theory_inlinedata_param_is_low(self):
        sev = sql_sev(
            "  [Theory]\n  [InlineData(\"users\")]\n"
            "  public void A(string t) { db.Database.ExecuteSqlRaw($\"DELETE FROM {t}\"); }\n")
        self.assertEqual(list(sev.values()), ["low"])

    def test_dto_member_concat_in_public_method_is_high(self):
        sev = sql_sev(
            "  public void Find(UserFilter f, SqlConnection c) { new SqlCommand(\"SELECT * FROM u WHERE n = '\" + f.Name + \"'\", c); }\n")
        self.assertEqual(list(sev.values()), ["high"])

    def test_nested_member_concat_in_public_method_is_high(self):
        sev = sql_sev(
            "  public void Find(UserFilter f, SqlConnection c) { new SqlCommand(\"SELECT * FROM u WHERE n = '\" + f.Inner.X + \"'\", c); }\n")
        self.assertEqual(list(sev.values()), ["high"])

    def test_int_and_guid_params_stay_low(self):
        for typ in ("int", "Guid", "int?", "long"):
            sev = sql_sev(f"  public void A({typ} id, SqlConnection c) {{ new SqlCommand(\"SELECT * FROM u WHERE id = \" + id, c); }}\n")
            self.assertEqual(list(sev.values()), ["low"], typ)

    def test_same_file_enum_param_stays_low(self):
        sev = sql_sev(
            "  enum Kind { A, B }\n"
            "  public void A(Kind k, SqlConnection c) { new SqlCommand(\"SELECT * FROM u WHERE k = \" + k, c); }\n")
        self.assertEqual(list(sev.values()), ["low"])

    def test_constant_only_concat_stays_low(self):
        sev = sql_sev(
            "  public void A(UserFilter f, SqlConnection c) { var t = \"users\"; new SqlCommand(\"SELECT * FROM \" + t, c); }\n")
        self.assertNotIn("high", sev.values())

    def test_private_helper_fed_a_dto_member_is_high(self):
        sev = sql_sev(
            "  private void Run(string t, SqlConnection c) { new SqlCommand(\"SELECT * FROM u WHERE n = '\" + t + \"'\", c); }\n"
            "  public void A(UserFilter f, SqlConnection c) { Run(f.Name, c); }\n")
        self.assertEqual(list(sev.values()), ["high"])


class LiteralFlowSeverityTests(unittest.TestCase):
    """fixtures/csharp/sql_literal_flow_test_fixture.cs: which hits are high (the fixture runner ignores severity)."""

    def test_fixture_severities(self):
        fx = ROOT / "fixtures" / "csharp" / "sql_literal_flow_test_fixture.cs"
        findings, _ = csharp.analyze(fx, fx.read_bytes(), ["security"], {})
        sev = {f["line"]: f.get("severity", "high") for f in findings if f["rule"] == "SQL_INJ"}
        checked = 0
        for ln, text in enumerate(fx.read_text(encoding="utf-8").splitlines(), start=1):
            if "EXPECT: SQL_INJ" in text:
                self.assertEqual(sev.get(ln), "low" if "(low" in text else "high", f"line {ln}: {text.strip()}")
                checked += 1
        self.assertGreaterEqual(checked, 10)


if __name__ == "__main__":
    unittest.main()
