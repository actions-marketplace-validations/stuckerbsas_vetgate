"""DB schema pack: severities, cross-file aggregation, dialect detection, suppressions."""
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate.core import finalize  # noqa: E402
from vetgate.languages import db  # noqa: E402
from vetgate.languages.db.parser import detect_dialect  # noqa: E402

ALL = ["security", "quality", "practices"]


def scan(path: Path, **opts):
    src = path.read_bytes()
    findings, _ = db.analyze(path, src, ALL, opts)
    return finalize(path, findings, "low", src)


def sev(findings, rule, line=None):
    return {f["severity"] for f in findings if f["rule"] == rule and (line is None or f["line"] == line)}


class DbTests(unittest.TestCase):
    def test_fixture_severities(self):
        pg = scan(ROOT / "fixtures" / "db" / "postgres_fixture.sql")
        self.assertEqual(sev(pg, "DB_RLS_MISSING"), {"medium"})  # schema relies on RLS, this table is the outlier
        self.assertEqual(sev(pg, "DB_NO_PRIMARY_KEY"), {"medium", "low"})  # low = has a unique index
        ms = scan(ROOT / "fixtures" / "db" / "mssql_fixture.sql")
        self.assertIn("high", sev(ms, "DB_EXCESSIVE_GRANT"))
        self.assertEqual(sev(ms, "DB_FK_NO_INDEX"), {"low"})

    def test_cross_file_and_rls_blocks_without_policies(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "001_init.sql").write_text(
                "CREATE TABLE orgs (id uuid PRIMARY KEY);\n"
                "CREATE TABLE items (id uuid, org_id uuid NOT NULL REFERENCES orgs(id));\n", encoding="utf-8")
            (d / "002_later.sql").write_text(
                "ALTER TABLE items ADD PRIMARY KEY (id);\nCREATE INDEX ix_items_org ON items (org_id);\n",
                encoding="utf-8")
            f = scan(d / "001_init.sql")
            rules = {x["rule"] for x in f}
            self.assertNotIn("DB_NO_PRIMARY_KEY", rules)
            self.assertNotIn("DB_FK_NO_INDEX", rules)
            self.assertEqual(sev(f, "DB_RLS_MISSING"), {"medium"})  # tenant table without RLS blocks

    def test_suppression_with_sql_comment(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.sql"
            p.write_text("CREATE TABLE t (x int); -- vetgate-ignore: DB_NO_PRIMARY_KEY\n", encoding="utf-8")
            self.assertEqual(scan(p), [])

    def test_dialect(self):
        self.assertEqual(detect_dialect("CREATE TABLE t (id uuid DEFAULT gen_random_uuid(), j jsonb);"), "postgres")
        self.assertEqual(detect_dialect("CREATE TABLE dbo.t (id UNIQUEIDENTIFIER, n NVARCHAR(5))\nGO\n"), "mssql")


if __name__ == "__main__":
    unittest.main()
