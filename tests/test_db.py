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

    def test_superseded_legacy_dialect_tree_is_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "legacy").mkdir()
            (d / "postgres").mkdir()
            names = [f"t{i}" for i in range(6)]
            (d / "legacy" / "001_old.sql").write_text("".join(
                f"CREATE TABLE dbo.{n} (id INT, organization_id UNIQUEIDENTIFIER NULL, n NVARCHAR(10))\nGO\n"
                for n in names), encoding="utf-8")
            (d / "postgres" / "001_port.sql").write_text("".join(
                f"CREATE TABLE {n} (id uuid PRIMARY KEY, organization_id uuid NOT NULL, n text);\n"
                for n in names + ["extra"]), encoding="utf-8")
            files = [d / "legacy" / "001_old.sql", d / "postgres" / "001_port.sql"]
            self.assertEqual(scan(files[0], db_files=files), [])  # ported to PostgreSQL: not applied any more
            self.assertIn("DB_RLS_MISSING", {f["rule"] for f in scan(files[1], db_files=files)})

    def test_table_comment_documents_hashed_column(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "s.sql"
            p.write_text("CREATE TABLE owners (id uuid PRIMARY KEY, owner_token text NOT NULL, challenge_token text);\n"
                         "COMMENT ON TABLE owners IS 'owner_token = salted SHA-256 of the UPN';\n", encoding="utf-8")
            self.assertNotIn("DB_PLAINTEXT_SENSITIVE_COLUMN", {f["rule"] for f in scan(p)})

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
