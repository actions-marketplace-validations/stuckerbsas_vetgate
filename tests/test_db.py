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
        self.assertEqual(sev(ms, "DB_RLS_MISSING"), {"medium"})  # security policy used elsewhere
        # users.password (framework hash column) is low; *_plain / card / SSN stay medium
        lines = {f["source"].split()[0]: f["severity"] for f in pg if f["rule"] == "DB_PLAINTEXT_SENSITIVE_COLUMN"}
        self.assertEqual(lines["pg_contacts.password"], "low")
        self.assertEqual(lines["pg_contacts.password_plain"], "medium")
        self.assertEqual(lines["pg_contacts.ssn"], "medium")
        self.assertEqual(lines["pg_contacts.card_number"], "medium")
        self.assertEqual(lines["pg_contacts.api_token"], "low")
        ms_lines = {f["source"].split()[0]: f["severity"] for f in ms if f["rule"] == "DB_PLAINTEXT_SENSITIVE_COLUMN"}
        self.assertEqual(ms_lines["ms_customers.pwd"], "low")
        self.assertEqual(ms_lines["ms_customers.credit_card"], "medium")

    def _rls(self, files: dict, target: str):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for name, text in files.items():
                (d / name).write_text(text, encoding="utf-8")
            return [x for x in scan(d / target) if x["rule"] == "DB_RLS_MISSING"]

    def test_rls_used_elsewhere_is_medium(self):
        f = self._rls({"001.sql": "CREATE TABLE a (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);\n"
                                  "CREATE TABLE b (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);\n",
                       "002.sql": "ALTER TABLE a ENABLE ROW LEVEL SECURITY;\n"}, "001.sql")
        self.assertEqual([(x["severity"], x["source"]) for x in f], [("medium", "table b has tenant column tenant_id")])

    def test_rls_used_elsewhere_but_documented_is_low(self):
        f = self._rls({"001.sql": "CREATE TABLE a (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);\n"
                                  "ALTER TABLE a ENABLE ROW LEVEL SECURITY;\n",
                       "002.sql": "-- no RLS: lookup table shared by every tenant\n"
                                  "CREATE TABLE b (id uuid PRIMARY KEY, tenant_id uuid NOT NULL);\n"}, "002.sql")
        self.assertEqual(sev(f, "DB_RLS_MISSING"), {"low"})

    def test_unresolved_dynamic_rls_loop_counts_as_rls_use(self):
        f = self._rls({"001.sql": "CREATE TABLE a (id uuid PRIMARY KEY, org_id uuid NOT NULL);\n"
                                  "DO $$ DECLARE t text; BEGIN FOR t IN SELECT tablename FROM pg_tables LOOP\n"
                                  "  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);\n"
                                  "END LOOP; END $$;\n"}, "001.sql")
        self.assertEqual(sev(f, "DB_RLS_MISSING"), {"medium"})

    def test_no_rls_anywhere_is_one_low_summary(self):
        f = self._rls({"001.sql": "CREATE TABLE a (id uuid PRIMARY KEY, customer_id uuid NOT NULL);\n"
                                  "CREATE TABLE b (id uuid PRIMARY KEY, org_id uuid NOT NULL);\n"
                                  "CREATE TABLE c (id uuid PRIMARY KEY, org_id uuid NOT NULL);\n"}, "001.sql")
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0]["severity"], f[0]["line"]), ("low", 1))
        self.assertIn("2 other tenant tables", f[0]["source"])
        self.assertIn("recommend enabling RLS", f[0]["guard"])

    def test_cross_file_and_rls_low_without_any_policy(self):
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
            self.assertEqual(sev(f, "DB_RLS_MISSING"), {"low"})  # schema uses no RLS anywhere: advisory only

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

    def test_dynamic_rls_loop_with_values_and_percent_s(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "001.sql"
            p.write_text(
                "CREATE SCHEMA ms;\n"
                "CREATE TABLE ms.orders (id uuid PRIMARY KEY, customer_id uuid NOT NULL);\n"
                "DO $$\nDECLARE t RECORD;\nBEGIN\n"
                "  FOR t IN SELECT * FROM (VALUES ('ms.orders', 'customer_id')) AS v(tbl, col) LOOP\n"
                "    EXECUTE format('ALTER TABLE %s ENABLE ROW LEVEL SECURITY', t.tbl);\n"
                "  END LOOP;\nEND $$;\n", encoding="utf-8")
            self.assertNotIn("DB_RLS_MISSING", {f["rule"] for f in scan(p)})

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
