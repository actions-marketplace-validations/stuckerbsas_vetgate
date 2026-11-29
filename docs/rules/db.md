# DB schema rules (`db` pack)

Files: `.sql` (DDL scripts and migrations). Dialects: T-SQL (SQL Server / Azure SQL) and PostgreSQL, detected
per file from syntax hints outside comments and strings (`GO`, `NVARCHAR`, `UNIQUEIDENTIFIER`, `IDENTITY(` vs
`$$`, `::`, `jsonb`, `timestamptz`, `gen_random_uuid()`...). Files without hints join the majority dialect.
Rule ids are the same in both dialects; the `reason` starts with `[T-SQL]` or `[PostgreSQL]`.

Focuses: `security`, `practices`, `quality` (no `debug`).

## How the schema is built

- No grammar: a scanner masks comments and string literals, splits statements on `;`, `GO` lines and top-level
  DDL keywords, then regexes read `CREATE TABLE`, `ALTER TABLE` (ADD / ALTER COLUMN / DROP COLUMN / RENAME,
  ENABLE/FORCE ROW LEVEL SECURITY), `CREATE INDEX`, `CREATE POLICY`, `CREATE/ALTER SECURITY POLICY`, `DROP TABLE`,
  `GRANT`, `ALTER ROLE ... ADD MEMBER`, `sp_addrolemember`, `ALTER ROLE ... SUPERUSER`.
- Anonymous `DO $$ ... $$` blocks and `EXEC('...')` / `EXEC sp_executesql N'...'` / `EXECUTE '...'` literals are
  parsed too. Function and procedure bodies are not (they run later).
- Dynamic RLS loops (`EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t)`) count for every table
  named as a string literal in that file.
- **Cross-file:** one model per dialect from every `.sql` file of the scan (full CLI scans), or, per file (hook,
  `--diff`), from the file's directory plus the other schema folders next to it (`sql/`, `migrations/`,
  `postgres/`... up to two levels). Files run in migration order (numeric prefix, then name). A PK, index or
  policy added by a later `ALTER` / `CREATE INDEX` in another file counts, in either file order.
  `CREATE TABLE IF NOT EXISTS` on an existing table is a no-op. Temp tables, `#temp`, `PARTITION OF`,
  `CREATE TABLE ... AS` are skipped.
- Suppress with a SQL comment: `-- vetgate-ignore: DB_FK_NO_INDEX`.

## Security

| Rule | Severity | Flags | Safe |
|---|---|---|---|
| DB_RLS_MISSING | medium / low | table with `tenant_id`, `org_id`, `organization_id`, `customer_id`, `company_id`, `workspace_id` and no RLS (PG: `ENABLE ROW LEVEL SECURITY` or `CREATE POLICY ... ON t`; T-SQL: `CREATE SECURITY POLICY ... ADD FILTER PREDICATE ... ON t`). **medium** (blocks) only when the schema already uses RLS on at least one table (any `ENABLE ROW LEVEL SECURITY`, `CREATE POLICY`, SQL Server security policy, dynamic RLS loops included) and the migration does not document the decision (`-- no RLS: <reason>`, `without RLS`; then low). When the schema uses no RLS anywhere (an ORM app that filters in code), **one low finding per schema** on the first tenant table (migration order), naming how many other tenant tables there are and recommending RLS, instead of one per table. `customer_id` stays a tenant column | a policy on the table |
| DB_EXCESSIVE_GRANT | high / medium | write/DDL privileges `TO PUBLIC` (high), `SELECT ... TO PUBLIC` (medium), `GRANT ALL` on tables to a user (medium), `CONTROL` on database/schema (high), membership in `db_owner`, `sysadmin`, `db_ddladmin`, `db_securityadmin`, `postgres`, `rds_superuser`, `azure_pg_admin`, `pg_write_all_data`..., `ALTER ROLE x SUPERUSER` (high) | specific DML grants; `USAGE`/`EXECUTE`/`CONNECT` to PUBLIC; `GRANT ALL` on sequences/functions; grantees that are migration/admin principals (`*migrat*`, `*admin*`, `*owner*`, `dba`, `deploy`, `flyway`, `liquibase`), `dbo`, `postgres`, `sa` |
| DB_PLAINTEXT_SENSITIVE_COLUMN | medium / low | text-typed column whose name ends with `password`, `passwd`, `pwd`, `passphrase`, `ssn`, `cvv`, `card_number`, `credit_card`... (medium; a column named exactly `password` / `passwd` / `pwd` is low, since frameworks keep the hash there; `password_plain` / `*_plaintext` / `*_raw` stay medium) or `secret`, `token`, `api_key`, `private_key`, `client_secret`, `access_token`, `refresh_token`... (low) | `*_hash`, `hashed_*`, `*_encrypted`, `*_enc`; `bytea` / `varbinary`; Always Encrypted (`ENCRYPTED WITH`); a comment on the line saying hash/bcrypt/encrypted/DPAPI/Key Vault; a CHECK enforcing an envelope (`col LIKE 'ENC:%'`); `COMMENT ON COLUMN ... 'encrypted'`; non-secret tokens (`delta_token`, `page_token`, `token_type`, `secret_name`) |
| DB_COUPON_NO_UNIQUE | low | coupon / voucher / promo redemption table (`*_redemptions`, `*_usages`, `*_uses`, `*_claims`) with no UNIQUE covering a coupon / code column plus a user / customer / account / order column, or the code alone ([payments.md](payments.md)) | `UNIQUE (coupon_id, user_id)`, `CREATE UNIQUE INDEX ... (voucher_id, user_id)`, `UNIQUE (code)`, composite PK (any migration) |

## Practices / quality

| Rule | Severity | Flags | Safe |
|---|---|---|---|
| DB_NO_PRIMARY_KEY | medium / low | `CREATE TABLE` with no PK inline, as a constraint, or added later. low when the table has a UNIQUE index/constraint or is `PARTITION BY` | any PK; scratch tables (`tmp`, `temp`, `staging`, `backup`, `old`) |
| DB_FK_NO_INDEX | low | FK columns not the leading columns of any index, PK or UNIQUE (neither engine indexes FKs automatically) | `CREATE INDEX` on the FK columns (any file) |
| DB_NULLABLE_KEY_COLUMN | low | nullable tenant column, `created_at` / `created_on`, or single-column FK `*_id` | `NOT NULL` (incl. later `ALTER COLUMN ... SET NOT NULL`); optional FKs (`parent_*`, `previous_*`, `assigned_*`, `*_by`...) |
| DB_REPEATED_COLUMNS | low | 3+ numbered columns with the same stem (`phone1..3`, `address1..3`) | `address_line1/2`, `ipv4/ipv6` (only 2) |
| DB_LIST_IN_COLUMN | low | text column named `*_ids`, `*_list`, `*_csv`, `tags`, `roles`, `emails`... | arrays (`text[]`, `uuid[]`), `json`/`jsonb` |

## Calibration

- A private codebase with ~1,500 `.sql` files (legacy T-SQL schema + ~1,200 PostgreSQL migrations): 0 medium+.
  Low findings: RLS missing 32 (27 on the legacy T-SQL schema, which only covered a few tables; 5 PG tables
  where the migration documents "no RLS" on purpose), FK without index 251, nullable key columns 152, plaintext
  secrets/tokens 14 (HMAC api secrets, machine secrets, invite tokens), lists in text columns 4, missing PK 1
  (unique partial indexes instead).
- Remaining design limits: no view/function analysis, no column-level RLS, tenant isolation done in the app is
  not visible here (hence low without RLS in the schema).

## Legacy trees in another dialect
When a folder of one dialect (e.g. old T-SQL migrations) has most of its tables re-created in the other dialect
(its PostgreSQL port), and the other has more tables, that tree is treated as superseded and not reported:
its findings would duplicate a schema that is no longer applied. Table comments that document a column
(`COMMENT ON TABLE t IS 'owner_token = salted SHA-256 ...'`) count as protection; `challenge_token` (public DNS
TXT value) is not a secret.
