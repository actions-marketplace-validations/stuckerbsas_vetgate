"""DB schema rules over the cross-file Model (see parser.py)."""
import re
from collections import defaultdict
from pathlib import Path

from ...core import make_finding
from .parser import Model, migration_order

TENANT_RE = re.compile(r"^(?:tenant|org|organization|organisation|customer|company|workspace)_?id$")
TEXT_TYPES = re.compile(r"^(?:n?char|n?varchar|varchar2|character(?:\s+varying)?|n?text|citext|string|clob|sysname)\b")
LIST_TYPES = TEXT_TYPES
SECRET_STRONG = {"password", "passwd", "pwd", "passphrase", "ssn", "cvv", "cvc", "cardnumber", "creditcard",
                 "card_number", "credit_card", "cc_number", "card_no", "social_security_number", "pan_number"}
SECRET_WEAK = {"secret", "token", "api_key", "apikey", "private_key", "client_secret", "refresh_token",
               "access_token", "otp_secret", "totp_secret", "signing_key", "secret_key"}
FRAMEWORK_PASSWORD_COLS = [["password"], ["passwd"], ["pwd"]]
PROTECTED_TOKENS = {"hash", "hashed", "digest", "encrypted", "enc", "cipher", "ciphertext", "salt", "protected",
                    "sealed", "masked", "fingerprint", "last4", "hmac", "kv", "vault", "ref"}
NON_SECRET_PREFIX = {"delta", "continuation", "page", "paging", "next", "sync", "skip", "cursor", "change", "resume",
                     "csrf", "push", "device", "registration", "challenge"}
PLAIN_SUFFIX = {"value", "plain", "plaintext", "raw", "clear", "text"}
PROTECT_COMMENT = re.compile(r"(?i)hash|bcrypt|argon|scrypt|pbkdf|encrypt|cipher|dpapi|protected|key\s*vault|sha-?\d+")
CREATED_RE = re.compile(r"^(?:created|inserted)(?:_?(?:at|on|date|utc|time))?$")
OPTIONAL_FK = re.compile(r"^(?:parent|previous|prev|replaced|superseded|last|default|approved|reviewed|assigned|deleted|"
                         r"modified|updated|resolved|closed|merged|canceled|cancelled|revoked|primary|current|latest|"
                         r"source|target|related|linked|original|reference)_|_by(?:_id)?$")
LIST_NAME = re.compile(r"(?:_ids|_list|_csv)$|(?:^|_)(?:tags|categories|roles|emails|phones|recipients|keywords|labels|permissions)$")
REPEAT_RE = re.compile(r"^(.*?[a-z])_?(\d{1,2})$")
SCRATCH_TABLE = re.compile(r"(?:^|_)(?:tmp|temp|staging|stage|bak|backup|old|scratch)(?:_|$|\d)")
WRITE_PRIVS = re.compile(r"(?i)\b(ALL|INSERT|UPDATE|DELETE|TRUNCATE|CONTROL|ALTER|CREATE|REFERENCES|TAKE\s+OWNERSHIP)\b")
ADMIN_ROLES = {"db_owner", "sysadmin", "db_securityadmin", "db_ddladmin", "superuser", "postgres", "rds_superuser",
               "azure_pg_admin", "cloudsqlsuperuser", "pg_write_all_data", "pg_execute_server_program",
               "pg_write_server_files", "pg_read_server_files"}
DBA_PRINCIPALS = {"dbo", "postgres", "sa"}
# migration / admin principals are expected to own the schema; least privilege is about the app user
DBA_NAME_RE = re.compile(r"(?i)migrat|admin|owner|\bdba\b|deploy|flyway|liquibase|schema_?manager|ddl")

# a migration that documents "no RLS" on purpose is a design decision, not an oversight -> low
NO_RLS_DECISION = re.compile(r"(?i)\bno\s+RLS\b|\bwithout\s+RLS\b|\bRLS\s*:\s*none\b|\bno\s+row[- ]level\s+security\b")
# coupon / voucher redemption tables: one row per use, so a missing UNIQUE lets parallel requests redeem twice
COUPON_TABLE = re.compile(r"(?i)coupon|voucher|promo")
REDEMPTION_TABLE = re.compile(r"(?i)redemption|redeem|usage|_uses?$|_used$|uses$|claim")
COUPON_COL = re.compile(r"(?i)^(?!.*(?:redemption|redeem|usage|claim|_uses?_|uses?_?id$)).*(?:coupon|voucher|promo|code)")
USER_COL = re.compile(r"(?i)user|customer|account|member|client|buyer|profile|order")
FOCUS_OF = {"DB_RLS_MISSING": "security", "DB_EXCESSIVE_GRANT": "security", "DB_PLAINTEXT_SENSITIVE_COLUMN": "security",
            "DB_COUPON_NO_UNIQUE": "security",
            "DB_NO_PRIMARY_KEY": "practices", "DB_FK_NO_INDEX": "practices", "DB_NULLABLE_KEY_COLUMN": "quality",
            "DB_REPEATED_COLUMNS": "quality", "DB_LIST_IN_COLUMN": "quality"}


def _tokens(name: str) -> list[str]:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    return [t for t in name.split("_") if t]


def _sensitive(name: str) -> str | None:
    """'strong' / 'weak' when the column name ends with a sensitive word, else None."""
    toks = _tokens(name)
    if not toks or set(toks) & PROTECTED_TOKENS:
        return None
    if len(toks) > 1 and toks[-1] in PLAIN_SUFFIX:
        toks = toks[:-1]
    for n in (3, 2, 1):
        tail = "_".join(toks[-n:])
        if len(toks) >= n and (tail in SECRET_STRONG or tail.replace("_", "") in SECRET_STRONG):
            return "strong"
    for n in (2, 1):
        tail = "_".join(toks[-n:])
        if len(toks) >= n and tail in SECRET_WEAK:
            if len(toks) > n and toks[-n - 1] in NON_SECRET_PREFIX:
                return None
            return "weak"
    return None


def _protected_elsewhere(model, table: str, col: str) -> bool:
    """Encryption declared outside the column line: a CHECK that enforces an encrypted envelope
    (col LIKE 'ENC:%'), a constraint named *col*_envelope/_encrypted, or COMMENT ON COLUMN ... 'encrypted'."""
    c = re.escape(col)
    pats = [rf"(?is)\b{c}\b[^;]{{0,40}}\bLIKE\s+'(?:ENC|enc|v\d|\$2[aby]?\$|\$argon)",
            rf"(?i)\b\w*{c}\w*_(?:envelope|encrypted|enc)\b",
            rf"(?is)\bCOMMENT\s+ON\s+COLUMN\s+(?:\w+\.)*{c}\s+IS\s+'[^']*(?:encrypt|hash|cipher|envelope)",
            # COMMENT ON TABLE that documents the column: "owner_token = salted SHA-256 ..."
            rf"(?is)\bCOMMENT\s+ON\s+TABLE\s+[^;]*?\b{c}\b\s*(?:=|is|:)[^;.]{{0,80}}(?:hash|sha-?\d|encrypt|hmac|bcrypt|argon)"]
    return any(re.search(p, text) for text in model.comments.values() if col in text for p in pats)


def _covered(cols: list[str], indexes: list[list[str]]) -> bool:
    k = len(cols)
    return any(len(ix) >= k and set(ix[:k]) == set(cols) for ix in indexes)


def _f(rule, file, line, severity, dialect, **kw):
    f = make_finding(rule, line, severity=severity, **kw)
    f["module"] = f"db-{FOCUS_OF[rule]}"
    f["language"] = "db"
    f["_file"] = file
    if dialect:
        f["reason"] = f"[{'PostgreSQL' if dialect == 'postgres' else 'T-SQL'}] " + f["reason"]
    return f


def _rls_missing(model: Model) -> list[dict]:
    """DB_RLS_MISSING. The schema already uses RLS somewhere (any ENABLE ROW LEVEL SECURITY / CREATE POLICY / SQL
    Server security policy, dynamic loops included): each tenant table without a policy is an outlier -> medium,
    or low when its migration documents the decision ("no RLS"). The schema uses no RLS at all (typical for an
    ORM app that filters in code): one low summary on the first tenant table recommending RLS, not one per table."""
    d = model.dialect
    how = ("ALTER TABLE ... ENABLE ROW LEVEL SECURITY + CREATE POLICY" if d == "postgres" else
           "CREATE SECURITY POLICY ... ADD FILTER PREDICATE" if d == "mssql" else
           "ENABLE ROW LEVEL SECURITY + CREATE POLICY / SQL Server security policy")
    missing = []
    for t in model.tables.values():
        tenant = [c for c in t.cols if TENANT_RE.match(c)]
        if t.created and tenant and t.name not in model.rls:
            opted_out = bool(NO_RLS_DECISION.search(model.comments.get(t.file, "")))
            missing.append((t, tenant[0], opted_out))
    if model.rls_used:
        return [_f("DB_RLS_MISSING", t.file, t.line, "low" if opted_out else "medium", d,
                   source=f"table {t.name} has tenant column {col}",
                   guard=f"no row-level security policy ({how})",
                   sink="cross-tenant reads/writes on this table",
                   reason="Other tables in this schema use row-level security, but this tenant table has no policy, "
                          "so one missing WHERE in the app leaks other tenants' rows. Add a policy, or document the "
                          "decision in the migration (-- no RLS: <why>).")
                for t, col, opted_out in missing]
    todo = sorted((x for x in missing if not x[2]), key=lambda x: (migration_order(Path(x[0].file)), x[0].line))
    if not todo:
        return []
    t, col, _ = todo[0]
    others = f" and {len(todo) - 1} other tenant table{'s' if len(todo) > 2 else ''}" if len(todo) > 1 else ""
    return [_f("DB_RLS_MISSING", t.file, t.line, "low", d,
               source=f"table {t.name} (tenant column {col}){others}",
               guard="schema has no row-level security; recommend enabling RLS on tenant tables "
                     f"({how}) so a missing WHERE fails closed",
               sink="cross-tenant reads/writes on tenant tables",
               reason="Tenant isolation depends only on every query filtering by tenant. Reported once per schema "
                      "(this table is the first of the tenant tables): adopting RLS makes a forgotten WHERE fail "
                      "closed instead of leaking other tenants' rows.")]


def evaluate(model: Model, focuses: list[str]) -> list[dict]:
    out = []
    d = model.dialect
    want = set(focuses)
    if "security" in want:
        out += _rls_missing(model)
    for t in model.tables.values():
        cols = t.cols
        if "security" in want and t.created and COUPON_TABLE.search(t.name) and REDEMPTION_TABLE.search(t.name):
            ok = any(any(COUPON_COL.search(c) for c in u) and (len(u) == 1 or any(USER_COL.search(c) for c in u))
                     for u in t.uniques)
            if not ok:
                out.append(_f("DB_COUPON_NO_UNIQUE", t.file, t.line, "low", d,
                              source=f"redemption table {t.name}",
                              guard="no UNIQUE (coupon_id, user_id) / UNIQUE (code) constraint or unique index",
                              sink="coupon redemptions",
                              reason="Without a unique constraint, two parallel redemptions of the same coupon by the "
                                     "same user both insert; the database is the last line of defense against the "
                                     "check-then-insert race. Add UNIQUE (coupon_id, user_id) (or UNIQUE (code) for "
                                     "single-use codes) and handle the duplicate-key error."))
        if "security" in want:
            for c in cols.values():
                if c.computed or c.encrypted or not TEXT_TYPES.match(c.type):
                    continue
                kind = _sensitive(c.name)
                if not kind or PROTECT_COMMENT.search(c.comment) or _protected_elsewhere(model, t.name, c.name):
                    continue
                # a column named exactly password / passwd / pwd is where most frameworks keep the hash -> low
                framework_hash = kind == "strong" and _tokens(c.name) in FRAMEWORK_PASSWORD_COLS
                out.append(_f("DB_PLAINTEXT_SENSITIVE_COLUMN", c.file, c.line,
                              "medium" if kind == "strong" and not framework_hash else "low", d,
                              source=f"{t.name}.{c.name} {c.type}",
                              guard="stored as plain text (no hash / encryption hint, not Always Encrypted / bytea)",
                              sink="database dumps, backups, read replicas, SQL injection",
                              reason=("Frameworks usually store the password hash in a column named password; check "
                                      "the app hashes it (bcrypt/argon2) or rename it password_hash."
                                      if framework_hash else
                                      "Passwords must be stored as a slow salted hash (bcrypt/argon2) and card/SSN "
                                      "data encrypted; name it *_hash or use Always Encrypted / pgcrypto."
                                      if kind == "strong" else
                                      "Secrets and tokens in clear text are readable by anyone with DB read access; "
                                      "store a hash (for lookup) or encrypt at rest, or name the column *_hash / "
                                      "*_encrypted if it already is.")))
        if not t.created:
            continue
        if "practices" in want:
            if not t.pk and not t.skip_pk and not SCRATCH_TABLE.search(t.name):
                out.append(_f("DB_NO_PRIMARY_KEY", t.file, t.line, "low" if t.partitioned or t.unique else "medium", d,
                              source=f"table {t.name}", guard="no PRIMARY KEY (inline, constraint or later ALTER)",
                              sink="duplicate rows, ORM updates/deletes, replication / CDC",
                              reason="Without a primary key rows cannot be addressed uniquely: duplicates creep in, "
                                     "ORMs and logical replication cannot update or delete reliably."))
            for fcols, ref, ffile, fline in t.fks:
                if fcols and "<expr>" not in fcols and not _covered(fcols, t.indexes):
                    out.append(_f("DB_FK_NO_INDEX", ffile, fline, "low", d,
                                  source=f"{t.name}({', '.join(fcols)}) REFERENCES {ref}",
                                  guard="no index with these leading columns",
                                  sink="joins, and deletes/updates on the parent table (full scans, lock escalation)",
                                  reason="Neither PostgreSQL nor SQL Server indexes foreign key columns automatically; "
                                         f"add CREATE INDEX ON {t.name} ({', '.join(fcols)})."))
        if "quality" in want:
            fk_cols = {c for fc, *_ in t.fks if len(fc) == 1 for c in fc}
            for c in cols.values():
                if not c.nullable or c.computed:
                    continue
                why = None
                if TENANT_RE.match(c.name):
                    why = "tenant column"
                elif CREATED_RE.match(c.name):
                    why = "creation timestamp"
                elif c.name in fk_cols and c.name.endswith("id") and not OPTIONAL_FK.search(c.name):
                    why = "foreign key column"
                if why:
                    out.append(_f("DB_NULLABLE_KEY_COLUMN", c.file, c.line, "low", d,
                                  source=f"{t.name}.{c.name} ({why})", guard="nullable (no NOT NULL)",
                                  sink="orphan / unscoped rows",
                                  reason=f"A {why} is normally mandatory; NULL rows escape tenant filters, joins and "
                                         "ordering. Add NOT NULL if every row has a value."))
            groups = defaultdict(list)
            for c in cols.values():
                m = REPEAT_RE.match(c.name)
                if m and int(m.group(2)) <= 20:
                    groups[m.group(1)].append(c)
            for stem, members in groups.items():
                if len({REPEAT_RE.match(c.name).group(2) for c in members}) >= 3:
                    first = min(members, key=lambda c: c.line)
                    out.append(_f("DB_REPEATED_COLUMNS", first.file, first.line, "low", d,
                                  source=f"{t.name}: {', '.join(c.name for c in members)}",
                                  guard="repeating group (1NF violation)", sink="queries / schema changes",
                                  reason=f"Numbered {stem}* columns cap the count and force OR-chains in every query; "
                                         f"move them to a child table ({t.name}_{stem.rstrip('_')}s)."))
            for c in cols.values():
                if LIST_NAME.search(c.name) and LIST_TYPES.match(c.type) and "[" not in c.type:
                    out.append(_f("DB_LIST_IN_COLUMN", c.file, c.line, "low", d,
                                  source=f"{t.name}.{c.name} {c.type}", guard="list stored in a text column",
                                  sink="joins / integrity",
                                  reason="Comma-separated ids or tags cannot be indexed, joined or constrained; use a "
                                         "child / junction table (or a native array / json type with a check)."))
    if "security" in want:
        for g in model.grants:
            sev, why = _grant_severity(g)
            if sev:
                out.append(_f("DB_EXCESSIVE_GRANT", g.file, g.line, sev, d,
                              source=f"{g.privileges}{' ON ' + g.target if g.target else ''} TO {', '.join(g.grantees)}",
                              guard=why, sink="every connection using that principal (app user / everyone)",
                              reason="Least privilege: an application user that can DROP, TRUNCATE or own the database "
                                     "turns any SQL injection into full data loss; grant only the DML it needs."))
    return out


def _grant_severity(g) -> tuple[str | None, str]:
    grantees = {x for x in g.grantees if not DBA_NAME_RE.search(x)} or set(DBA_PRINCIPALS)
    if g.kind == "role":
        role = g.privileges.lower()
        if role in ADMIN_ROLES and not grantees <= DBA_PRINCIPALS:
            return "high", f"member of admin role {role}"
        return None, ""
    privs = g.privileges
    public = "public" in grantees
    target = g.target.upper()
    if public:
        if re.search(r"(?i)\bSCHEMA\b", target) and not re.search(r"(?i)\bCREATE\b|\bALL\b", privs):
            return None, ""
        if WRITE_PRIVS.search(privs):
            return "high", "write / DDL privileges granted to PUBLIC (every role)"
        if re.search(r"(?i)\bSELECT\b", privs):
            return "medium", "SELECT granted to PUBLIC (every role)"
        return None, ""
    if re.match(r"(?i)^ALL(?:\s+PRIVILEGES)?$", privs.strip()) and not grantees <= DBA_PRINCIPALS:
        if re.search(r"(?i)\b(SEQUENCES?|FUNCTIONS?|ROUTINES?|TYPES?|DOMAINS?)\b", target):
            return None, ""
        return "medium", "GRANT ALL instead of the specific privileges needed"
    if re.search(r"(?i)\bCONTROL\b", privs) and (not target or "DATABASE" in target or "SCHEMA" in target) \
            and not grantees <= DBA_PRINCIPALS:
        return "high", "CONTROL on the database / schema"
    return None, ""


def group_by_file(findings: list[dict]) -> dict[Path, list[dict]]:
    out = defaultdict(list)
    for f in findings:
        out[Path(f.pop("_file"))].append(f)
    return out
