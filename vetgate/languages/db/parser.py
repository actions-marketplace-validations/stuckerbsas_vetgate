"""Statement-level SQL schema model for T-SQL (MSSQL) and PostgreSQL.

No grammar: a small scanner masks comments and string literals, splits statements on `;`, `GO` lines and
top-level DDL keywords, and regexes pick out CREATE TABLE / ALTER TABLE / CREATE INDEX / RLS / GRANT.
Anonymous `DO $$ ... $$` blocks and `EXEC('...')` / `EXECUTE '...'` literals are parsed recursively;
function bodies are not (they run later, not at migration time).

The model is built across every file of one dialect (sorted by path, as migrations run), so a primary key,
index or policy added by a later ALTER in another file counts.
"""
import bisect
import re
from dataclasses import dataclass, field
from pathlib import Path

IDENT = r'(?:\[[^\]]+\]|"[^"]+"|`[^`]+`|[A-Za-z_#@][\w$#@]*)'
QNAME = rf"{IDENT}(?:\s*\.\s*{IDENT}){{0,2}}"

PG_HINTS = re.compile(r"(?i)\bBIG?SERIAL\b|\$\$|::\s*[a-z]|\bTIMESTAMPTZ\b|\bJSONB\b|\bCREATE\s+EXTENSION\b|\bplpgsql\b|"
                      r"\bgen_random_uuid\b|\bBOOLEAN\b|\bnow\(\)|\bCREATE\s+POLICY\b|\bON\s+CONFLICT\b|\buuid\b|"
                      r"\bbytea\b|\bLANGUAGE\s+sql\b")
MSSQL_HINTS = re.compile(r"(?im)^\s*GO\s*$|\bNVARCHAR\b|\bUNIQUEIDENTIFIER\b|\bIDENTITY\s*\(|\[dbo\]|\bdbo\.|"
                         r"\bDATETIME2\b|\bSYSUTCDATETIME\b|\bGETU?T?C?DATE\(\)|\bBIT\b|\bNEWID\(\)|\bsp_\w+|"
                         r"\bSECURITY\s+POLICY\b|\bNOLOCK\b|\bNVARCHAR\b|\bDATETIMEOFFSET\b")

SPLIT_KW = re.compile(r"(?i)\b(CREATE|ALTER|GRANT|REVOKE|DROP|EXEC|EXECUTE|DO|INSERT|UPDATE|DELETE|COMMENT|SELECT|"
                      r"MERGE|TRUNCATE|DECLARE|PRINT|RAISERROR|THROW|RETURN|USE)\b")
NO_SPLIT_AFTER = {"GRANT", "REVOKE", "TO", "ON", "FOR", "AS", "OR", "AND", "INSTEAD", "OF", "BEFORE", "AFTER", "EACH",
                  "ROW", "WITH", "ALL", "UNION", "EXCEPT", "INTERSECT", "THEN", "ELSE", "NOT", "IF", "CASCADE",
                  "OWNED", "BY", "EXISTS", "INTO", "FROM", "WHEN", "STATEMENT", "IN", "ADD", "PERMISSION", "NO",
                  "IS", "LOOP", "RETURNS", "RETURN", "QUERY", "ANY", "BEGIN"}
NO_SPLIT_BEFORE_IF = {"TABLE", "INDEX", "POLICY", "SCHEMA", "VIEW", "FUNCTION", "COLUMN", "CONSTRAINT", "TRIGGER",
                      "TYPE", "EXTENSION", "SEQUENCE", "ROLE", "USER", "PROCEDURE"}


def detect_dialect(text: str) -> str | None:
    text = scan(text[:200_000])[0]  # hints in comments / strings do not count
    pg, ms = len(PG_HINTS.findall(text)), len(MSSQL_HINTS.findall(text))
    if pg == ms:
        return None
    return "postgres" if pg > ms else "mssql"


def norm_name(q: str) -> str:
    part = re.split(r"\s*\.\s*(?=(?:\[|\"|`|[A-Za-z_#@]))", q.strip())[-1]
    return part.strip('[]"`').lower()


# ------------------------------------------------------------------ scanner

def scan(text: str):
    """Returns (masked, comments, dollar_bodies). masked: comments and string contents blanked (same length,
    newlines kept, quotes kept). comments: line(0-based) -> comment text. dollar_bodies: [(start, end)] of
    dollar-quoted bodies (content only)."""
    out = list(text)
    comments: dict[int, str] = {}
    dollars = []
    i, n, line = 0, len(text), 0

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c == "-" and text.startswith("--", i):
            j = text.find("\n", i)
            j = n if j < 0 else j
            comments[line] = comments.get(line, "") + text[i + 2:j]
            blank(i, j)
            i = j
        elif c == "/" and text.startswith("/*", i):
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            comments[line] = comments.get(line, "") + text[i:j]
            line += text.count("\n", i, j)
            blank(i, j)
            i = j
        elif c == "'":
            j = i + 1
            while j < n:
                if text[j] == "'":
                    if j + 1 < n and text[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            line += text.count("\n", i, j)
            blank(i + 1, j)
            i = j + 1
        elif c == "$":
            m = re.match(r"\$([A-Za-z_]\w*)?\$", text[i:i + 64])
            if m and not (i and (text[i - 1].isalnum() or text[i - 1] == "_")):
                tag = m.group(0)
                j = text.find(tag, i + len(tag))
                j = n if j < 0 else j
                dollars.append((i + len(tag), j))
                line += text.count("\n", i, j)
                blank(i + len(tag), j)
                i = j + len(tag)
            else:
                i += 1
        else:
            i += 1
    return "".join(out), comments, dollars


def split_statements(masked: str) -> list[tuple[int, int]]:
    """(start, end) spans of statements in masked text."""
    cuts = {0, len(masked)}
    marks = []  # (offset, depth after this char)
    depth = 0
    for m in re.finditer(r"[();]", masked):
        c = m.group(0)
        if c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        else:
            cuts.add(m.start())
            cuts.add(m.start() + 1)
            depth = 0
        marks.append((m.start(), depth))
    offs = [o for o, _ in marks]
    for m in re.finditer(r"(?im)^[ \t]*GO(?:[ \t]+\d+)?[ \t]*$", masked):
        cuts.add(m.start())
        cuts.add(m.end())
    for m in SPLIT_KW.finditer(masked):
        s = m.start()
        k = bisect.bisect_left(offs, s) - 1
        if k >= 0 and marks[k][1]:
            continue
        before = masked[max(0, s - 80):s].rstrip()
        if before.endswith((",", "(", ".")):
            continue
        prev = re.search(r"([A-Za-z_]\w*)\W*$", before)
        if prev and prev.group(1).upper() in NO_SPLIT_AFTER:
            continue
        cuts.add(s)
    pts = sorted(cuts)
    spans = []
    for a, b in zip(pts, pts[1:]):
        seg = masked[a:b]
        if seg.strip(" \t\r\n;"):
            off = len(seg) - len(seg.lstrip())
            spans.append((a + off, b))
    return spans


def top_split(s: str, sep: str = ",") -> list[tuple[int, str]]:
    """Split on sep at paren depth 0; returns (offset, piece)."""
    out, depth, start = [], 0, 0
    for i, c in enumerate(s):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == sep and depth == 0:
            out.append((start, s[start:i]))
            start = i + 1
    out.append((start, s[start:]))
    return [(o + len(p) - len(p.lstrip()), p.strip()) for o, p in out if p.strip()]


def matching_paren(s: str, i: int) -> int:
    depth = 0
    for j in range(i, len(s)):
        if s[j] == "(":
            depth += 1
        elif s[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    return len(s)


def ident_list(s: str) -> list[str]:
    cols = []
    for _, p in top_split(s):
        m = re.match(rf"({IDENT})\s*(?:ASC|DESC|NULLS\s+\w+|COLLATE\s+\S+|\w+_ops)?\s*$", p, re.I)
        cols.append(norm_name(m.group(1)) if m else "<expr>")
    return cols


# ------------------------------------------------------------------ model

@dataclass
class Column:
    name: str
    type: str
    nullable: bool
    file: Path
    line: int
    comment: str = ""
    encrypted: bool = False
    computed: bool = False


@dataclass
class Table:
    name: str
    file: Path | None = None
    line: int = 0
    created: bool = False
    partitioned: bool = False
    skip_pk: bool = False
    pk: bool = False
    unique: bool = False
    cols: dict = field(default_factory=dict)
    fks: list = field(default_factory=list)       # (cols, ref_table, file, line)
    indexes: list = field(default_factory=list)   # [cols]
    uniques: list = field(default_factory=list)   # [cols] of PRIMARY KEY / UNIQUE constraints and unique indexes


@dataclass
class Grant:
    file: Path
    line: int
    privileges: str
    target: str
    grantees: list
    kind: str  # "grant" | "role"


@dataclass
class Model:
    dialect: str | None
    tables: dict = field(default_factory=dict)
    rls: set = field(default_factory=set)
    rls_used: bool = False  # any ENABLE RLS / CREATE POLICY / security policy / dynamic RLS loop, anywhere
    grants: list = field(default_factory=list)
    comments: dict = field(default_factory=dict)  # file -> all comment text

    def table(self, name: str) -> Table:
        if name not in self.tables:
            self.tables[name] = Table(name)
        return self.tables[name]


CREATE_TABLE = re.compile(rf"(?is)^CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL)\s+)?(TEMP(?:ORARY)?\s+|UNLOGGED\s+)?"
                          rf"TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?({QNAME})\s*(.*)$")
ALTER_TABLE = re.compile(rf"(?is)^ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?({QNAME})\s*(.*)$")
CREATE_INDEX = re.compile(rf"(?is)^CREATE\s+(?:UNIQUE\s+)?(?:(?:NON)?CLUSTERED\s+)?(?:COLUMNSTORE\s+)?INDEX\s+"
                          rf"(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(?:{QNAME}\s+)?ON\s+(?:ONLY\s+)?({QNAME})\s*"
                          rf"(?:USING\s+\w+\s*)?\(")
DROP_TABLE = re.compile(rf"(?is)^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?((?:{QNAME}\s*,?\s*)+)")
PG_POLICY = re.compile(rf"(?is)^CREATE\s+POLICY\s+{IDENT}\s+ON\s+({QNAME})")
MS_POLICY = re.compile(rf"(?is)\bADD\s+FILTER\s+PREDICATE\s+{QNAME}\s*\([^)]*\)\s+ON\s+({QNAME})")
GRANT_RE = re.compile(r"(?is)^GRANT\s+(.+?)\s+(?:ON\s+(.+?)\s+)?TO\s+(.+?)(?:\s+WITH\s+(?:GRANT|ADMIN)\s+OPTION)?"
                      r"(?:\s+AS\s+\S+)?\s*$")
ADD_MEMBER = re.compile(rf"(?is)^ALTER\s+(?:SERVER\s+)?ROLE\s+({IDENT})\s+ADD\s+MEMBER\s+({IDENT})")
SP_ROLE = re.compile(r"(?is)^EXEC(?:UTE)?\s+(?:\w+\.)*sp_add(?:srv)?rolemember\s+(?:@\w+\s*=\s*)?N?'([^']*)'\s*,\s*"
                     r"(?:@\w+\s*=\s*)?N?'([^']*)'")
PG_SUPERUSER = re.compile(rf"(?is)^(?:CREATE|ALTER)\s+(?:ROLE|USER)\s+({IDENT})\b.*\bSUPERUSER\b")
TYPE_RE = re.compile(r"(?is)^((?:double\s+precision|character\s+varying|timestamp(?:tz)?(?:\s+with(?:out)?\s+time\s+zone)?"
                     r"|time\s+with(?:out)?\s+time\s+zone|[\w.\[\]\"]+))\s*(\([^)]*\))?\s*((?:\[\s*\d*\s*\])*)")
CONSTRAINT_HEAD = re.compile(r"(?is)^(PRIMARY\s+KEY|FOREIGN\s+KEY|UNIQUE|CHECK|INDEX|EXCLUDE|KEY|PERIOD\s+FOR|LIKE)\b")


class Builder:
    def __init__(self, model: Model):
        self.m = model

    def feed(self, path: Path, text: str, base_line: int = 1, depth: int = 0):
        masked, comments, dollars = scan(text)
        if depth == 0:
            self.m.comments[path] = text  # comments and COMMENT ON strings
        nl = [m.start() for m in re.finditer("\n", text)]

        def line_of(off):
            return bisect.bisect_right(nl, off) + base_line

        def comment_of(off):
            return comments.get(line_of(off) - base_line, "")

        for a, b in split_statements(masked):
            stmt = masked[a:b].rstrip(" \t\r\n;")
            raw = text[a:a + len(stmt)]
            head = stmt[:40].upper()
            try:
                self._statement(path, stmt, raw, a, line_of, comment_of)
            except Exception:  # never let one odd statement kill the file
                continue
            if depth < 2 and re.match(r"(?i)^DO\b", head):
                for s, e in dollars:
                    if a <= s < a + len(stmt) + 4:
                        self.feed(path, text[s:e], line_of(s), depth + 1)
                        break
            elif depth < 2 and re.match(r"(?i)^EXEC(?:UTE)?\b", head):
                lit = re.search(r"'", stmt)
                if lit:
                    s = a + lit.start() + 1
                    e = s + (stmt.find("'", lit.start() + 1) - lit.start() - 1)
                    inner = text[s:e]
                    if re.search(r"(?i)\b(CREATE|ALTER|GRANT)\b", inner):
                        self.feed(path, inner.replace("''", "'"), line_of(s), depth + 1)

    # ---------------------------------------------------------------- statements
    def _statement(self, path, stmt, raw, off, line_of, comment_of):
        u = stmt[:30].upper()
        if u.startswith("CREATE"):
            m = CREATE_TABLE.match(stmt)
            if m:
                return self._create_table(path, m, off, line_of, comment_of)
            m = CREATE_INDEX.match(stmt)
            if m:
                cols_start = m.end() - 1
                body = stmt[cols_start + 1:matching_paren(stmt, cols_start)]
                ti = self.m.table(norm_name(m.group(1)))
                ti.indexes.append(ident_list(body))
                if re.match(r"(?i)^CREATE\s+UNIQUE\b", stmt):
                    ti.unique = True
                    ti.uniques.append(ident_list(body))
                return
            m = PG_POLICY.match(stmt)
            if m:
                self.m.rls.add(norm_name(m.group(1)))
                self.m.rls_used = True
                return
        if re.match(r"(?i)^(CREATE|ALTER)\s+SECURITY\s+POLICY\b", stmt):
            self.m.rls_used = True
            for pm in MS_POLICY.finditer(stmt):
                self.m.rls.add(norm_name(pm.group(1)))
            return
        if u.startswith("ALTER"):
            m = ALTER_TABLE.match(stmt)
            if m:
                return self._alter_table(path, m, off, line_of, comment_of)
            m = ADD_MEMBER.match(stmt)
            if m:
                self.m.grants.append(Grant(path, line_of(off), norm_name(m.group(1)), "", [norm_name(m.group(2))], "role"))
                return
        if u.startswith(("CREATE", "ALTER")):
            m = PG_SUPERUSER.match(stmt)
            if m:
                self.m.grants.append(Grant(path, line_of(off), "superuser", "", [norm_name(m.group(1))], "role"))
            return
        if u.startswith("DROP"):
            m = DROP_TABLE.match(stmt)
            if m:
                for _, q in top_split(m.group(1)):
                    name = norm_name(q.split()[0])
                    self.m.tables.pop(name, None)
                    self.m.rls.discard(name)
            return
        if u.startswith("GRANT"):
            m = GRANT_RE.match(" ".join(stmt.split()))
            if m:
                grantees = [norm_name(g) for _, g in top_split(m.group(3))]
                kind = "grant" if m.group(2) else "role"
                self.m.grants.append(Grant(path, line_of(off), m.group(1).strip(), (m.group(2) or "").strip(),
                                           grantees, kind))
            return
        if u.startswith("EXEC"):
            m = SP_ROLE.match(raw)
            if m:
                self.m.grants.append(Grant(path, line_of(off), m.group(1).lower(), "", [m.group(2).lower()], "role"))

    def _create_table(self, path, m, off, line_of, comment_of):
        temp, qname, rest = m.group(1), m.group(2), m.group(3)
        name = norm_name(qname)
        if temp or name.startswith(("#", "@")):
            return
        prev = self.m.tables.get(name)
        if prev is not None and prev.created and re.match(r"(?is)^CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\b", m.group(0)):
            return  # no-op on an existing table (e.g. a second copy of the same migration)
        t = Table(name, path, line_of(off), created=True)
        if prev is not None and not prev.created:
            # ALTER / CREATE INDEX seen first (file order is not always run order): keep what they added
            t.pk, t.unique, t.fks, t.indexes, t.uniques = prev.pk, prev.unique, prev.fks, prev.indexes, prev.uniques
            t.cols.update(prev.cols)
        self.m.tables[name] = t
        rest_off = off + m.start(3)
        if re.match(r"(?is)^(PARTITION\s+OF|OF\b|AS\b)", rest) or not rest.startswith("("):
            t.skip_pk = True
            return
        end = matching_paren(rest, 0)
        body = rest[1:end]
        tail = rest[end + 1:]
        if re.search(r"(?i)\bPARTITION\s+BY\b", tail):
            t.partitioned = True
        for o, item in top_split(body):
            self._table_item(t, path, item, rest_off + 1 + o, line_of, comment_of)

    def _table_item(self, t: Table, path, item, off, line_of, comment_of):
        item = re.sub(rf"(?is)^CONSTRAINT\s+{IDENT}\s*", "", item)
        h = CONSTRAINT_HEAD.match(item)
        if h:
            kind = h.group(1).upper().split()[0]
            paren = item.find("(")
            cols = ident_list(item[paren + 1:matching_paren(item, paren)]) if paren >= 0 else []
            if kind == "PRIMARY":
                t.pk = True
                if cols:
                    t.indexes.append(cols)
                    t.uniques.append(cols)
            elif kind in {"UNIQUE", "INDEX", "KEY"}:
                t.unique |= kind == "UNIQUE"
                if cols:
                    t.indexes.append(cols)
                    if kind == "UNIQUE":
                        t.uniques.append(cols)
            elif kind == "FOREIGN":
                ref = re.search(rf"(?is)\bREFERENCES\s+({QNAME})", item)
                t.fks.append((cols, norm_name(ref.group(1)) if ref else "?", path, line_of(off)))
            elif kind == "LIKE":
                t.skip_pk = True
            return
        cm = re.match(rf"(?is)^({IDENT})\s+(.*)$", item)
        if not cm:
            return
        cname, spec = norm_name(cm.group(1)), cm.group(2)
        if re.match(r"(?i)^AS\b", spec):
            t.cols[cname] = Column(cname, "computed", True, path, line_of(off), computed=True)
            return
        tm = TYPE_RE.match(spec)
        ctype = (tm.group(1) + (tm.group(2) or "") + (tm.group(3) or "")).lower() if tm else ""
        mods = spec[tm.end():] if tm else spec
        pk = bool(re.search(r"(?i)\bPRIMARY\s+KEY\b", mods))
        nullable = not (pk or re.search(r"(?i)\bNOT\s+NULL\b|\bIDENTITY\b|\bGENERATED\s+ALWAYS\s+AS\s+IDENTITY\b", mods)
                        or ctype in {"serial", "bigserial", "smallserial"})
        col = Column(cname, ctype, nullable, path, line_of(off), comment_of(off),
                     encrypted=bool(re.search(r"(?i)\bENCRYPTED\s+WITH\b", mods)),
                     computed=bool(re.search(r"(?i)\bGENERATED\s+ALWAYS\s+AS\s*\(", mods)))
        t.cols[cname] = col
        if pk:
            t.pk = True
            t.indexes.append([cname])
            t.uniques.append([cname])
        if re.search(r"(?i)\bUNIQUE\b", mods):
            t.indexes.append([cname])
            t.uniques.append([cname])
            t.unique = True
        ref = re.search(rf"(?is)\bREFERENCES\s+({QNAME})", mods)
        if ref:
            t.fks.append(([cname], norm_name(ref.group(1)), path, line_of(off)))
        im = re.search(r"(?is)\bINDEX\s+" + IDENT, mods)  # T-SQL inline column index
        if im:
            t.indexes.append([cname])

    def _alter_table(self, path, m, off, line_of, comment_of):
        name, rest = norm_name(m.group(1)), m.group(2)
        t = self.m.table(name)
        rest_off = off + m.start(2)
        if re.search(r"(?i)\b(ENABLE|FORCE)\s+ROW\s+LEVEL\s+SECURITY\b", rest):
            self.m.rls.add(name)
            self.m.rls_used = True
        if re.search(r"(?i)\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b", rest):
            self.m.rls.discard(name)
        rn = re.match(rf"(?is)^RENAME\s+TO\s+({IDENT})", rest)
        if rn:
            new = norm_name(rn.group(1))
            t.name = new
            self.m.tables[new] = self.m.tables.pop(name)
            if name in self.m.rls:
                self.m.rls.discard(name)
                self.m.rls.add(new)
            return
        in_add = False
        for o, action in top_split(rest):
            aoff = rest_off + o
            action = re.sub(r"(?is)^WITH\s+(?:NO)?CHECK\s+", "", action)
            am = re.match(r"(?is)^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?", action)
            if am:
                in_add = True
                self._table_item(t, path, action[am.end():], aoff + am.end(), line_of, comment_of)
                continue
            ac = re.match(rf"(?is)^ALTER\s+(?:COLUMN\s+)?({IDENT})\s*(.*)$", action)
            if ac:
                in_add = False
                col = t.cols.get(norm_name(ac.group(1)))
                spec = ac.group(2)
                if col is None:
                    continue
                if re.search(r"(?i)\bSET\s+NOT\s+NULL\b", spec):
                    col.nullable = False
                elif re.search(r"(?i)\bDROP\s+NOT\s+NULL\b", spec):
                    col.nullable = True
                elif not re.match(r"(?i)^(SET|DROP|ADD|TYPE|RESTART)\b", spec):  # T-SQL: ALTER COLUMN c type [NOT] NULL
                    tm = TYPE_RE.match(spec)
                    if tm:
                        col.type = (tm.group(1) + (tm.group(2) or "")).lower()
                    col.nullable = not re.search(r"(?i)\bNOT\s+NULL\b", spec)
                ty = re.match(r"(?is)^(?:SET\s+DATA\s+)?TYPE\s+(.*)$", spec)
                if ty:
                    tm = TYPE_RE.match(ty.group(1))
                    if tm:
                        col.type = (tm.group(1) + (tm.group(2) or "")).lower()
                continue
            dc = re.match(rf"(?is)^DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?({IDENT})", action)
            if dc and not re.match(r"(?i)^DROP\s+(CONSTRAINT|INDEX|PERIOD)\b", action):
                in_add = False
                t.cols.pop(norm_name(dc.group(1)), None)
                continue
            rc = re.match(rf"(?is)^RENAME\s+(?:COLUMN\s+)?({IDENT})\s+TO\s+({IDENT})", action)
            if rc:
                old, new = norm_name(rc.group(1)), norm_name(rc.group(2))
                if old in t.cols:
                    t.cols[new] = t.cols.pop(old)
                    t.cols[new].name = new
                continue
            if in_add and not re.match(r"(?i)^(DROP|ALTER|ENABLE|DISABLE|SET|OWNER|RENAME|NO|CHECK|NOCHECK|FORCE)\b",
                                       action):
                self._table_item(t, path, action, aoff, line_of, comment_of)  # T-SQL: ADD a int, b int
            else:
                in_add = False


# format() placeholder for a table name: %I, %s, %1$I, %1$s ...
_FMT = r"%(?:\d+\$)?[Is]"
DYNAMIC_RLS = re.compile(rf"(?is){_FMT}\s+(?:ENABLE|FORCE)\s+ROW\s+LEVEL\s+SECURITY|CREATE\s+POLICY\s+\S+\s+ON\s+{_FMT}")
# table names listed as literals in the loop source (ARRAY['a','b'] / VALUES ('ms.t', 'col')): schema-qualified ok
_DYN_NAME = re.compile(r"'((?:[A-Za-z_]\w*\.)?[A-Za-z_]\w*)'")


def migration_order(path: Path):
    """Natural order: 9_x < 10_x < 20260101_x (numeric prefix), then name."""
    m = re.match(r"(\d+)", path.name)
    return (str(path.parent).lower(), int(m.group(1)) if m else float("inf"), path.name.lower())


def build(files: list[tuple[Path, str]], dialect: str | None) -> Model:
    model = Model(dialect)
    b = Builder(model)
    dynamic = []
    for path, text in sorted(files, key=lambda f: migration_order(f[0])):
        b.feed(path, text)
        if DYNAMIC_RLS.search(text):  # FOREACH t IN ARRAY[...] LOOP EXECUTE format('ALTER TABLE %I ENABLE RLS', t)
            model.rls_used = True  # even when the loop's table names cannot be resolved
            dynamic += [x.lower().split(".")[-1] for x in _DYN_NAME.findall(text)]
    model.rls |= {n for n in dynamic if n in model.tables}
    return model
