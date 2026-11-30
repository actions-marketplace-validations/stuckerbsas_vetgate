"""DB schema pack (.sql): T-SQL (MSSQL) and PostgreSQL DDL.

Rules run on a schema model built from every .sql file of the same dialect in the file's directory plus,
on a full CLI scan, every scanned .sql file (options["db_files"]), so a PK / index / RLS policy added by an
ALTER in a later migration counts. Dialect is detected per file (unknown files join the majority).
"""
import os
import re
from pathlib import Path

NAME = "db"
EXTENSIONS = {".sql"}
FOCUSES = {
    "security": "db-security",
    "quality": "db-quality",
    "practices": "db-practices",
}
TEST_RE = re.compile(r"(?i)(?:^|/)(?:tests?|spec)/|_test\.sql$|\.test\.sql$|(?:^|/)test_[^/]*\.sql$")
MAX_BYTES = 5_000_000
_cache: dict = {}


def is_test_file(path: Path) -> bool:
    return bool(TEST_RE.search(path.as_posix()))


_texts: dict = {}


def _read(p: Path) -> str | None:
    k = _key(p)
    if k not in _texts:
        _texts[k] = _read_disk(p)
    return _texts[k]


def _dialect(p: Path, text: str):
    from .parser import detect_dialect
    k = ("d", _key(p))
    if k not in _texts:
        _texts[k] = detect_dialect(text)
    return _texts[k]


def _read_disk(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        return p.read_bytes().decode("utf-8-sig", errors="ignore")
    except OSError:
        return None


def _abs(p: Path) -> Path:
    return Path(os.path.normcase(os.path.abspath(p)))


SCHEMA_DIR_RE = re.compile(r"(?i)^(?:migrations?|migrate|db|database|sql|schema|ddl|postgres(?:ql)?|pg|mssql|"
                           r"tsql|versions?|flyway|supabase|prisma)$")


def _glob(d: Path, pattern: str) -> set:
    from ...core import AGENT_COPY_DIRS, IGNORED_DIRS
    skip = (IGNORED_DIRS | AGENT_COPY_DIRS) - {"Migrations"}
    try:
        return {_abs(p) for p in d.glob(pattern)
                if p.is_file() and not any(part in skip for part in p.relative_to(d).parts[:-1])}
    except OSError:
        return set()


def _siblings(d: Path) -> set:
    """.sql files of the same directory; for a schema-looking directory (sql/, migrations/, postgres/...) also
    the other schema folders next to it (repo/sql/postgres + repo/postgres), two levels deep."""
    k = ("dir", str(d))
    if k not in _texts:
        files = _glob(d, "*.sql")
        root = d.parent
        if SCHEMA_DIR_RE.match(d.name) and root != root.parent and root != Path.home() and root.parent != root.parent.parent:
            for pat in ("*/*.sql", "*/*/*.sql"):
                files |= {p for p in _glob(root, pat) if any(SCHEMA_DIR_RE.match(x) for x in p.parent.parts[-2:])}
        _texts[k] = files
    return _texts[k]


def _key(p: Path):
    return str(p)  # one process = one scan; files are not expected to change mid-run


CREATED_RE = re.compile(r"(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:[\w\[\]\"`]+\.)*[\w\[\]\"`]+)")


def _created(texts) -> set:
    from .parser import norm_name
    return {norm_name(m.group(1)).split(".")[-1] for t in texts for m in CREATED_RE.finditer(t)}


def _superseded(mine: list, others: list) -> bool:
    """A legacy tree in another dialect (e.g. old T-SQL migrations next to their PostgreSQL port): most of its
    tables are re-created in the other dialect, which has more tables. Findings there are duplicates of a schema
    that is not applied any more, so the file is skipped."""
    a, b = _created(mine), _created(others)
    return len(a) >= 5 and len(a & b) >= 0.6 * len(a) and len(b) > len(a)


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    if len(source) > MAX_BYTES:
        return [], False
    me = _abs(path)
    text = source.decode("utf-8-sig", errors="ignore")
    ctx = {me} | _siblings(me.parent)
    db_files = options.get("db_files", ())
    if db_files:
        k = id(db_files)
        if _texts.get(("ctx", k), (None,))[0] is not db_files:
            _texts[("ctx", k)] = (db_files, {_abs(Path(p)) for p in db_files})
        ctx |= _texts[("ctx", k)][1]
    on_disk = _read(me) == text
    if on_disk:
        mine_d = _dialect(me, text)
    else:
        from .parser import detect_dialect
        mine_d = detect_dialect(text)
    ckey = (frozenset(ctx), mine_d, tuple(sorted(focuses)))
    by_file = _cache.get(ckey) if on_disk else None
    if by_file is None:
        from .parser import build
        from .rules import evaluate, group_by_file
        files = []
        for p in ctx:
            t = text if p == me else _read(p)
            if t is not None:
                files.append((p, t, mine_d if p == me else _dialect(p, t)))
        mine = mine_d
        if mine is None:
            known = [d for _, _, d in files if d]
            mine = max(set(known), key=known.count) if known else None
        group = [(p, t) for p, t, d in files if d == mine or d is None or p == me]
        others = [t for p, t, d in files if d and d != mine and p != me]
        if len(_cache) > 64:
            _cache.clear()
        if mine and others and _superseded([t for _, t in group], others):
            by_file = {}
        else:
            by_file = group_by_file(evaluate(build(group, mine), focuses))
        if on_disk:
            _cache[ckey] = by_file
    out = [dict(f) for f in by_file.get(me, [])]
    if "practices" in focuses:
        out += destructive(text)
    for f in out:
        f.setdefault("language", NAME)
    return out, False


_DESTRUCTIVE = [
    (re.compile(r"(?i)\bDROP\s+TABLE\s+(?P<ifx>IF\s+EXISTS\s+)?(?P<name>[\w.\[\]\"`]+)"),
     "DROP TABLE: the table and its data are deleted"),
    (re.compile(r"(?i)\bDROP\s+COLUMN\s+(?:IF\s+EXISTS\s+)?(?P<name>[\w\[\]\"`]+)"),
     "DROP COLUMN: the column's data is deleted"),
    (re.compile(r"(?i)\bDROP\s+(?:SCHEMA|DATABASE)\b"), "DROP SCHEMA / DATABASE"),
    (re.compile(r"(?i)\bTRUNCATE\s+(?:TABLE\s+)?(?P<name>[\w.\[\]\"`]+)"), "TRUNCATE: every row is deleted"),
    (re.compile(r"(?i)\bALTER\s+COLUMN\s+[\w\[\]\"`]+\s+(?:SET\s+DATA\s+)?TYPE\b"),
     "column type change: values can be cut or the cast can fail"),
]
_DELETE_RE = re.compile(r"(?is)\bDELETE\s+FROM\s+[\w.\[\]\"`]+(?P<rest>[^;]*)")
_CREATE_RE = re.compile(r"(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?P<name>[\w.\[\]\"`]+)")


def _bare(name: str) -> str:
    return name.split(".")[-1].strip('[]"`').lower()


def destructive(text: str) -> list[dict]:
    """MIGRATION_DESTRUCTIVE (low, practices; escalated by the hook when just added): statements that delete data.
    `DROP TABLE IF EXISTS t` followed by `CREATE TABLE t` in the same file (a re-create script) is skipped."""
    from ...core import make_finding
    from .parser import scan
    masked = scan(text)[0]
    created = {_bare(m.group("name")) for m in _CREATE_RE.finditer(masked)}
    out = []

    def add(pos: int, what: str, stmt: str):
        f = make_finding("MIGRATION_DESTRUCTIVE", masked.count("\n", 0, pos) + 1, severity="low",
                         source=" ".join(stmt.split())[:80], guard=what, sink="production data",
                         reason="Make the change reversible: back up or copy the data first, or deprecate before dropping.")
        f["module"] = "db-practices"
        f["escalate"] = True
        out.append(f)

    for rx, what in _DESTRUCTIVE:
        for m in rx.finditer(masked):
            if "ifx" in rx.groupindex and m.group("ifx") and _bare(m.group("name")) in created:
                continue
            add(m.start(), what, m.group(0))
    for m in _DELETE_RE.finditer(masked):
        if not re.search(r"(?i)\bWHERE\b", m.group("rest")):
            add(m.start(), "DELETE without WHERE: every row is deleted", m.group(0)[:60])
    return out
