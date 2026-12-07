"""Cross-layer facts, language-neutral: URL templates -> path keys, SQL text -> tables, table naming. No framework or project names.
Per-language knowledge lives in lang/*.scm (what is an HTTP call / a DB access) and in adapter data (write verbs)."""
from __future__ import annotations

import re

VAR = "\x01"
_VERB = re.compile(r"^(get|post|put|patch|delete|head|options)", re.I)
_OPT_METHOD = re.compile(r"\bmethod\b\W{1,4}(get|post|put|patch|delete|head|options)\b", re.I)
_PARAM_SEG = re.compile(r"^(\{[^}]*\}|:\w+\??|\[\[?\.{0,3}\w+\]?\]|<[^>]+>|\*+)$")
_CATCH = re.compile(r"^(\{\*[^}]*\}|\[\[?\.\.\.\w+\]?\]|\*\*|\*)$")
_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://[^/\x01]*")


# --- URL expressions -> parts -----------------------------------------------------------------------------------------
def _txt(src: bytes, n) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", "replace")


def url_parts(node, src: bytes, depth=0) -> list:
    """Expression node -> [('l', literal) | ('v', source text of a non-literal part)]. Works from node-type names only:
    string-like nodes (children: named leaf = text, *interpolation*/*substitution* = hole), `a + b` / `a . b` concatenation."""
    t = node.type
    if depth > 8:
        return [("v", _txt(src, node))]
    if "interpolation" in t or "substitution" in t:
        inner = [c for c in node.named_children if "brace" not in c.type]
        return [("v", _txt(src, inner[0]) if inner else "?")]
    if "string" in t or "template" in t or "encaps" in t:
        if node.child_count == 0:                        # verbatim / single token string
            s = _txt(src, node)
            return [("l", re.sub(r"^[$@]*(\"\"\"|\"|'|`)|(\"\"\"|\"|'|`)$", "", s))]
        out = []
        for c in node.children:
            if not c.is_named:
                continue
            if "interpolation" in c.type or "substitution" in c.type or c.child_count:
                out += url_parts(c, src, depth + 1) if ("interpolation" in c.type or "substitution" in c.type) else [("l", _txt(src, c))]
            else:
                out.append(("l", _txt(src, c)))
        return out or [("l", "")]
    if "binary" in t or "concat" in t:
        a, b = node.child_by_field_name("left"), node.child_by_field_name("right")
        if a is not None and b is not None:
            return url_parts(a, src, depth + 1) + url_parts(b, src, depth + 1)
    if t == "parenthesized_expression" and node.named_children:
        return url_parts(node.named_children[0], src, depth + 1)
    return [("v", _txt(src, node))]


def _expand(parts, consts, depth=0):
    out = []
    for k, v in parts:
        if k == "v" and depth < 3 and consts:
            m = re.search(r"(\w+)\s*$", v)
            if m and m.group(1) in consts and "(" not in v:
                out += _expand(consts[m.group(1)], consts, depth + 1)
                continue
        out.append((k, v))
    return out


def _seg(s: str) -> str:
    if VAR in s:
        return "{}"
    if _CATCH.match(s):
        return "**"
    if _PARAM_SEG.match(s):
        return "{}"
    if "{" in s or "[" in s or s.startswith(":"):
        return "{}"
    return s.lower()


def key_from_parts(parts, consts=None, relaxed=False):
    """-> normalized path key like '/v2/orgs/{}/users' or None. `relaxed`: a relative path ('api/x') is accepted (primitive calls)."""
    s = "".join(v if k == "l" else VAR for k, v in _expand(parts, consts))
    s = re.sub(VAR + "+", VAR, s)
    s = s.strip()
    if not s:
        return None
    s = _SCHEME.sub("", s, count=1) if _SCHEME.match(s) else s
    s = re.sub(r"^" + VAR, "", s)                      # unknown base expression in front
    cut = re.search(r"[?#]", s)
    if cut:
        s = s[:cut.start()]
    if s.endswith(VAR) and not s[:-1].endswith("/"):   # `/users${qs}`: glued suffix, not a segment
        s = s[:-1]
    if not s:
        return None
    if not relaxed and not s.startswith("/") and not s.startswith(VAR + "/"):
        return None
    segs = [_seg(x) for x in s.split("/") if x != ""]
    if not any(x not in ("{}", "**") for x in segs):
        return None
    return "/" + "/".join(segs)


def route_key(path: str):
    return key_from_parts([("l", path or "")], relaxed=True)


def verb_of_name(name: str):
    m = _VERB.match(name or "")
    return m.group(1).upper() if m else None


def verb_from_options(text: str):
    m = _OPT_METHOD.search(text or "")
    return m.group(1).upper() if m else None




_BODY_METHOD = re.compile(r"""(?:HttpMethod\s*\(\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD)["']\s*\)|HttpMethod\.(Get|Post|Put|Patch|Delete|Head)\b|\bmethod\s*[:=]\s*["'](GET|POST|PUT|PATCH|DELETE|HEAD)["'])""", re.I)


def verb_from_body(text: str):
    """The one HTTP method a function body names (generated clients set it apart from the URL); None when absent or ambiguous."""
    vs = {(a or b or c).upper() for a, b, c in _BODY_METHOD.findall(text or "")}
    return next(iter(vs)) if len(vs) == 1 else None


# --- SQL text -> tables -----------------------------------------------------------------------------------------------
_ID = r'(?:"[^"]+"|\[[^\]]+\]|`[^`]+`|[A-Za-z_#][\w$#]*)'
_QN = rf"({_ID}(?:\s*\.\s*{_ID}){{0,2}})"
_RE_WRITE = [re.compile(p, re.I) for p in (
    rf"\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+(?:ONLY\s+)?{_QN}", rf"\bREPLACE\s+INTO\s+{_QN}", rf"\bMERGE\s+(?:INTO\s+)?{_QN}",
    rf"\bUPDATE\s+(?:ONLY\s+)?{_QN}(?:\s+(?:AS\s+)?\w+)?\s+SET\b", rf"\bTRUNCATE\s+(?:TABLE\s+)?{_QN}",
    )]
_RE_DEL = re.compile(rf"\bDELETE\s+FROM\s+(?:ONLY\s+)?{_QN}", re.I)
_RE_FROM = re.compile(rf"\b(?:FROM|JOIN)\s+(?:ONLY\s+)?{_QN}(?![\w$#]|\s*\()", re.I)
_RE_LIST = re.compile(rf"\s*(?:(?:AS\s+)?\w+\s*)?,\s*{_QN}(?![\w$#]|\s*\()", re.I)
_RE_CTE = re.compile(rf"(?:\bWITH\s+(?:RECURSIVE\s+)?|,\s*)({_ID})\s*(?:\([^)]*\)\s*)?AS\s*(?:NOT\s+MATERIALIZED\s*|MATERIALIZED\s*)?\(", re.I)
_RE_DEF = re.compile(rf"\bCREATE\s+(?:OR\s+(?:REPLACE|ALTER)\s+)?(?:(?:GLOBAL|LOCAL)\s+)?(TEMP(?:ORARY)?\s+|UNLOGGED\s+)?(?:TABLE|(?:MATERIALIZED\s+)?VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?{_QN}", re.I)
_RE_DROP = re.compile(rf"\bDROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?{_QN}", re.I)
_RE_PRE = re.compile(r"\b(select|insert|update|delete|merge|truncate|create|drop|call|exec|execute|perform)\b", re.I)
_RE_CMT = re.compile(r"--[^\n]*|/\*.*?\*/|'(?:[^']|'')*'", re.S)
_RE_HOLE = re.compile(r"\$?\{[^{}]*\}|@@?\w+")
_NOT_TABLE = {"select", "set", "values", "lateral", "unnest", "generate_series", "dual", "only", "where", "on", "using", "as", "inserted",
              "deleted", "excluded", "new", "old", "table", "this", "the", "a", "an", "of", "to", "in", "is", "and", "or"}


def canon_table(raw: str):
    parts = [re.sub(r'^["\[`]|["\]`]$', "", p.strip()) for p in re.split(r"\s*\.\s*", raw.strip())]
    t = parts[-1].lower()
    if not t or t[0] in "#@" or t in _NOT_TABLE or len(t) < 2:
        return None
    if len(parts) > 1 and parts[-2].lower() in ("information_schema", "pg_catalog", "sys"):
        return None
    return t


def _blank(m):
    g = m.group(0)
    if "\n" not in g:                                    # the common case: one line, no inner newline to keep
        return g[0] + " " * (len(g) - 2) + g[-1] if g[0] == "'" else " " * len(g)
    t = re.sub(r"[^\n]", " ", g)
    return "'" + t[1:-1] + "'" if g[0] == "'" else t


_RE_RTN = re.compile(rf"\bCREATE\s+(?:OR\s+(?:REPLACE|ALTER)\s+)?(?:DEFINER\s*=\s*\S+\s+)?(?:CONSTRAINT\s+)?(FUNCTION|PROCEDURE|PROC|TRIGGER|VIEW|MATERIALIZED\s+VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?{_QN}", re.I)
_RE_RTN_END = re.compile(r"^[ \t]*GO[ \t]*$|\bCREATE\s+(?:OR\s+(?:REPLACE|ALTER)\s+)?(?:UNIQUE\s+)?(?:FUNCTION|PROCEDURE|PROC|TRIGGER|VIEW|MATERIALIZED\s+VIEW|TABLE|INDEX|TYPE|SEQUENCE|EXTENSION|SCHEMA)\b", re.I | re.M)
_RE_DOLLAR = re.compile(r"\$(\w*)\$")
_RE_ON = re.compile(rf"\bON\s+(?:ONLY\s+)?{_QN}", re.I)
_RE_CALL = re.compile(rf"\b(?:CALL|EXEC(?:UTE)?|PERFORM)\s+(?:(?:PROCEDURE|FUNCTION)\s+)?{_QN}", re.I)
_RE_FNCALL = re.compile(rf"\b(?:SELECT|FROM|JOIN|WHERE|AND|OR|ON|AS|THEN|ELSE|RETURN|RETURNING)\s+(?:\*\s+FROM\s+)?{_QN}\s*\(", re.I)
_RE_ANYCALL = re.compile(r"(?<![\w$.])(?:[A-Za-z_][\w$]*\s*\.\s*)?([A-Za-z_][\w$]*)\s*\(")
_DECL_PREV = {"table", "into", "view", "index", "on", "update", "from", "join", "exists", "references", "trigger", "function", "procedure", "proc", "type", "as", "only", "using", "key", "unique", "check", "constraint", "primary", "foreign", "columns", "insert", "merge", "truncate", "alter", "drop", "add", "column", "returns", "set"}
_BUILTIN = {"count", "sum", "min", "max", "avg", "coalesce", "nullif", "now", "lower", "upper", "trim", "ltrim", "rtrim", "length", "len", "substr", "substring", "concat", "replace",
            "cast", "convert", "isnull", "ifnull", "date", "datediff", "dateadd", "getdate", "sysdate", "current_date", "extract", "round", "floor", "ceil", "ceiling", "abs", "exists",
            "in", "values", "array_agg", "string_agg", "json_agg", "jsonb_agg", "to_char", "to_date", "to_timestamp", "row_number", "rank", "dense_rank", "lag", "lead", "over",
            "random", "uuid_generate_v4", "gen_random_uuid", "newid", "newsequentialid", "unnest", "generate_series", "left", "right", "greatest", "least", "any", "all", "some",
            "format", "iif", "char", "nvl", "decode", "if", "while", "cursor", "using", "using_index", "key", "primary", "unique", "foreign", "references", "check", "constraint",
            "index", "values_list", "varchar", "numeric", "decimal", "int", "bigint", "timestamp", "timestamptz", "text", "jsonb", "json", "char_length", "position", "strpos",
            "date_trunc", "date_part", "age", "interval", "regexp_replace", "split_part", "md5", "encode", "decode_base64", "to_jsonb", "jsonb_build_object", "json_build_object",
            "conflict", "nothing", "update", "set", "delete", "insert", "select", "returns", "table", "lateral", "partition", "window", "filter", "within", "inner", "exp", "power", "sqrt", "mod", "sign", "lpad", "rpad", "initcap", "reverse", "repeat", "ascii", "chr", "concat_ws", "isnumeric", "isdate", "datepart", "datename", "eomonth"}


def _calls_of(s):
    """Names invoked as functions/procedures in a cleaned SQL fragment (builtins dropped); validated against defined routines in xbuild."""
    out = []
    for rx in (_RE_CALL, _RE_FNCALL):
        for m in rx.finditer(s):
            c = canon_table(m.group(1))
            if c and c not in _BUILTIN and c not in out:
                out.append(c)
    for m in _RE_ANYCALL.finditer(s):                       # f(..) anywhere (SET x = f(..), VALUES (f(..))): the word before decides whether it is a declaration
        nm = m.group(1).lower()
        if nm in _BUILTIN or nm in out or len(nm) < 3 or ("_" not in nm and len(nm) < 6):
            continue
        pw = re.findall(r"[A-Za-z_]+", s[max(0, m.start() - 24):m.start()])
        if pw and pw[-1].lower() in _DECL_PREV:
            continue
        out.append(nm)
        if len(out) >= 12:
            break
    return out[:12]


def _uses_of(s, cte, offs=None, base=0):
    uses = []
    for m in _RE_DEL.finditer(s):
        t = canon_table(m.group(1))
        if t and t not in cte:
            uses.append((t, "w"))
            if offs is not None:
                offs.setdefault((t, "w"), base + m.start())
    s = _RE_DEL.sub(lambda m: " " * len(m.group(0)), s)
    for rx in _RE_WRITE:
        for m in rx.finditer(s):
            t = canon_table(m.group(1))
            if t and t not in cte:
                uses.append((t, "w"))
                if offs is not None:
                    offs.setdefault((t, "w"), base + m.start())
    for m in _RE_FROM.finditer(s):
        t = canon_table(m.group(1))
        if t and t not in cte:
            uses.append((t, "r"))
            if offs is not None:
                offs.setdefault((t, "r"), base + m.start())
        if s[m.start():m.start() + 4].upper() == "FROM":   # FROM a x, b y
            pos = m.end()
            while True:
                lm = _RE_LIST.match(s, pos)
                if not lm:
                    break
                t2 = canon_table(lm.group(1))
                if t2 and t2 not in cte:
                    uses.append((t2, "r"))
                    if offs is not None:
                        offs.setdefault((t2, "r"), base + m.start())
                pos = lm.end()
    return uses


def _routine_spans(s):
    """[(name, kind, def offset, body start, body end, ON table)] of CREATE FUNCTION/PROCEDURE/TRIGGER/VIEW in a cleaned SQL text."""
    out = []
    for m in _RE_RTN.finditer(s):
        name = canon_table(m.group(2))
        if not name:
            continue
        kind = {"FUNCTION": "f", "PROCEDURE": "p", "PROC": "p", "TRIGGER": "g"}.get(m.group(1).upper().split()[0], "v") if "VIEW" not in m.group(1).upper() else "v"
        start = m.end()
        end = None
        d = _RE_DOLLAR.search(s, start, start + 4000) if kind != "v" else None
        if d:                                                        # Postgres: AS $tag$ ... $tag$
            e = s.find(d.group(0), d.end())
            end = e + len(d.group(0)) if e >= 0 else len(s)
        if end is None:
            nx = _RE_RTN_END.search(s, start)
            end = nx.start() if nx else len(s)
            semi = s.find(";", start, end)
            if kind == "v" or (kind == "g" and semi >= 0 and not re.search(r"[(]?" + chr(92) + "bBEGIN" + chr(92) + "b", s[start:semi], re.I)):
                end = semi + 1 if semi >= 0 else end              # a view is one statement; so is a trigger that only names its function
        on = None
        if kind == "g":
            om = _RE_ON.search(s, start, min(end, start + 400))
            on = canon_table(om.group(1)) if om else None
        out.append((name, kind, m.start(), start, end, on))
    return out


def sql_scan(text: str, routines=None, offsets=None):
    """-> (uses [(table|routine, 'r'|'w'|'x')], defs [(table, 'c'|'d', offset)]). Dialect-neutral; interpolation holes and @params are blanked.
    A function / procedure / trigger / view body is scanned on its own: its tables belong to the routine, not to the code around it. Pass a list as
    `routines` to receive [{name, kind, offset, uses, calls, on}] and a dict as `offsets` to receive {(name, rw): first offset}."""
    if not text or not _RE_PRE.search(text) and not _RE_CALL.search(text):
        return [], []
    s = _RE_CMT.sub(_blank, text)
    s = _RE_HOLE.sub(lambda m: "?" + " " * (len(m.group(0)) - 1), s)
    cte = {canon_table(m.group(1)) for m in _RE_CTE.finditer(s)}
    defs = []
    for m in _RE_DEF.finditer(s):
        if m.group(1):
            continue
        t = canon_table(m.group(2))
        if t:
            defs.append((t, "c", m.start()))
    for m in _RE_DROP.finditer(s):
        t = canon_table(m.group(1))
        if t:
            defs.append((t, "d", m.start()))
    body = s
    for name, kind, off, b0, b1, on in _routine_spans(s):
        seg = s[b0:b1]
        if routines is not None:
            ru = []
            for u in _uses_of(seg, cte):
                if u not in ru:
                    ru.append(u)
            routines.append({"name": name, "kind": kind, "offset": off, "uses": ru, "calls": [c for c in _calls_of(seg) if c != name], "on": on})
        body = body[:b0] + re.sub(r"[^\n]", " ", seg) + body[b1:]
    uses, seen = [], set()
    for u in _uses_of(body, cte, offsets):
        if u not in seen:
            seen.add(u)
            uses.append(u)
    for c in _calls_of(body):
        if (c, "x") not in seen and c not in {t for t, _ in uses}:
            seen.add((c, "x"))
            uses.append((c, "x"))
            if offsets is not None:
                offsets.setdefault((c, "x"), max(s.lower().find(c), 0))
    return uses, defs


# --- table naming -----------------------------------------------------------------------------------------------------
def snake(n: str) -> str:
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", n or "")
    return re.sub(r"_+", "_", s).lower()


def plural(n: str) -> str:
    n = n or ""
    if re.search(r"[^aeiou]y$", n, re.I):
        return n[:-1] + "ies"
    if re.search(r"(s|x|z|ch|sh)$", n, re.I):
        return n + "es"
    return n + "s"


def table_candidates(name: str, conv: str = "same"):
    """Names a model called `name` may have in the database, best convention first (the caller validates against defined tables)."""
    base = [name.lower(), snake(name)]
    if conv == "plural":
        base = [plural(name).lower(), snake(plural(name)), *base]
    elif conv == "snake":
        base = [snake(name), name.lower()]
    out = []
    for b in base:
        if b and b not in out:
            out.append(b)
    return out


# --- non-code files (no tree-sitter grammar): SQL scripts and ORM schema files ---------------------------------------------
def _line_at(text: str, off: int) -> int:
    return text.count("\n", 0, off) + 1


def sql_file_facts(text: str):
    """A .sql file: table / view definitions (and drops). Statements that only use tables are not code, so no uses."""
    from .extract import Facts
    F = Facts()
    rt, offs = [], {}
    uses, defs = sql_scan(text, rt, offs)
    for t, k, off in defs:
        F.tdefs.append({"table": t, "kind": k, "line": _line_at(text, off)})
    for t, off in sql_alters(text):                        # schema changes on an existing table: its migration history
        F.tdefs.append({"table": t, "kind": "a", "line": _line_at(text, off)})
    for t, c in sql_columns(text):
        F.tcols.append({"table": t, "col": c})
    for t, k in uses:                                      # loose statements (migrations, seeds): the script itself writes the table / calls the routine
        if k in ("w", "x"):
            F.sqlu.append({"src": None, "table": t, "kind": k, "line": _line_at(text, offs.get((t, k), 0)), "cols": None})
    add_routines(F, rt, text, 0, 1)
    return F


def add_routines(F, routines, text, off0, line0):
    """Routine facts of one SQL text (a .sql file, or a string inside code) -> Facts.rtns. line0 = line where the text starts."""
    for r in routines:
        F.rtns.append({"name": r["name"], "kind": r["kind"], "line": line0 + text.count(chr(10), 0, r["offset"]), "uses": r["uses"], "calls": r["calls"], "on": r["on"]})


_PRISMA_MODEL = re.compile(r"^[ 	]*(?:model|view)\s+(\w+)\s*\{([^}]*)\}", re.M)
_PRISMA_MAP = re.compile(r"@@map\(\s*(?:name:\s*)?\"([^\"]+)\"")


def prisma_facts(text: str):
    from .extract import Facts
    F = Facts()
    for m in _PRISMA_MODEL.finditer(text):
        mp = _PRISMA_MAP.search(m.group(2))
        F.models.append({"owner": None, "name": m.group(1), "ent": None, "table": mp.group(1) if mp else None, "line": _line_at(text, m.start(1)), "kind": "m"})
        tbl = (mp.group(1) if mp else m.group(1)).lower()
        for ln in m.group(2).splitlines():
            f = re.match(r"\s*(\w+)\s+[\w.]+[?\[\]]*(.*)", ln)
            if f and not ln.lstrip().startswith(("@", "//")) and "@relation" not in f.group(2):
                mc = re.search(r'@map\(\s*(?:name:\s*)?"([^"]+)"', f.group(2))
                F.tcols.append({"table": tbl, "col": (mc.group(1) if mc else f.group(1)).lower()})
    return F


# --- columns ----------------------------------------------------------------------------------------------------------
_RE_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_KW = {"select", "from", "where", "and", "or", "not", "null", "is", "in", "as", "on", "join", "left", "right", "inner", "outer", "by", "order", "group",
       "having", "limit", "offset", "values", "set", "into", "insert", "update", "delete", "true", "false", "new", "var", "await", "async", "return",
       "const", "let", "this", "async", "case", "when", "then", "else", "end", "like", "ilike", "between", "exists", "distinct", "count", "sum", "max",
       "min", "now", "coalesce", "asc", "desc", "all", "any", "ct", "db", "context", "using", "cast", "interval", "with", "returning", "conflict",
       "do", "nothing", "text", "int", "uuid", "bool", "boolean", "string", "number", "undefined", "typeof", "function", "if", "for", "of", "to"}
_CONSTRAINT = {"primary", "foreign", "constraint", "unique", "check", "index", "key", "exclude", "like", "period", "fulltext", "spatial"}


def idents(text: str, cap: int = 40) -> list:
    """Distinct lower-case identifiers of a code/SQL fragment (keywords dropped): the candidates for column names."""
    out, seen = [], set()
    for m in _RE_IDENT.finditer(text or ""):
        w = m.group(0).lower()
        if len(w) >= 2 and w not in _KW and w not in seen:
            seen.add(w)
            out.append(w)
            if len(out) >= cap:
                break
    return out


def norm_col(c: str) -> str:
    return c.replace("_", "").lower()


def _clean(text):
    s = _RE_CMT.sub(_blank, text)
    return _RE_HOLE.sub(lambda m: "?" + " " * (len(m.group(0)) - 1), s)


_RE_INS = re.compile(rf"\bINSERT\s+(?:OR\s+\w+\s+)?INTO\s+(?:ONLY\s+)?{_QN}\s*\(([^)]*)\)", re.I)
_RE_UPD = re.compile(rf"\bUPDATE\s+(?:ONLY\s+)?{_QN}(?:\s+(?:AS\s+)?\w+)?\s+SET\b(.*?)(?=\bWHERE\b|\bFROM\b|\bRETURNING\b|;|$)", re.I | re.S)
_RE_LHS = re.compile(rf"(?:^|,)\s*(?:{_ID}\s*\.\s*)?({_ID})\s*=(?!=)")


def _col_name(raw):
    return re.sub(r'^["\[`]|["\]`]$', "", raw.strip()).lower()


def sql_write_cols(text: str) -> dict:
    """{table: {columns written}}: INSERT column lists and UPDATE ... SET left-hand sides."""
    out: dict = {}
    if not text or not _RE_PRE.search(text):
        return out
    s = _clean(text)
    for m in _RE_INS.finditer(s):
        t = canon_table(m.group(1))
        if t:
            out.setdefault(t, set()).update(_col_name(c) for c in m.group(2).split(",") if c.strip())
    for m in _RE_UPD.finditer(s):
        t = canon_table(m.group(1))
        if t:
            out.setdefault(t, set()).update(_col_name(x.group(1)) for x in _RE_LHS.finditer(m.group(2)))
    return out


_RE_ALTER = re.compile(rf"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?{_QN}(.*?)(?=;|$)", re.I | re.S)
_RE_ADDCOL = re.compile(rf"\bADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?({_ID})", re.I)


def _body(s, start):
    """Text inside the parenthesis that opens at/after `start` (balanced), or ''."""
    i = s.find("(", start)
    if i < 0:
        return ""
    depth = 0
    for j in range(i, len(s)):
        if s[j] == "(":
            depth += 1
        elif s[j] == ")":
            depth -= 1
            if depth == 0:
                return s[i + 1:j]
    return ""


_RE_ON_TABLE = re.compile(rf"\bCREATE\s+(?:UNIQUE\s+)?(?:INDEX|POLICY|(?:CONSTRAINT\s+)?TRIGGER)\b[^;]*?\bON\s+(?:ONLY\s+)?(?:TABLE\s+)?{_QN}", re.I | re.S)
_RE_ALTER_HEAD = re.compile(rf"\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?{_QN}", re.I)


def sql_alters(text: str) -> list:
    """[(table, offset)]: ALTER TABLE, CREATE INDEX / POLICY / TRIGGER ... ON table. Comments and string literals are
    blanked (same length), so offsets index the original text."""
    if not text or not re.search(r"alter|index|policy|trigger", text, re.I):
        return []
    s = _RE_CMT.sub(lambda m: " " * len(m.group(0)), text)
    out = set()
    for rx in (_RE_ALTER_HEAD, _RE_ON_TABLE):
        for m in rx.finditer(s):
            t = canon_table(m.group(1))
            if t:
                out.add((t, m.start()))
    return sorted(out, key=lambda x: x[1])


def sql_columns(text: str) -> list:
    """[(table, column)] from CREATE TABLE bodies and ALTER TABLE ... ADD [COLUMN]."""
    if not text or not re.search(r"create|alter", text, re.I):
        return []
    s = _clean(text)
    out = []
    for m in _RE_DEF.finditer(s):
        if m.group(1) or "VIEW" in s[m.start():m.end()].upper():
            continue
        t = canon_table(m.group(2))
        if not t:
            continue
        body, depth, cur, items = _body(s, m.end()), 0, "", []
        for ch in body:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "," and depth == 0:
                items.append(cur)
                cur = ""
            else:
                cur += ch
        items.append(cur)
        for it in items:
            w = _RE_IDENT.match(it.strip().lstrip('"[`'))
            if w and w.group(0).lower() not in _CONSTRAINT:
                out.append((t, _col_name(re.match(rf"\s*({_ID})", it).group(1))))
    for m in _RE_ALTER.finditer(s):
        t = canon_table(m.group(1))
        if t:
            for a in _RE_ADDCOL.finditer(m.group(2)):
                c = _col_name(a.group(1))
                if c not in _CONSTRAINT:
                    out.append((t, c))
    return out


_RE_SEL = re.compile(r"\bSELECT\b(.*?)\bFROM\b", re.I | re.S)
_RE_WHR = re.compile(r"\b(?:WHERE|ORDER\s+BY|GROUP\s+BY|HAVING|ON)\b(.*?)(?=\bWHERE\b|\bORDER\b|\bGROUP\b|\bHAVING\b|\bLIMIT\b|\bRETURNING\b|\bJOIN\b|;|\)|$)", re.I | re.S)
_RE_REF = re.compile(rf"(?:{_ID}\s*\.\s*)?({_ID})(?!\s*[(\w])")


def sql_cols(text: str, tables) -> dict:
    """{table: [columns]} for raw SQL: INSERT/UPDATE write lists; for a one-table statement also the SELECT list and WHERE/ORDER columns (reads).
    Writes are exact text; reads are candidates (aliases and literals can slip in: xbuild keeps only what the table is known to have)."""
    out: dict = {}
    if not text or not _RE_PRE.search(text):
        return out
    w = sql_write_cols(text)
    for t in tables:
        if t in w:
            out[t] = sorted(w[t])
    if len(set(tables)) == 1:
        t = next(iter(tables))
        if t not in out:
            s = _clean(text)
            seg = " , ".join([m.group(1) for m in _RE_SEL.finditer(s)] + [m.group(1) for m in _RE_WHR.finditer(s)])
            cols = []
            for m in _RE_REF.finditer(seg):
                c = _col_name(m.group(1))
                if c not in _KW and c != t and len(c) > 1 and c not in cols and not c.isdigit():
                    cols.append(c)
            if cols:
                out[t] = cols[:12]
    return out


_CS_SET = re.compile(r"\bSetProperty\s*\(\s*\w+\s*=>\s*\w+\.(\w+)")
_CS_ASSIGN = re.compile(r"\b[A-Za-z_]\w*(?:\??\.)(?!ToString|Value)([A-Z]\w*)\s*=(?![=>])")
_CS_INIT = re.compile(r"\bnew\s+[A-Z][\w<>.]*\s*(?:\([^)]*\)\s*)?\{([^{}]*)\}")
_CS_INITKEY = re.compile(r"(?:^|,)\s*([A-Z]\w*)\s*=(?!=)")
_CS_LAMBDA = re.compile(r"\b([a-z_]\w*)\s*=>")
_CS_PROJ = re.compile(r"\bnew\s*(?:[A-Za-z_]\w*\s*)?\{([^{}]*)\}")
_JS_KEYS = re.compile(r"(?:^|[,{])\s*['\"]?([A-Za-z_$][\w$]*)['\"]?\s*(?=:|,|$|\})")
_JS_WRITE_OBJ = re.compile(r"\b(?:data|values|set)\s*:\s*\{([^{}]*)\}|\.(?:update|create|insert|bulkCreate|upsert|updateMany|createMany|set|findOneAndUpdate)\s*\(\s*(?:[\w.\[\]]+\s*,\s*)?\{([^{}]*)\}")
_JS_READ_OBJ = re.compile(r"\b(?:select|where|orderBy|order)\s*:\s*\{([^{}]*)\}")
_JS_READ_LIST = re.compile(r"\battributes\s*:\s*\[([^\]]*)\]|\.(?:select|where|orderBy|pluck|first|sum|max|min|count|avg|groupBy)\s*\(([^)]*)\)")
_JS_STR = re.compile(r"['\"]([A-Za-z_][\w.]*)['\"]")
_JS_UPD2 = re.compile(r"\.update\s*\(\s*['\"]([A-Za-z_]\w*)['\"]")


def _uniq(xs):
    out = []
    for x in xs:
        if x and x not in out:
            out.append(x)
    return out


def code_cols(lang: str, window: str, body: str, write: bool) -> list:
    """Columns/properties an ORM statement touches, from the statement text (`window`) and its enclosing function (`body`).
    lang 'cs': LINQ lambdas, SetProperty, member assignments / object initializers.  lang 'js': Prisma/Sequelize/Knex option objects and quoted names."""
    out: list = []
    if lang == "cs":
        if write:
            out += _CS_SET.findall(body)
            out += _CS_ASSIGN.findall(body)
            for m in _CS_INIT.finditer(body):
                out += _CS_INITKEY.findall(m.group(1))
        else:
            params = set(_CS_LAMBDA.findall(window))
            for p in params:
                out += re.findall(rf"\b{re.escape(p)}\.([A-Z]\w*)\b(?!\s*\()", window)
            for m in _CS_PROJ.finditer(window):
                out += re.findall(r"\b\w+\.([A-Z]\w*)\b(?!\s*\()", m.group(1))
    elif lang == "js":
        if write:
            for m in _JS_WRITE_OBJ.finditer(window):
                out += _JS_KEYS.findall(m.group(1) or m.group(2) or "")
            out += _JS_UPD2.findall(window)
        else:
            for m in _JS_READ_OBJ.finditer(window):
                out += _JS_KEYS.findall(m.group(1))
            for m in _JS_READ_LIST.finditer(window):
                out += [x.split(".")[-1] for x in _JS_STR.findall(m.group(1) or m.group(2) or "")]
        out = [c for c in out if c not in ("data", "where", "select", "include", "connect", "create", "set")]
    return _uniq(c for c in out if len(c) > 1)[:14]


_TRACK_VAR = re.compile(r"(?:\b(\w+)\s*=\s*(?:await\s+)?\(?\s*$)|(?:\b(\w+)\s+(?:in|of)\s+(?:await\s+)?\(?\s*$)")
_TRACK_SAVE = {"cs": re.compile(r"\bSaveChanges(?:Async)?\s*\("), "js": re.compile(r"\.save\s*\(")}


def tracked_cols(lang: str, before: str, body: str) -> list:
    """Change tracking: a tracked entity is read, assigned member by member, then saved (SaveChanges / .save()): that is a write of those
    columns although the statement itself only reads. before = text of the statement before the access (to find the variable), body = enclosing function."""
    sv = _TRACK_SAVE.get(lang)
    if not sv or not sv.search(body):
        return []
    m = _TRACK_VAR.search(before)
    v = (m.group(1) or m.group(2)) if m else None
    if not v or v in ("var", "const", "let"):
        return []
    rx = rf"\b{re.escape(v)}\??\.([A-Za-z_]\w*)\s*=(?![=>])"
    return _uniq(re.findall(rx, body))[:14]


# --- URL-less APIs ----------------------------------------------------------------------------------------------------
_GQL_OP = re.compile(r"(?:\b(query|mutation|subscription)\b[ \t\r\n]*[\w]*[ \t\r\n]*(?:\([^)]*\))?[ \t\r\n]*)?\{")
_GQL_FIELD = re.compile(r"[ \t\r\n,]*(?:\w+[ \t\r\n]*:[ \t\r\n]*)?(\w+)")


def gql_ops(text: str) -> list:
    """[(query|mutation|subscription, root field)] of a GraphQL document (fragments and nested selections are skipped)."""
    out = []
    pos, n = 0, len(text)
    while pos < n:
        m = _GQL_OP.search(text, pos)
        if not m:
            break
        kind = m.group(1) or "query"
        if m.group(1) is None and re.search(r"\bfragment\s+\w+\s+on\s+\w+\s*$", text[:m.start()]):
            pos = m.end()
            continue
        depth, i, start = 1, m.end(), m.end()
        while i < n and depth:
            ch = text[i]
            depth += (ch == "{") - (ch == "}")
            i += 1
        body = text[start:i - 1]
        d, sg = 0, []
        for ch in body:
            if ch in "{(":
                d += 1
                sg.append(" ")
            elif ch in "})":
                d -= 1
                sg.append(" ")
            else:
                sg.append(ch if d == 0 else " ")
        seg = "".join(sg)
        for fm in re.finditer(r"(?:^|[ \t\r\n,])(?:\w+[ \t\r\n]*:[ \t\r\n]*)?([A-Za-z_]\w*)", seg):
            nm = fm.group(1)
            if nm not in ("on", "fragment") and not nm.startswith("__"):
                out.append((kind, nm))
        pos = i
    return list(dict.fromkeys(out))
