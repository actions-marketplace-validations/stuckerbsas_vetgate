"""`graph context` and `graph contract`: one call that gathers what an agent reads before touching a symbol, file, route or
table. Built on the stored graph (symbols, call edges, x_* cross-layer tables, test links); data-shape fields (DTO properties,
TS interface members, anonymous response objects) are not stored, so they are read from the source lines of the symbols the
graph points at. Field readers today: C# (classes, records, anonymous objects) and TS/JS (interfaces, object type aliases,
classes); other languages get the graph parts (outline, tables, columns, tests) only. No project names. Output budget: --max-tokens (default 1500, chars/4)."""
from __future__ import annotations

import re

from . import fmt
from . import tests as T
from .query import Q, LIKE, esc
from .xquery import XQ, cols_text
from .xlayer import norm_col

DEFAULT_TOKENS = 1500
TYPE_KINDS = ("class", "record", "struct", "iface")
# Types that carry behaviour, not data: never offered as a DTO.
_SERVICEY = re.compile(r"(Service|Services|Context|DbContext|Repository|Repo|Logger|Factory|Provider|Handler|Client|Manager|Builder|"
                       r"Options|Settings|Controller|Endpoints|Middleware|Validator|Helper|Helpers|Extensions|Accessor|Store|Cache)$")
_BUILTIN = {"string", "int", "long", "bool", "decimal", "double", "float", "Guid", "DateTime", "DateTimeOffset", "Task", "IResult", "List",
            "IEnumerable", "IList", "ICollection", "Dictionary", "CancellationToken", "HttpContext", "HttpRequest", "Results", "Promise",
            "Array", "Record", "Partial", "Pick", "Omit", "Readonly", "Map", "Set", "Date", "Error", "Object", "JSON", "Math", "Number",
            "String", "Boolean", "TimeSpan", "IActionResult", "ActionResult", "Ok", "NotFound", "BadRequest", "JsonElement", "Response",
            "Request", "Exception", "Guid?", "Nullable", "Func", "Action", "Expression", "IQueryable", "ValueTask"}
_SCALARS = {"Guid", "DateTime", "DateTimeOffset", "TimeSpan", "Nullable", "JsonElement", "JsonDocument", "Decimal", "Int32", "Int64", "String",
            "Boolean", "DateOnly", "TimeOnly", "IPAddress", "NpgsqlTsVector"}
_TS_LANGS = ("typescript", "tsx", "javascript", "jsx", "ts", "js", "vue", "svelte")


# --- source helpers ---------------------------------------------------------------------------------------------------
class Src:
    def __init__(self, root):
        self.root, self._c = root, {}

    def lines(self, path):
        if path not in self._c:
            try:
                self._c[path] = (self.root / path).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                self._c[path] = []
        return self._c[path]

    def text(self, path, s, e):
        return "\n".join(self.lines(path)[max(s - 1, 0):e])


def _strip_comments(line):
    t = line.strip()
    if t.startswith(("//", "/*", "*", "#", "///")):
        return ""
    return re.sub(r"//.*$", "", line)


def _top_level(lines, open_at=0):
    """Lines of a braced body at depth 1 (the members), with their index. `open_at`: index of the line holding the opening brace."""
    depth, out, started = 0, [], False
    for i in range(open_at, len(lines)):
        raw = lines[i]
        if not any(ch in raw for ch in "\"'`/#*{}"):            # fast path: plain member line
            if started and depth == 1 and raw.strip():
                out.append((i, raw))
            continue
        l = re.sub(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'|`[^`]*`', '""', lines[i])   # strings out first: "http://" is not a comment
        l = _strip_comments(l)
        if started and depth == 1 and l.strip():
            out.append((i, re.sub(r"\s//\s.*$", "", lines[i])))
        for ch in l:
            if ch == "{":
                depth += 1
                started = True
            elif ch == "}":
                depth -= 1
                if started and depth == 0:
                    return out
    return out


_CS_PROP = re.compile(r"^\s*(?:\[[^\]]*\]\s*)*(?:(?:public|internal|protected|required|virtual|override|new|init)\s+)+"
                      r"(?!static\b|const\b|class\b|record\b|enum\b|struct\b|interface\b|event\b|delegate\b)([\w<>\[\]?,.() ]+?)\s+(\w+)\s*(?:\{\s*(?:get|set|init)|=>|=[^=>]|;)")
_CS_IFACE_PROP = re.compile(r"^\s*([\w<>\[\]?,. ]+?)\s+(\w+)\s*\{\s*get")
_TS_FIELD = re.compile(r"^\s*(?:readonly\s+)?['\"]?([A-Za-z_$][\w$]*)['\"]?(\??)\s*:\s*(.+?)[;,]?\s*$")


def cs_fields(src, sym):
    """[(name, type)] of a C# class / record / struct / interface: properties and public fields; record positional parameters."""
    L = src.lines(sym["path"])[sym["start"] - 1:sym["end"]]
    out = []
    m = re.search(r"\brecord\b[^(]*\(([^)]*)\)", " ".join(L[:6]))
    if m:
        for p in _split_top(m.group(1)):
            p = re.sub(r"\[[^\]]*\]", "", p).split("=")[0].strip()
            bits = p.rsplit(None, 1)
            if len(bits) == 2:
                out.append((bits[1], bits[0]))
    for i, l in _top_level(L):
        if "(" in l.split("{")[0].split("=>")[0] and not re.search(r"\{\s*(get|set|init)", l):   # method / ctor
            continue
        mm = _CS_PROP.match(l) or (_CS_IFACE_PROP.match(l) if sym["kind"] == "iface" else None)
        if mm:
            typ, nm = mm.group(1).strip(), mm.group(2)
            if typ.split()[-1] in ("static", "const", "class", "return", "await") or nm in ("get", "set"):
                continue
            out.append((nm, typ.replace("public ", "").replace("required ", "").strip()))
    return list(dict.fromkeys(out))


def _split_top(s):
    parts, depth, cur = [], 0, ""
    for ch in s:
        if ch in "<([{":
            depth += 1
        elif ch in ">)]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


_TS_DECL = re.compile(r"^\s*(?:export\s+)?(?:declare\s+)?(?:interface\s+(\w+)[^{=]*\{|type\s+(\w+)\s*(?:<[^=]*>)?\s*=\s*\{|class\s+(\w+)[^{]*\{)")


def ts_types(src, path):
    """{name: (start line, end line, [(field, type)])} for the interfaces, object-literal type aliases and classes of a TS/JS file."""
    cache = src.__dict__.setdefault("_ts", {})
    if path in cache:
        return cache[path]
    L = src.lines(path)
    out = cache[path] = {}
    for i, l in enumerate(L):
        m = _TS_DECL.match(l)
        if not m:
            continue
        nm = m.group(1) or m.group(2) or m.group(3)
        body = _top_level(L, i)
        end = body[-1][0] + 2 if body else i + 1
        fields = []
        for j, bl in body:
            fm = _TS_FIELD.match(bl)
            if fm and "(" not in fm.group(1):
                fields.append((fm.group(1) + fm.group(2), fm.group(3).strip().rstrip(";,")))
        out[nm] = (i + 1, end, fields)
    return out


def anon_shapes(text, cap=3):
    """Member names of anonymous objects `new { a = .., x.B, c }` in a C# body (the response DTO of minimal-API handlers)."""
    out = []
    for m in re.finditer(r"\bnew\s*\{", text):
        depth, i, cur, parts = 1, m.end(), "", []
        while i < len(text) and depth:
            ch = text[i]
            if ch in "{([":
                depth += 1
            elif ch in "})]":
                depth -= 1
            if depth == 1 and ch == ",":
                parts.append(cur)
                cur = ""
            elif depth >= 1:
                cur += ch
            i += 1
        parts.append(cur)
        keys = []
        for p in parts:
            p = p.strip()
            if not p:
                continue
            km = re.match(r"^(\w+)\s*=(?!=)", p)
            if km:
                keys.append(km.group(1))
            else:
                km = re.match(r"^[\w.?!]*?(\w+)\s*$", p)
                if km:
                    keys.append(km.group(1))
        if keys and not (len(keys) == 1 and keys[0] in ("error", "message")):
            out.append((text.count("\n", 0, m.start()), keys))
        if len(out) >= cap:
            break
    return out


# --- shared lookups ---------------------------------------------------------------------------------------------------
class Ctx:
    def __init__(self, g):
        self.g, self.q = g, Q(g)
        self.db, self.X, self.src = g.db, XQ(self.q), Src(g.root)
        self.files: list = []

    def F(self, path):
        if path not in self.files:
            self.files.append(path)
        return f"F{self.files.index(path) + 1}"

    def type_syms(self, name, near_path=None):
        rows = self.q.match(name, exact_only=True, kinds=TYPE_KINDS)
        rows = [r for r in rows if r["name"] == name]
        rows.sort(key=lambda s: (s["path"] != near_path, _is_test(s["path"]), s["path"]))
        return rows

    def fields(self, sym):
        if sym["lang"] in ("csharp", "cs", "c_sharp"):
            return cs_fields(self.src, sym)
        if sym["lang"] in _TS_LANGS or sym["path"].endswith((".ts", ".tsx", ".js", ".jsx")):
            t = ts_types(self.src, sym["path"]).get(sym["name"])
            return t[2] if t else []
        return cs_fields(self.src, sym)

    def outline(self, path):
        from .query import SEL, _sym
        f = self.db.execute("SELECT id,path,nlines,lang FROM files WHERE path=?", (path,)).fetchone()
        if not f:
            return None
        syms = [_sym(r) for r in self.db.execute(SEL + " WHERE s.file_id=? ORDER BY s.start, s.end DESC", (f[0],))]
        return {"path": f[1], "nlines": f[2], "lang": f[3], "symbols": [x for x in syms if x["kind"] != "route"], "routes": [x for x in syms if x["kind"] == "route"]}

    def _ns(self, path):
        for l in self.src.lines(path)[:60]:
            m = re.match(r"\s*namespace\s+([\w.]+)", l)
            if m:
                return m.group(1)
        return None

    def visible(self, ts, from_path):
        """C#: a type from another file counts only when its namespace is the caller's own (or a parent of it) or is imported with `using`."""
        if ts["path"] == from_path or not from_path.endswith(".cs") or not ts["path"].endswith(".cs"):
            return True
        ns, mine = self._ns(ts["path"]), self._ns(from_path)
        if ns is None or (mine and (mine == ns or mine.startswith(ns + "."))):
            return True
        return any(re.match(r"\s*(?:global\s+)?using\s+" + re.escape(ns) + r"\s*;", l) for l in self.src.lines(from_path)[:80])

    def dto_type(self, name, from_path):
        for ts in self.type_syms(name, from_path)[:3]:
            if self.visible(ts, from_path):
                if ts["end"] - ts["start"] > 300 or _SERVICEY.search(ts["name"]) or _is_test(ts["path"]):   # behaviour, not a data shape
                    return None
                return ts
        return None

    def is_dto(self, sym, fields):
        if _SERVICEY.search(sym["name"]) or _is_test(sym["path"]):
            return False
        if not fields or any(re.match(r"(DbSet|IQueryable|ILogger|IServiceProvider)\b", t) for _, t in fields):
            return False
        hdr = " ".join(self.src.lines(sym["path"])[sym["start"] - 1:sym["start"] + 1])
        if re.search(r":\s*[\w.]*(DbContext|Controller|ControllerBase|BackgroundService|Hub)\b", hdr):
            return False
        nm = self.db.execute("SELECT COUNT(*) FROM symbols WHERE parent=? AND kind IN ('method','fn')", (sym["id"],)).fetchone()[0]
        return nm <= max(2, len(fields) // 2)

    def dto_names(self, text):
        """Candidate type names in a signature / body: capitalised identifiers in type positions."""
        names = re.findall(r"(?<![\w.])([A-Z]\w{2,})(?:\[\]|\?|<|>|\s+\w+\s*[,)=]|\s*\(|\s*\{)", text)
        names += re.findall(r"<\s*([A-Z]\w{2,})(?:\[\])?\s*>", text)
        return [n for n in dict.fromkeys(names) if n not in _BUILTIN]

    def table_cols(self, name):
        """Schema columns of a table, with the SQL type when the CREATE TABLE line can be read."""
        cols = [c for c, in self.db.execute("SELECT col FROM x_col WHERE tbl=? GROUP BY col ORDER BY MIN(rowid)", (name,))]
        types = {}
        for path, line in self.db.execute("SELECT f.path,d.line FROM x_def d JOIN files f ON f.id=d.file_id WHERE d.tbl=? AND d.kind='c' "
                                          "AND f.path LIKE '%.sql' LIMIT 2", (name,)):
            for l in self.src.lines(path)[line - 1:line + 120]:
                m = re.match(r'^\s*"?(\w+)"?\s+([A-Za-z][\w ]*?(?:\([\d, ]+\))?)(?:\s+(?:NOT|NULL|DEFAULT|PRIMARY|REFERENCES|GENERATED|UNIQUE|CHECK|CONSTRAINT|COLLATE)\b|\s*,|\s*$)', l, re.I)
                if m and m.group(1).lower() in cols and m.group(1).lower() not in types:
                    types[m.group(1).lower()] = m.group(2).split()[0].lower()
                if l.strip().startswith(");"):
                    break
            if types:
                break
        order = {c: i for i, c in enumerate(types)}
        cols.sort(key=lambda c: (c not in order, order.get(c, 0)))
        return [(c, types.get(c, "")) for c in cols]

    def entity_of(self, tid, tname):
        """Entity / model classes mapped to a table (x_site ent names, then a class named like the table)."""
        names = [e for k, p, ln, e in self.db.execute("SELECT s.kind,f.path,s.line,s.ent FROM x_site s JOIN files f ON f.id=s.fid WHERE s.tid=?", (tid,)) if e]
        cand = []
        for n in dict.fromkeys(names):
            for s in self.type_syms(n):
                if s["kind"] in ("class", "record", "struct") and not _is_test(s["path"]):
                    cand.append(s)
                    break
        if not cand:
            base = "".join(w.capitalize() for w in tname.split("_"))
            for n in (base, base[:-1] if base.endswith("s") else None, base[:-3] + "y" if base.endswith("ies") else None):
                if n:
                    cand += [s for s in self.type_syms(n) if s["kind"] in ("class", "record", "struct") and not _is_test(s["path"])][:1]
                if cand:
                    break
        return cand[:2]

    def tests_for_ids(self, ids, file_path=None):
        res = T.tests_for(self.db, ids, file_path, None, True, static=self.q.static_tests) if ids or file_path else []
        return [r for r in res if r["conf"] == "r"] or res

    def tests_by_recv(self, sym, owner):
        """Code in test files that calls the target: methods the test detector did not flag (no known test attribute), or calls
        `Owner.Method(...)` whose edge stayed unresolved (overloads / same name elsewhere)."""
        rows = self.db.execute("SELECT DISTINCT r.src FROM refs r WHERE r.dst=? AND r.kind='call' AND r.src IS NOT NULL LIMIT 200", (sym["id"],)).fetchall()
        if owner:
            rows += self.db.execute("SELECT DISTINCT r.src FROM refs r JOIN names n ON n.id=r.name_id JOIN names v ON v.id=r.recv_id "
                                    "WHERE n.name=? AND v.name=? AND r.src IS NOT NULL LIMIT 200", (sym["name"], owner["name"])).fetchall()
        return [x for x in (self.q.sym(r[0]) for r in dict.fromkeys(rows)) if x and _is_test(x["path"])]

    def tests_importing(self, path):
        """Test files that import the target file (any alias prefix: `@/api/x`, `../api/x`)."""
        stem = path.rpartition("/")[2].rsplit(".", 1)[0]
        parent = path.rpartition("/")[0].rpartition("/")[2]
        specs = dict(self.db.execute("SELECT id, name FROM names WHERE name LIKE ? OR name LIKE ? LIMIT 50", (f"%/{stem}", f"%/{stem}.%")).fetchall())
        if not specs:
            return []
        rows = [(p, specs[sp]) for p, sp in self.db.execute(
            f"SELECT DISTINCT f.path, i.spec_id FROM imports i JOIN files f ON f.id=i.file_id WHERE i.spec_id IN ({','.join('?' * len(specs))})", list(specs))]
        out = [p for p, spec in rows if _is_test(p) and (f"{parent}/{stem}" in spec or spec.startswith("."))]
        return list(dict.fromkeys(out))

    def tests_by_name(self, stem):
        """Test files named after the target (FooTests.cs, foo.test.ts): the fallback when no call edge reaches it."""
        rows = self.db.execute("SELECT DISTINCT f.path FROM files f JOIN symbols s ON s.file_id=f.id AND s.is_test=1 WHERE LOWER(f.path)" + LIKE + " LIMIT 6",
                               (f"%{esc(stem.lower())}%",)).fetchall()
        return [r[0] for r in rows if _is_test(r[0]) or "test" in r[0].lower()]


def _is_test(p):
    from .cli import _is_test_path
    return _is_test_path(p)


def _fields_text(fields, cap=24):
    s = ", ".join(f"{n}:{_short(t)}" if t else n for n, t in fields[:cap])
    return s + (f", +{len(fields) - cap}" if len(fields) > cap else "")


def _short(t):
    t = re.sub(r"\s+", "", t)
    return t if len(t) <= 28 else t[:26] + ".."


def _clip(lines, max_tokens, more_hint):
    out, used = [], 0
    for i, l in enumerate(lines):
        t = fmt.tokens(l) + 1
        if used + t > max_tokens - 12 and out:
            out.append(f"+{len(lines) - i} more lines ({more_hint})")
            break
        used += t
        out.append(l)
    return "\n".join(out)


# --- context -----------------------------------------------------------------------------------------------------------
def _resolve_target(c, target):
    t = target.strip().replace("\\", "/")
    if "/" in t or re.search(r"\.(cs|ts|tsx|js|jsx|php|sql|vue|svelte|py)$", t):
        f = c.db.execute("SELECT path FROM files WHERE path=?", (t,)).fetchone()
        if not f:
            f = c.db.execute("SELECT path FROM files WHERE path" + LIKE + " ORDER BY length(path) LIMIT 1", (f"%{esc(t)}",)).fetchone() or \
                c.db.execute("SELECT path FROM files WHERE path" + LIKE + " ORDER BY length(path) LIMIT 1", (f"%{esc(t)}%",)).fetchone()
        if f:
            return "file", f[0], []
    syms = c.q.where(t, limit=20)
    last = t.split("::")[-1].split(".")[-1].lower()
    ex = [s for s in syms if s["name"].lower() == last]
    syms = [s for s in (ex or syms) if s["kind"] != "route" and not _is_test(s["path"])] or (ex or syms)
    if not syms:
        return None, None, []
    return "sym", syms[0], syms[1:]


def context(g, target, max_tokens=DEFAULT_TOKENS, show_all=False):
    c = Ctx(g)
    kind, tgt, others = _resolve_target(c, target)
    if kind is None:
        return f"none (no symbol or file '{target}': where {target})"
    out = []
    if kind == "file":
        path = tgt
        o = c.outline(path)                    # not q.file_outline: resolving its imports walks the workspace (slow on a big repo)
        syms = o["symbols"] if o else []
        methods = [s for s in syms if s["kind"] in ("fn", "method")]
        focus_ids = [s["id"] for s in methods][:80]
        out.append(f"context file {path} {o['lang'] if o else ''} {o['nlines'] if o else 0}L")
        outline = [s for s in syms if s["kind"] in TYPE_KINDS + ("fn", "method", "ctor")]
        routes = o["routes"] if o else []
        body_text = "\n".join(c.src.lines(path))
        near = path
        stem = re.sub(r"\.(test|spec)$", "", path.rpartition("/")[2].rsplit(".", 1)[0])
    else:
        s = tgt
        path = s["path"]
        out.append(f"context {s['kind']} {s['qname']} {c.F(path)}:{s['start']}-{s['end']}" + (f" (+{len(others)} more matches: path::name narrows)" if others else ""))
        out.append("sig " + (s["sig"] or s["name"])[:220])
        par = c.db.execute("SELECT parent FROM symbols WHERE id=?", (s["id"],)).fetchone()[0]
        owner = c.q.sym(par) if par else None
        if s["kind"] in TYPE_KINDS:
            owner = s
        members = []
        if owner and owner["kind"] in TYPE_KINDS:
            members = [c.q.sym(i) for i, in c.db.execute("SELECT id FROM symbols WHERE parent=? AND kind!='route' ORDER BY start", (owner["id"],))]
        outline = members
        routes = [c.q.sym(r) for r, in c.db.execute("SELECT src FROM refs WHERE dst=? AND kind='handler' AND src IS NOT NULL", (s["id"],))]
        routes = [r for r in routes if r]
        focus_ids = [s["id"]] if s["kind"] in ("fn", "method", "ctor") else [m["id"] for m in members if m and m["kind"] in ("fn", "method")]
        body_text = c.src.text(path, s["start"], s["end"])
        near = path
        stem = (owner or s)["name"]
    # outline
    if outline:
        own = tgt if kind == "sym" else None
        parts = [("*" if own and m["id"] == own["id"] else "") + f"{m['start']} {m['name']}" for m in outline if m]
        cap = 40
        out.append(f"outline ({len(parts)}): " + " | ".join(parts[:cap]) + (f" | +{len(parts) - cap}" if len(parts) > cap else ""))
    if routes:
        out.append("routes: " + ", ".join(f"{r['name']}@{r['start']}" for r in routes[:6]) + (f" +{len(routes) - 6}" if len(routes) > 6 else ""))
    # types: DTO / request / response shapes
    tl = []
    seen = set()
    if kind == "file" and (near.endswith((".ts", ".tsx", ".js", ".jsx", ".vue"))):
        for nm, (st, en, flds) in ts_types(c.src, near).items():
            if flds:
                tl.append(f"  {nm} {c.F(near)}:{st}-{en} {{ {_fields_text(flds, 20)} }}")
                seen.add(nm)
    for nm in c.dto_names(body_text if kind == "sym" else "\n".join(f"{m['sig']}" for m in outline if m) + "\n" + body_text[:20000]):
        if nm in seen or len(tl) >= 8:
            continue
        ts = c.dto_type(nm, near)
        if ts:
            flds = c.fields(ts)
            if c.is_dto(ts, flds):
                seen.add(nm)
                tl.append(f"  {ts['kind']} {nm} {c.F(ts['path'])}:{ts['start']}-{ts['end']} {{ {_fields_text(flds)} }}")
    if kind == "sym" and tgt["kind"] in TYPE_KINDS and tgt["name"] not in seen:
        flds = c.fields(tgt)
        if flds:
            tl.insert(0, f"  {tgt['kind']} {tgt['name']} {c.F(tgt['path'])}:{tgt['start']}-{tgt['end']} {{ {_fields_text(flds, 40)} }}")
    if kind == "sym" and tgt["lang"] in ("csharp", "cs", "c_sharp"):
        for ln, keys in anon_shapes(body_text):
            tl.append(f"  new{{}} @{tgt['start'] + ln} {{ {', '.join(keys[:24])}{', +' + str(len(keys) - 24) if len(keys) > 24 else ''} }}")
    # tables touched (call walk, 3 hops) + their schema columns + mapped entity
    found = c.X.down_tables(focus_ids, 3, ("r", "i") if not show_all else ("r", "i", "h")) if focus_ids else {}
    tabs = []
    for tid, f in sorted(found.items(), key=lambda kv: (kv[1]["hops"], "w" not in kv[1]["rw"]))[:5]:
        row = c.db.execute("SELECT name FROM x_tab WHERE id=?", (tid,)).fetchone()
        if not row:
            continue
        name = row[0]
        used = {k: cols_text(",".join(v)) for k, v in f["cols"].items()}
        rw = "".join(sorted(f["rw"], reverse=True))
        cols = c.table_cols(name)
        line = f"  {name} {rw}{'' if f['conf'] in ('r', 'i') else '~'}" + (f" hop{f['hops']}" if f["hops"] else "") + "".join(f" {k}{v}" for k, v in used.items() if v)
        full = not tabs or (f["hops"] == 0 and "w" in f["rw"])      # full schema for the main table and tables written directly
        if cols and full:
            line += f"\n    cols({len(cols)}): " + ", ".join(f"{n} {t}".strip() for n, t in cols[:30]) + (f", +{len(cols) - 30}" if len(cols) > 30 else "")
        elif cols:
            line += f" cols({len(cols)})"
        for e in c.entity_of(tid, name)[:1]:
            line += f"\n    entity {e['name']} {c.F(e['path'])}:{e['start']}-{e['end']}"
            miss = _unmapped(c.fields(e), cols)
            if miss and full:
                line += " not in table: " + ", ".join(miss[:8]) + (f" +{len(miss) - 8}" if len(miss) > 8 else "")
            seen.add(e["name"])
        tabs.append(line)
    if tl:
        out.append("types:")
        out += tl[:10]
    if tabs:
        out.append("tables:")
        out += tabs
    # tests: static links first, then code in test files that calls the target (helpers the test detector does not flag,
    # unresolved `Owner.Method(..)` calls), then the tests of the rest of the class
    tests = c.tests_for_ids(focus_ids, path if kind == "file" else None)
    how = "calls"
    tl2, paths = [], set()
    for r in tests[:6]:
        tag = {"coverage": "cov", "static": f"s{r['hop']}", "changed": "chg"}[r["prov"]]
        sy = c.q.db.execute("SELECT s.start FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.path=? AND s.name=? AND s.is_test=1 LIMIT 1",
                            (r["test_path"], r["test_name"].split(".")[-1])).fetchone()
        tl2.append(f"  {r['test_name']} {c.F(r['test_path'])}:{sy[0] if sy else 0} {tag}")
        paths.add(r["test_path"])
    if kind == "sym" and tgt["kind"] in ("fn", "method", "ctor") and len(tl2) < 6:
        extra = [t for t in c.tests_by_recv(tgt, owner if owner is not tgt else None) if t["path"] not in paths]
        for t in extra[:6 - len(tl2)]:
            tl2.append(f"  {t['qname']} {c.F(t['path'])}:{t['start']} call")
            paths.add(t["path"])
        tests = list(tests) + extra
    if not tl2 and kind == "sym" and outline:
        tests = c.tests_for_ids([m["id"] for m in outline if m and m["kind"] in ("fn", "method")])
        for r in tests[:6]:
            tl2.append(f"  {r['test_name']} {c.F(r['test_path'])} (tests the class, not this member)")
        how = "class"
    if not tl2 and kind == "file":
        imp = c.tests_importing(path)
        for p in imp[:5]:
            tl2.append(f"  file {c.F(p)} (imports it)")
        tests, how = imp, "import"
    if not tl2:
        for p in c.tests_by_name(stem)[:4]:
            tl2.append(f"  file {c.F(p)} (by name: unverified)")
        tests, how = tl2, "name"
    if tl2:
        out.append(f"tests ({len(tests)}, {how}):")
        out += tl2
    else:
        out.append("tests: none found (calls or name)")
    legend = [f"F{i + 1}={p}" for i, p in enumerate(c.files)]
    return _clip(out + legend, max_tokens, f"--max-tokens {max_tokens * 2}") if not legend else _fit(out, legend, max_tokens)


def _fit(body, legend, max_tokens):
    """Keep the legend (paths) whole; clip the body to what is left."""
    lt = sum(fmt.tokens(l) + 1 for l in legend)
    text = _clip(body, max(max_tokens - lt, 40), f"--max-tokens {max_tokens * 2}")
    used = set(re.findall(r"\bF(\d+)\b", text))
    return text + "\n" + "\n".join(l for l in legend if l.split("=")[0][1:] in used)


# --- contract ----------------------------------------------------------------------------------------------------------
def _is_route_text(t):
    up = t.strip().split(" ", 1)[0].upper()
    return t.strip().startswith("/") or up in ("GET", "POST", "PUT", "PATCH", "DELETE", "ANY")


def _pick_route(c, t):
    """Routes for 'VERB /path' or '/path': same normalized key first (`{id}` matches `{id:long}`), then substring."""
    from .xlayer import route_key
    t = t.strip()
    parts = t.split(" ", 1)
    verb, p = (parts[0].upper(), parts[1].strip()) if len(parts) == 2 and parts[0].upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "ANY") else (None, t)
    key = route_key(p)
    pre = p.split("{")[0].split(":")[0].rstrip("/") or "/"
    rows = c.q.route(pre)
    if verb:
        rows = [r for r in rows if r["route"]["name"].upper().startswith(verb + " ")] or rows
    exact = [r for r in rows if route_key(r["route"]["name"].split(" ", 1)[-1]) == key]
    sub = [r for r in rows if p.lower() in r["route"]["name"].lower()]
    return exact or sub or ([] if "{" in p else rows)


def _cheap_imports(c, path):
    """Indexed files a TS/JS file imports, resolved by path only: `./x`, `../x` and the `@/x` / `~/x` alias for the nearest `src/`.
    (The full resolver reads every workspace config: too slow for one query on a big repo.)"""
    import posixpath
    base = path.rpartition("/")[0]
    src_root = path[:path.find("/src/") + 4] if "/src/" in path else (path[:3] if path.startswith("src/") else base)
    out = []
    for (spec,) in c.db.execute("SELECT DISTINCT n.name FROM imports i JOIN names n ON n.id=i.spec_id WHERE i.file_id=(SELECT id FROM files WHERE path=?)", (path,)):
        if spec.startswith("."):
            stem = posixpath.normpath(posixpath.join(base, spec))
        elif spec[:2] in ("@/", "~/"):
            stem = posixpath.normpath(posixpath.join(src_root, spec[2:]))
        else:
            continue
        for ext in (".ts", ".tsx", "/index.ts", ".js", ".jsx", ""):
            if c.db.execute("SELECT 1 FROM files WHERE path=?", (stem + ext,)).fetchone():
                out.append(stem + ext)
                break
    return out


def _ts_shapes_for_holder(c, holder):
    """TS types a client call site works with: generic args / annotations in the holder's code, resolved in its file or the files it imports."""
    path = holder["path"]
    text = c.src.text(path, holder["start"], holder["end"]) if holder.get("kind") != "file" else "\n".join(c.src.lines(path))
    names = re.findall(r"<\s*([A-Z]\w+)(?:\[\])?\s*[,>]", text) + re.findall(r":\s*(?:Promise<)?([A-Z]\w+)(?:\[\])?", text)
    names = [n for n in dict.fromkeys(names) if n not in _BUILTIN]
    local = ts_types(c.src, path)
    out = []
    for n in names:
        if n in local:
            out.append((n, path, local[n]))
            continue
        for s in c.type_syms(n, path)[:1]:
            tt = ts_types(c.src, s["path"]).get(n)
            if tt:
                out.append((n, s["path"], tt))
                break
        else:                                   # type aliases are not graph symbols: look in the files this one imports
            if "_imp" not in holder:
                holder["_imp"] = _cheap_imports(c, path)
            for pth in holder["_imp"][:30]:
                tt = ts_types(c.src, pth).get(n)
                if tt:
                    out.append((n, pth, tt))
                    break
    # nested types, two levels down: a field typed with another type of the same file (`items: Row[]`, `exception: Ex | null`)
    for level in range(2):
        more = []
        for n, p, (st, en, flds) in out:
            loc = ts_types(c.src, p)
            for fn, ft in flds:
                for sub in re.findall(r"[A-Z]\w+", ft):
                    if sub in loc and sub not in [x[0] for x in out + more] and loc[sub][2]:
                        more.append((sub, p, loc[sub]))
        if not more:
            break
        out += more
    return out


def _norm(n):
    return norm_col(n.rstrip("?"))


def _align(cols, layers, cap=45, xcap=14):
    """One row per SQL column: `col type | Layer1 field | Layer2 field` (`-` = that layer has no such field); then one row per field
    that no column backs, `(no col) | ...`, so a field present in the DTO but missing in the TS interface (or the reverse) shows."""
    rows = []
    idx = [{_norm(f): f for f, t in flds} for _, flds in layers]
    colk = {_norm(n) for n, _ in cols}
    for n, t in cols[:cap]:
        k = _norm(n)
        rows.append(f"  {n}{' ' + t if t else ''} | " + " | ".join(d.get(k, "-") for d in idx))
    if len(cols) > cap:
        hit = sum(1 for n, _ in cols[cap:] if any(_norm(n) in d for d in idx))
        rows.append(f"  +{len(cols) - cap} more columns ({hit} matched in a layer)")
    extra = []
    for _, flds in layers:
        for f, t in flds:
            k = _norm(f)
            if k not in colk and k not in extra and _scalar(t):
                extra.append(k)
    for k in extra[:xcap]:
        rows.append("  (no col) | " + " | ".join(d.get(k, "-") for d in idx))
    if len(extra) > xcap:
        rows.append(f"  +{len(extra) - xcap} more fields with no column")
    return rows


def _scalar(t):
    """A field type that maps to a column (not a navigation property / collection)."""
    b = re.sub(r"[?\s]", "", t or "")
    return not b or b.split("<")[0] in _SCALARS or b[:1].islower() or b.startswith(("byte[]", "int[]", "string[]", "Guid[]", "long[]"))


def _unmapped(fields, cols):
    if not cols:
        return []
    cn = {_norm(n) for n, _ in cols}
    return [f for f, t in fields if _scalar(t) and _norm(f) not in cn]


def _overlap(flds, colset):
    return sum(1 for f, _ in flds if _norm(f) in colset)




def _backend_shapes(c, h):
    """[(label, fields, display)] of the data shapes a handler works with: visible DTO types it names, anonymous `new { }` objects."""
    out = []
    body = c.src.text(h["path"], h["start"], h["end"])
    for nm in c.dto_names(body):
        ts = c.dto_type(nm, h["path"])
        if ts:
            flds = c.fields(ts)
            if c.is_dto(ts, flds):
                out.append((nm, flds, f"{nm} {c.F(ts['path'])}:{ts['start']}"))
    for ln, keys in anon_shapes(body, 4):
        out.append((f"{h['name']}.new@{h['start'] + ln}", [(k, "") for k in keys], f"new{{{len(keys)}}}@{h['start'] + ln}"))
    # helpers in the same file that build the response object (`ToDto(e)` returning `new { .. }`)
    for (dst,) in c.db.execute("SELECT DISTINCT r.dst FROM refs r JOIN symbols s ON s.id=r.dst WHERE r.src=? AND r.kind='call' AND r.conf='r' "
                               "AND s.file_id=(SELECT file_id FROM symbols WHERE id=?) LIMIT 12", (h["id"], h["id"])).fetchall():
        hs = c.q.sym(dst)
        if not hs or hs["end"] - hs["start"] > 60:
            continue
        for ln, keys in anon_shapes(c.src.text(hs["path"], hs["start"], hs["end"]), 1):
            out.append((f"{hs['name']}.new@{hs['start'] + ln}", [(k, "") for k in keys], f"{hs['name']}->new{{{len(keys)}}}@{hs['start'] + ln}"))
    return out


def _client_shapes(c, holder):
    """TS types at a UI call site: the ones its code names first, then every other type of its file (a mutation's body or a
    nested row type often carries the table's fields)."""
    named = _ts_shapes_for_holder(c, holder)
    have = {(n, p) for n, p, _ in named}
    rest = [(n, holder["path"], t) for n, t in ts_types(c.src, holder["path"]).items() if (n, holder["path"]) not in have and t[2]]
    return named, rest


def _best(cands, keyset, min_hits):
    """Highest field overlap with `keyset`; None below `min_hits`."""
    best = None
    for cd in cands:
        sc = _overlap(cd[1], keyset)
        if sc >= min_hits and (best is None or sc > best[0]):
            best = (sc, cd)
    return best[1] if best else None


def contract(g, target, max_tokens=DEFAULT_TOKENS, show_all=False):
    c = Ctx(g)
    t = target.strip()
    out = []
    routes, tables = [], []
    if _is_route_text(t):
        rr = _pick_route(c, t)
        if not rr:
            return f"none (no route matching '{t}')"
        r = rr[0]
        routes = [(r["route"], r["handler"])]
        out.append(f"contract route {r['route']['name']} {c.F(r['route']['path'])}:{r['route']['start']}" + (f" (+{len(rr) - 1} more routes match)" if len(rr) > 1 else ""))
        tabs, _ui = c.X.route_x(r["route"], r["handler"], 3, show_all)
        tables = [(nm, rw) for nm, rw, hops, conf, *_ in tabs if show_all or conf in ("r", "i")][:5]
    else:
        tl = c.X.tables_like(t, 3)
        if not tl:
            from .cli import none_table
            return none_table(c.db, t)
        name = tl[0][1]
        tables = [(name, "")]
        out.append(f"contract table {name}" + (f" (also: {', '.join(x[1] for x in tl[1:])})" if len(tl) > 1 else ""))
        rs = []
        for tt in c.X.table(name, 4, show_all)[:1]:
            for x in tt["touchers"]:
                for rid, h, cf in x["routes"][:4]:
                    if rid not in [y[0] for y in rs]:
                        rs.append((rid, "w" in x["rw"], h))
        rs.sort(key=lambda y: (not y[1], y[2]))
        for rid, _w, _h in rs[:8]:
            hd = c.db.execute("SELECT dst FROM refs WHERE src=? AND kind='handler' AND dst IS NOT NULL LIMIT 1", (rid,)).fetchone()
            routes.append((c.q.sym(rid), c.q.sym(hd[0]) if hd else None))
    # gather every candidate shape first, then choose by field overlap with the table
    back, client, ui_lines, route_lines = [], [], [], []
    for ri, (rsym, h) in enumerate(routes):
        if not h:
            route_lines.append(f"route {rsym['name']} {c.F(rsym['path'])}:{rsym['start']} (handler not resolved)")
            continue
        bs = _backend_shapes(c, h)
        back += [b + (ri,) for b in bs]
        route_lines.append(f"route {rsym['name']} -> {h['qname']} {c.F(h['path'])}:{h['start']}-{h['end']}" + (" dto: " + ", ".join(b[2] for b in bs[:4]) if bs else ""))
        for u, uc, ul in c.X.ui_calls(rsym["id"])[:4]:
            if _is_test(u["path"]):             # heuristic links (~) are kept: the field overlap with the table checks them
                continue
            named, rest = _client_shapes(c, u)
            client += [(n, t3[2], p, t3[0], t3[1], 0, ri) for n, p, t3 in named] + [(n, t3[2], p, t3[0], t3[1], 1, ri) for n, p, t3 in rest]
            ui_lines.append(f"ui{'' if uc in ('e', 'a') else '~'} {u['qname']} {c.F(u['path'])}:{ul}" + (" types: " + ", ".join(n for n, _, _ in named[:4]) if named else ""))
    # SQL layer: in route mode the table whose columns the shapes carry best (a GET that reads `a` and checks `b` is about `a`)
    cand_tabs = [(n, rw, c.table_cols(n)) for n, rw in tables[:5]]

    def fit(ct):
        ks = {_norm(x) for x, _ in ct[2]}
        return max([_overlap(b[1], ks) for b in back] + [0]) + max([_overlap(cl[1], ks) for cl in client] + [0])
    if len(cand_tabs) > 1:
        top = max(cand_tabs, key=fit)
        cand_tabs.remove(top)
        cand_tabs.insert(0, top)
    primary, cols = (cand_tabs[0][0], cand_tabs[0][2]) if cand_tabs else (None, [])
    colset = {_norm(n) for n, _ in cols}
    need = 2 if len(cols) > 3 else 1
    layers = []
    if primary:
        trow = c.db.execute("SELECT id FROM x_tab WHERE name=?", (primary,)).fetchone()
        defs = c.db.execute("SELECT f.path,d.line FROM x_def d JOIN files f ON f.id=d.file_id WHERE d.tbl=? AND d.kind='c' ORDER BY f.path LIKE '%.sql' DESC LIMIT 1", (primary,)).fetchone()
        out.append(f"sql {primary}" + (f" {c.F(defs[0])}:{defs[1]}" if defs else " (no CREATE TABLE seen)") + f" cols({len(cols)})"
                   + (f"; other tables: {', '.join(n + ' ' + rw for n, rw, _ in cand_tabs[1:])}" if len(cand_tabs) > 1 else ""))
        for e in (c.entity_of(trow[0], primary)[:1] if trow else []):
            flds = c.fields(e)
            out.append(f"entity {e['name']} {c.F(e['path'])}:{e['start']}-{e['end']} fields({len(flds)})")
            layers.append((e["name"], flds))
    out += route_lines[:5] + ([f"+{len(route_lines) - 5} more routes touch it"] if len(route_lines) > 5 else [])
    # DTO and TS type are chosen as a pair from ONE route (the server shape and the client type of the same exchange);
    # the pair carrying most of the table's columns wins. Mixing routes would show `-` cells that are not real mismatches.
    taken = {l[0] for l in layers}
    dto, ts, best_sc = None, None, -1
    for ri in sorted({x[-1] for x in back} | {x[-1] for x in client}):
        d = _best([b for b in back if b[-1] == ri and b[0] not in taken], colset, need) if colset else next((b for b in back if b[-1] == ri), None)
        keys = colset | {_norm(f) for f, _ in (d[1] if d else [])}
        cl = [x for x in client if x[-1] == ri]
        t2 = _best([x for x in cl if x[5] == 0], keys, need) or _best([x for x in cl if x[5] == 1], keys, need)
        sc = (_overlap(d[1], colset) if d else 0) + (_overlap(t2[1], colset) if t2 else 0) + (1000 if d and t2 else 0)
        if sc > best_sc:
            dto, ts, best_sc = d, t2, sc
    if dto:
        layers.append((dto[0], dto[1]))
    elif routes:
        out.append("dto: none with fields matching the columns")
    out += list(dict.fromkeys(ui_lines))[:5]
    if ts:
        out.append(f"ts {ts[0]} {c.F(ts[2])}:{ts[3]}-{ts[4]} fields({len(ts[1])})" + ("" if ts[5] == 0 else " (same file as the call, not named by it)"))
        layers.append(("ts " + ts[0], ts[1]))
    elif routes:
        out.append("ts: no client type matches" + ("" if ui_lines else " (no UI call linked to these routes)"))
    if cols:
        out.append("side by side: " + " | ".join(["sql"] + [l[0] for l in layers]))
        out += _align(cols, layers)
    else:
        for label, flds in layers:
            out.append(f"{label}: {_fields_text(flds, 40)}")
    legend = [f"F{i + 1}={p}" for i, p in enumerate(c.files)]
    return _fit(out, legend, max_tokens)
