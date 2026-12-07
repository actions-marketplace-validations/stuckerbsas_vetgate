"""Cross-layer queries over the derived edges (x_edge / x_tab): UI call -> route -> handler -> ... -> table. Plain records; fmt.py renders."""
from __future__ import annotations

import re
from collections import defaultdict, deque

from . import fmt
from .query import _sym, SEL, LIKE, esc

EXACT = ("r", "i", "e")


def merge_cols(parts):
    """["a,b", "b,c~"] -> "a,b,c~": union of the column lists of several edges; `~` when any contributor was unsure."""
    out, unsure = [], False
    for p in parts:
        if not p:
            continue
        if p.endswith("~"):
            p, unsure = p[:-1], True
        out += [c for c in p.split(",") if c and c not in out]
    return ",".join(out) + ("~" if unsure and out else "")


COLS_SHOWN = 3
COLS_FULL = False   # set per query by the CLI: --cols, or --col (the column filter wants to see the whole list)


def cols_text(cols):
    """"a,b~" -> "(a,b)~" (empty string for none). Long lists keep the first COLS_SHOWN: "(a,b,c,+20)" unless COLS_FULL."""
    if not cols:
        return ""
    parts = cols.rstrip("~").split(",")
    if not COLS_FULL and len(parts) > COLS_SHOWN + 1:
        parts = parts[:COLS_SHOWN] + [f"+{len(parts) - COLS_SHOWN}"]
    return "(" + ",".join(parts) + ")" + ("~" if cols.endswith("~") else "")


def _natural(path: str):
    """Sort key on the file name: digit runs compare as numbers (9_x < 10_x < 20240101_x)."""
    return [(0, int(t), "") if t.isdigit() else (1, 0, t.lower()) for t in re.split(r"(\d+)", path.rpartition("/")[2]) if t]


def has_col(cols, col):
    from .xlayer import norm_col
    return bool(cols) and norm_col(col) in {norm_col(c) for c in cols.rstrip("~").split(",")}


class XQ:
    def __init__(self, q):
        self.q, self.db = q, q.db
        self._kind: dict = {}
        self._sym: dict = {}

    # --- basics ------------------------------------------------------------------------------------------------------
    def sym(self, sid):
        if sid not in self._sym:
            self._sym[sid] = self.q.sym(sid)
        return self._sym[sid]

    def kind(self, sid):
        if sid not in self._kind:
            r = self.db.execute("SELECT kind FROM symbols WHERE id=?", (sid,)).fetchone()
            self._kind[sid] = r[0] if r else None
        return self._kind[sid]

    def file_sym(self, fid, line):
        """Pseudo symbol for a file-level fact (a call outside any function)."""
        p, lang = self.db.execute("SELECT path,lang FROM files WHERE id=?", (fid,)).fetchone()
        n = p.split("/")[-1]
        return {"id": 0, "path": p, "kind": "file", "name": n, "qname": n, "start": line, "end": line, "sig": "", "lang": lang}

    def holder(self, a, fid, line):
        return self.sym(a) if a else self.file_sym(fid, line)

    def tables_like(self, text, limit=8):
        t = text.lower().strip()
        rows = self.db.execute("SELECT id,name,defined,fid,line FROM x_tab WHERE name=?", (t,)).fetchall()
        if not rows:
            rows = self.db.execute("SELECT id,name,defined,fid,line FROM x_tab WHERE name" + LIKE + " ORDER BY defined DESC, length(name), name LIMIT ?", (f"%{esc(t)}%", limit)).fetchall()
        return rows

    # --- walks over the call graph ---------------------------------------------------------------------------------
    def callers(self, sid, allow):
        out = []
        pairs = [(sid, None)]
        s = self.sym(sid)
        if s and s["kind"] == "method":
            pairs += self.q._related(s)
        for mid, n in pairs:
            for src, conf in self.db.execute("SELECT src,conf FROM refs WHERE dst=? AND kind IN ('call','handler') AND src IS NOT NULL", (mid,)).fetchall():
                if n is not None:
                    conf = ("i" if n == 1 else "m") if conf == "r" else conf
                if conf in allow:
                    out.append((src, conf))
        return out

    def up(self, sid, depth, allow, want=None, cap=300):
        """Reverse BFS over call/handler edges: {symbol id: (hops, conf)} (conf is the weakest edge on the way). `want(kind)` filters what is returned."""
        seen = {sid: (0, "r")}
        dq = deque([sid])
        res = {}
        while dq and len(seen) < cap:
            cur = dq.popleft()
            h, cf = seen[cur]
            if h >= depth:
                continue
            for src, conf in self.callers(cur, allow):
                if src in seen:
                    continue
                c = conf if cf in ("r", "e") else cf
                if conf not in ("r", "e") and cf in ("r", "e"):
                    c = conf
                seen[src] = (h + 1, c)
                dq.append(src)
                if want is None or want(self.kind(src)):
                    res[src] = (h + 1, c)
        return res

    def down_tables(self, starts, depth, allow):
        """Forward BFS from `starts`: {table id: {rw set, hops, conf, via symbol}} for the tables read/written along the way."""
        seen = {s: (0, "r") for s in starts}
        dq = deque(starts)
        found: dict = {}
        while dq and len(seen) < 400:
            cur = dq.popleft()
            h, cf = seen[cur]
            for b, rw, conf, ln, cl in self.db.execute("SELECT b,rw,conf,line,cols FROM x_edge WHERE kind='t' AND a=?", (cur,)).fetchall():
                c = conf if cf == "r" else (cf if conf == "r" else "h")
                f = found.setdefault(b, {"rw": set(), "hops": h, "conf": c, "via": cur, "lines": set(), "cols": {}})
                f["rw"].add(rw)
                if h < f["hops"] or (h == f["hops"] and c == "r" and f["conf"] != "r"):
                    f["hops"], f["conf"], f["via"], f["lines"], f["cols"] = h, c, cur, set(), {}
                if f["via"] == cur:
                    f["lines"].add(ln)
                    if cl:
                        f["cols"].setdefault(rw, []).append(cl)
            if h >= depth:
                continue
            for dst, conf in self.db.execute("SELECT dst,conf FROM refs WHERE src=? AND kind IN ('call','handler') AND dst IS NOT NULL", (cur,)).fetchall():
                if conf == "r":
                    impl = self.q._via_impl(dst)
                    if impl:
                        dst, conf = impl, "i"
                if conf in allow and dst not in seen:
                    seen[dst] = (h + 1, conf if cf in ("r", "e") else "h")
                    dq.append(dst)
        return self.expand_routines(found)

    def tkind(self, tid):
        r = self.db.execute("SELECT kind FROM x_tab WHERE id=?", (tid,)).fetchone()
        return r[0] if r else None

    def expand_routines(self, found, rounds=3):
        """A routine / view in `found` also reaches the tables it reads or writes and the routines it calls (x_edge kind 'p')."""
        for _ in range(rounds):
            grew = False
            for tid, f in list(found.items()):
                if not self.tkind(tid):
                    continue
                for b, rw, ln in self.db.execute("SELECT b,rw,line FROM x_edge WHERE kind='p' AND a=?", (tid,)).fetchall():
                    if b not in found and rw in ("r", "w", "x"):
                        found[b] = {"rw": {rw}, "hops": f["hops"] + 1, "conf": f["conf"], "via": f["via"], "lines": set(f["lines"]), "cols": {}}
                        grew = True
            if not grew:
                break
        return found

    # --- where a table is defined / mapped ----------------------------------------------------------------------------
    def sites(self, tid, limit=3):
        """[(kind map|set|def, path, line, entity name | None)]: explicit mapping first, then CREATE TABLE, then convention-named sets."""
        rows = self.db.execute("SELECT s.kind,f.path,s.line,s.ent FROM x_site s JOIN files f ON f.id=s.fid WHERE s.tid=? "
                               "ORDER BY CASE s.kind WHEN 'map' THEN 0 WHEN 'def' THEN 1 ELSE 2 END, f.path, s.line", (tid,)).fetchall()
        return rows[:limit]

    # --- who uses the data function / hook (screens, components) ------------------------------------------------------
    def usage_lines(self, caller, callee, call_line, cap=3):
        """Lines inside `caller` where the value bound at the call line is used: `m = useX()` ... `m.mutate(..)`, `{ run } = useX()` ... `run(..)`."""
        try:
            L = (self.q.g.root / caller["path"]).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return []
        if not (1 <= call_line <= len(L)):
            return []
        txt = " ".join(L[call_line - 1:call_line + 1])
        m = re.search(r"(?:\{([^}]*)\}|\b(\w+))\s*(?::\s*[\w<>\[\]., ]+)?=\s*(?:await\s+)?(?:\w+\.)*" + re.escape(callee) + r"\b", txt)
        if not m:
            return []
        pats = []
        if m.group(1):
            for part in m.group(1).split(","):
                nm = part.split(":")[-1].split("=")[0].strip()
                if re.fullmatch(r"\w+", nm):
                    pats.append(re.compile(r"\b" + nm + r"\s*\("))
        elif m.group(2):
            pats.append(re.compile(r"\b" + m.group(2) + r"\s*(?:\.\s*\w+\s*)?\("))
        out = []
        for n in range(max(caller["start"], 1), min(caller["end"], len(L)) + 1):
            if n != call_line and any(p.search(L[n - 1]) for p in pats):
                out.append(n)
                if len(out) >= cap:
                    break
        return out

    def ui_up(self, holder, depth=3, allow=("r", "i"), show_tests=False, is_test=lambda p: False):
        """Callers of a UI data function / hook, 1..depth levels up: [{sym, hops, callee, lines}] (lines: the call, then the uses of its result)."""
        if not holder or not holder.get("id"):
            return []
        seen, out, frontier = {holder["id"]}, [], [(holder["id"], holder["name"])]
        for d in range(1, depth + 1):
            nxt = []
            for sid, nm in frontier:
                for src, conf, line in self.db.execute("SELECT src,conf,line FROM refs WHERE dst=? AND kind='call' AND src IS NOT NULL", (sid,)).fetchall():
                    if conf not in allow or src in seen:
                        continue
                    seen.add(src)
                    c = self.sym(src)
                    if not c or (not show_tests and is_test(c["path"])):
                        continue
                    out.append({"sym": c, "hops": d, "callee": nm, "lines": [line] + self.usage_lines(c, nm, line)})
                    nxt.append((src, c["name"]))
            frontier = nxt
        # screens and components first: callers in another file than the data function, then by distance
        out.sort(key=lambda u: (u["sym"]["path"] == holder["path"], u["hops"]))
        return out

    # --- UI side -------------------------------------------------------------------------------------------------------
    def ui_calls(self, rid):
        """Client calls matched to route `rid`: [(holder sym, conf, line)]."""
        out = []
        for a, rw, conf, fid, line in self.db.execute("SELECT a,rw,conf,fid,line FROM x_edge WHERE kind='c' AND b=?", (rid,)).fetchall():
            out.append((self.holder(a, fid, line), conf, line))
        return out

    # --- table -----------------------------------------------------------------------------------------------------------
    def migrations(self, name):
        """The table's migration history: [(path, kinds c(reate) a(lter) d(rop) w(rite), first line, {kind: first line})] over
        .sql files, oldest
        first (natural file-name order: numbered and timestamped migrations sort as written), and where a new one goes:
        (folder, newest .sql there) for the folder, among those touching the table, with the most .sql files."""
        rows = self.db.execute("SELECT f.path,d.kind,d.line FROM x_def d JOIN files f ON f.id=d.file_id WHERE d.tbl=? AND f.path LIKE '%.sql' "
                               "UNION ALL SELECT f.path,'w',s.line FROM x_sql s JOIN files f ON f.id=s.file_id "
                               "WHERE s.tbl=? AND s.src IS NULL AND s.kind='w' AND f.path LIKE '%.sql'", (name, name)).fetchall()
        by: dict = {}
        for p, k, ln in rows:
            d = by.setdefault(p, {})
            d[k] = min(d.get(k, ln), ln)
        migs = sorted(((p, "".join(k for k in "cadw" if k in ks), min(ks.values()), ks) for p, ks in by.items()), key=lambda m: _natural(m[0]))
        if not migs:
            return [], None
        dirs = {m[0].rpartition("/")[0] for m in migs}

        def sql_in(d):
            pat = (esc(d) + "/%") if d else "%"
            return [r[0] for r in self.db.execute("SELECT path FROM files WHERE path" + LIKE + " AND path LIKE '%.sql'", (pat,))
                    if r[0].rpartition("/")[0] == d]
        listing = {d: sql_in(d) for d in dirs}
        best = max(dirs, key=lambda d: (len(listing[d]), d))
        numbered = [p for p in listing[best] if p.rpartition("/")[2][:1].isdigit()]   # seeds / helpers next to the migrations do not count
        return migs, (best, max(numbered or listing[best], key=_natural, default=None))

    def table(self, text, depth=4, show_all=False, cap=120, col=None):
        """-> {tables:[...], touchers:[{sym, rw, conf, line, routes:[(route sym, hops, conf)]}], ui:[{sym, routes, rw, conf}]}"""
        allow = ("r", "i", "m", "h", "a") if show_all else ("r", "i")
        res = []
        for tid, name, defined, fid, line in self.tables_like(text):
            ed = self.db.execute("SELECT a,rw,conf,fid,line,cols FROM x_edge WHERE kind='t' AND b=?", (tid,)).fetchall()
            by: dict = {}
            nocol = 0
            for a, rw, conf, f, ln, cl in ed:
                if col and not has_col(cl, col):
                    nocol += 0 if cl else 1
                    continue
                k = a or ("f", f)
                d = by.setdefault(k, {"a": a, "fid": f, "rw": set(), "conf": conf, "line": ln, "lines": set(), "cols": {}})
                d["rw"].add(rw)
                d["lines"].add(ln)
                if cl:
                    d["cols"].setdefault(rw, []).append(cl)
                if conf == "r":
                    d["conf"] = "r"
            for rid, rw, f, ln in self.db.execute("SELECT a,rw,fid,line FROM x_edge WHERE kind='p' AND b=?", (tid,)).fetchall():
                if rw not in ("r", "w", "x", "o"):
                    continue
                if col:
                    continue
                d = by.setdefault(("rt", rid), {"a": None, "fid": f, "rw": set(), "conf": "r", "line": ln, "lines": set(), "cols": {}, "rt": rid})
                d["rw"].add(rw)
                d["lines"].add(ln)
            touchers = []
            ui: dict = {}
            for d in sorted(by.values(), key=lambda d: ("w" not in d["rw"], d["line"]))[:cap]:
                s = self.holder(d["a"], d["fid"], d["line"])
                routes = []
                if d.get("rt"):                           # a routine / view that touches this table: its callers' routes reach the table through it
                    rname, rk, rf, rl = self.db.execute("SELECT name,kind,fid,line FROM x_tab WHERE id=?", (d["rt"],)).fetchone()
                    s = dict(self.file_sym(rf or d["fid"], rl or d["line"]), kind={"f": "fn", "p": "proc", "g": "trigger", "v": "view"}.get(rk, "fn"), name=rname, qname=rname)
                    for (c,) in self.db.execute("SELECT DISTINCT a FROM x_edge WHERE kind='t' AND b=? AND a IS NOT NULL LIMIT 8", (d["rt"],)).fetchall():
                        if self.kind(c) == "route":
                            routes.append((c, 1, "r"))
                        else:
                            routes += [(r, h + 1, cc) for r, (h, cc) in self.up(c, depth, allow, want=lambda k: k == "route").items()]
                    routes = sorted(set(routes), key=lambda x: (x[1], x[2] != "r"))
                elif d["a"]:
                    if self.kind(d["a"]) == "route":
                        routes = [(d["a"], 0, "r")]
                    else:
                        routes = sorted(((r, h, c) for r, (h, c) in self.up(d["a"], depth, allow, want=lambda k: k == "route").items()), key=lambda x: (x[1], x[2] != "r"))
                touchers.append({"sym": s, "rw": "".join(sorted(d["rw"], reverse=True)), "conf": d["conf"], "line": d["line"], "lines": sorted(d["lines"]), "routes": routes,
                                 "cols": {k: merge_cols(v) for k, v in d["cols"].items()}})
                for r, h, c in routes[:6]:
                    for u, uc, ul in self.ui_calls(r):
                        key = (u["path"], u["qname"])
                        e = ui.setdefault(key, {"sym": u, "routes": [], "rw": set(), "conf": uc, "line": ul, "lines": set()})
                        e["lines"].add(ul)
                        rs = self.sym(r)
                        if rs["name"] not in [x[0] for x in e["routes"]]:
                            e["routes"].append((rs["name"], c if uc in EXACT else "h"))
                        e["rw"] |= d["rw"]
                        if uc not in EXACT or c not in ("r", "i"):
                            e["conf"] = "h"
            migs, nxt = self.migrations(name)
            res.append({"migs": migs, "mig_next": nxt, "kind": self.tkind(tid), "sites": self.sites(tid), "id": tid, "name": name, "defined": defined, "fid": fid, "line": line, "n_edges": len(ed), "nocol": nocol, "touchers": touchers, "ui": list(ui.values())})
        return res

    # --- route -----------------------------------------------------------------------------------------------------------
    def route_x(self, route_sym, handler, depth=3, show_all=False):
        """-> (tables [(name, rw str, hops, conf)], ui [(holder sym, conf)]) for one route."""
        allow = ("r", "i", "h") if show_all else ("r", "i")
        starts = [route_sym["id"]] + ([handler["id"]] if handler else [])
        found = self.down_tables(starts, depth, allow)
        tabs = []
        for tid, f in found.items():
            nm = self.db.execute("SELECT name FROM x_tab WHERE id=?", (tid,)).fetchone()[0]
            vs = self.sym(f["via"])
            tabs.append((nm, "".join(sorted(f["rw"], reverse=True)), f["hops"], f["conf"], vs["path"] if vs else None, sorted(f["lines"])[:3],
                         merge_cols([merge_cols(v) for k, v in f["cols"].items() if k == "w"] or [merge_cols(v) for v in f["cols"].values()])))
        tabs.sort(key=lambda t: ("w" not in t[1], t[2], t[0]))
        return tabs, self.ui_calls(route_sym["id"])

    # --- path ------------------------------------------------------------------------------------------------------------
    def starts(self, text):
        t = text.strip()
        up = t.split(" ", 1)[0].upper()
        rows = []
        if t.startswith("/") or up in ("GET", "POST", "PUT", "PATCH", "DELETE", "ANY"):
            rows = self.db.execute("SELECT id FROM symbols WHERE kind='route' AND LOWER(name)" + LIKE + " LIMIT 40", (f"%{esc(t.lower())}%",)).fetchall()
            return [r[0] for r in rows]
        if "/" in t or "." in t.split("::")[-1][-6:] and "::" not in t:
            fs = self.db.execute("SELECT id FROM files WHERE path" + LIKE + " LIMIT 3", (f"%{esc(t.replace(chr(92), '/'))}%",)).fetchall()
            if fs:
                return [r[0] for f in fs for r in self.db.execute("SELECT id FROM symbols WHERE file_id=? AND kind IN ('fn','method') LIMIT 200", (f[0],))]
        return [s["id"] for s in self.q.callable_targets(text) if s["kind"] in ("fn", "method")]

    def path(self, frm, table_name, show_all=False, maxd=9):
        """Shortest chain from `frm` (route / file / symbol) to a symbol touching the table. -> [(sym, how)] + table record, or None."""
        t = self.tables_like(table_name, 1)
        starts = self.starts(frm)
        if not t or not starts:
            return None
        tid, tname = t[0][0], t[0][1]
        allow = ("r", "i", "h") if show_all else ("r", "i")
        goal = {a: (rw, conf) for a, rw, conf in self.db.execute("SELECT a,rw,conf FROM x_edge WHERE kind='t' AND b=? AND a IS NOT NULL", (tid,))}
        gcols = defaultdict(list)
        for a, rw, cl in self.db.execute("SELECT a,rw,cols FROM x_edge WHERE kind='t' AND b=? AND a IS NOT NULL AND cols IS NOT NULL", (tid,)):
            gcols[(a, rw)].append(cl)
        parent = {s: None for s in starts}
        dq = deque((s, 0) for s in starts)
        end = None
        capped = False   # the walk stopped at maxd with edges still unexplored: "no path" would be a lie
        while dq:
            cur, d = dq.popleft()
            if cur in goal:
                end = cur
                break
            if d >= maxd:
                capped = capped or self.db.execute("SELECT 1 FROM refs WHERE src=? AND kind IN ('call','handler') AND dst IS NOT NULL LIMIT 1", (cur,)).fetchone() is not None
                continue
            nxt = []
            for dst, conf, kind, line in self.db.execute("SELECT dst,conf,kind,line FROM refs WHERE src=? AND kind IN ('call','handler') AND dst IS NOT NULL", (cur,)).fetchall():
                if conf == "r":
                    impl = self.q._via_impl(dst)
                    if impl:
                        dst, conf = impl, "i"
                if conf in allow:
                    nxt.append((dst, "handler" if kind == "handler" else ("call" if conf == "r" else "call" + fmt.MARK.get(conf, "")), line))
            for rid, conf, ln in self.db.execute("SELECT b,conf,line FROM x_edge WHERE kind='c' AND a=?", (cur,)).fetchall():
                if conf in ("e",) or show_all:
                    nxt.append((rid, "http" + ("" if conf == "e" else fmt.MARK.get(conf, "~")), ln))
            for dst, how, line in nxt:
                if dst not in parent:
                    parent[dst] = (cur, how, line)
                    dq.append((dst, d + 1))
        if end is None:
            return {"table": tname, "chain": [], "capped": capped, "maxd": maxd}
        chain, cur, nxt_line = [], end, None
        tl = sorted({ln for (ln,) in self.db.execute("SELECT line FROM x_edge WHERE kind='t' AND b=? AND a=?", (tid, end))})[:4]
        nxt_line = tl
        while cur is not None:
            p = parent[cur]
            chain.append((self.sym(cur), p[1] if p else "start", nxt_line))   # how it was reached, line(s) INSIDE this node where the path continues
            nxt_line = [p[2]] if p and p[2] else []
            cur = p[0] if p else None
        chain.reverse()
        rw = goal[end][0]
        return {"table": tname, "chain": chain, "rw": rw, "conf": goal[end][1], "lines": tl, "cols": merge_cols(gcols.get((end, rw), []))}
