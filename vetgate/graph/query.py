"""Query API (usable by a future MCP server). Returns plain records; rendering lives in fmt.py."""
from __future__ import annotations

from . import tests as T
from .resolve import Resolver

TYPES = ("class", "iface", "struct", "trait", "enum", "record")
SEL = ("SELECT s.id,f.path,s.kind,s.name,p.name,p.kind,s.start,s.end,s.sig,f.lang,s.is_test,s.route_method,s.route_path "
       "FROM symbols s JOIN files f ON f.id=s.file_id LEFT JOIN symbols p ON p.id=s.parent")


LIKE = " LIKE ? ESCAPE '\\'"   # every LIKE on user text: `%` and `_` are literal (`where %` must not match everything)


def esc(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _sym(r):
    if r is None:
        return None
    sid, path, kind, name, pn, pk, st, en, sig, lang, is_test, rm, rp = r
    sig = name + sig[1:] if sig and sig[0] == "" else name + (sig or "")
    q = f"{pn}.{name}" if pn and pk in TYPES else name
    return {"id": sid, "path": path, "kind": "test" if is_test and kind == "method" else kind, "name": name, "qname": q, "start": st, "end": en,
            "sig": sig, "lang": lang}


class Q:
    def __init__(self, graph):
        self.g, self.db = graph, graph.db
        self.R = Resolver(graph.db, graph.root)

    def sym(self, sid):
        return _sym(self.db.execute(SEL + " WHERE s.id=?", (sid,)).fetchone())

    # --- symbol lookup ---------------------------------------------------------------------------------------------
    def match(self, text, exact_only=False, kinds=None, limit=60):
        path_filter = None
        if "::" in text:
            path_filter, text = text.split("::", 1)
        base = SEL + " WHERE s.kind NOT IN ('route')"
        args = []
        if path_filter:
            base += " AND f.path" + LIKE
            args.append(f"%{esc(path_filter)}%")
        if kinds:
            base += f" AND s.kind IN ({','.join('?' * len(kinds))})"
            args += list(kinds)
        last = text.split(".")[-1]
        ex = [_sym(r) for r in self.db.execute(base + " AND s.name=?", [*args, last]).fetchall()]
        if "." in text:
            t = text.lower()
            ex = [s for s in ex if s["qname"].lower() == t or s["qname"].lower().endswith("." + t)]   # whole name parts: `OrderService.Save` is not `IOrderService.Save`
        if ex or exact_only:
            return ex[:limit]
        low = [_sym(r) for r in self.db.execute(base + " AND LOWER(s.name)" + LIKE, [*args, f"%{esc(last.lower())}%"]).fetchall()]
        return sorted(low, key=lambda s: (0 if s["name"].lower() == last.lower() else 1 if s["name"].lower().startswith(last.lower()) else 2, len(s["name"]), s["path"]))[:limit]

    def where(self, text, limit=60):
        out = self.match(text, kinds=None, limit=limit * 3)
        out = [s for s in out if s["kind"] != "test"] or out
        rank = {"class": 0, "iface": 0, "struct": 0, "fn": 1, "method": 1}
        return sorted(out, key=lambda s: (rank.get(s["kind"], 2),))[:limit]

    find = where   # old name

    def registrations(self, text, limit=20):
        """DI container registrations naming the type as service or implementation:
        [{path, line, svc, impl, life, via (enclosing method name or None), impl_sym}]."""
        name = text.split("::")[-1].split(".")[-1].strip()
        if not name:
            return []
        rows = self.db.execute("SELECT f.path,d.line,d.svc,d.impl,d.life,s.name,s.kind FROM x_di d JOIN files f ON f.id=d.file_id LEFT JOIN symbols s ON s.id=d.src "
                               "WHERE d.svc=? OR d.impl=? ORDER BY d.svc<>?, f.path, d.line LIMIT ?", (name, name, name, limit)).fetchall()
        out = []
        for path, line, svc, impl, life, via, vk in rows:
            cand = [x for x in self.match(impl, exact_only=True, kinds=("class", "struct", "record")) if x["name"] == impl] if impl and impl != svc else []
            out.append({"path": path, "line": line, "svc": svc, "impl": impl, "life": life, "via": via if vk in ("method", "fn") else None,
                        "impl_sym": cand[0] if len(cand) == 1 else None})
        return out

    def callable_targets(self, text):
        t = self.match(text, kinds=("fn", "method", "class", "iface", "struct", "record"))
        ex = [s for s in t if s["name"].lower() == text.split("::")[-1].split(".")[-1].lower()]
        return (ex or t)[:12]

    # --- edges -----------------------------------------------------------------------------------------------------
    def _related(self, s):
        """[(method id, n)]: interface / base-class methods that `s` implements, with n = how many classes implement that
        method (n == 1: a call through the interface can only reach `s`)."""
        out = []
        if s["kind"] == "method":
            par = self.db.execute("SELECT parent FROM symbols WHERE id=?", (s["id"],)).fetchone()[0]
            if par:
                for b in self.R.bases(par):
                    m = self.R.member(b, s["name"])
                    if m:
                        out.append((m, max(1, len(self.R.impl_methods(m, cap=2)))))
        return out

    def callers(self, text, depth=1, show_all=False):
        """Items {sym,line,conf,depth}; conf r resolved, i via an interface with one implementation, m via an interface with
        several, h heuristic (unique name), a ambiguous name. Deeper levels only follow edges that are shown (r, i) unless show_all."""
        targets = self.callable_targets(text)
        seen, items, frontier = {t["id"] for t in targets}, [], [t["id"] for t in targets]
        good = ("r", "i") if not show_all else ("r", "i", "m", "h", "a")
        for d in range(1, depth + 1):
            nxt = []
            for tid in frontier:
                srcs = [(tid, None)] + self._related(self.sym(tid))
                for mid, n in srcs:
                    for rid, src, fid, line, conf, kind in self.db.execute("SELECT id,src,file_id,line,conf,kind FROM refs WHERE dst=? AND kind IN ('call','handler')", (mid,)).fetchall():
                        if n is not None:
                            conf = ("i" if n == 1 else "m") if conf == "r" else conf
                        items.append(self._item(src, fid, line, conf, d, kind))
                        if src and src not in seen and conf in good:
                            seen.add(src)
                            nxt.append(src)
            if d == 1:
                for nm in {t["name"] for t in targets}:
                    for rid, src, fid, line, conf, kind in self.db.execute(
                            "SELECT r.id,r.src,r.file_id,r.line,r.conf,r.kind FROM refs r WHERE r.name_id=(SELECT id FROM names WHERE name=?) AND r.conf='a' AND r.kind='call'", (nm,)).fetchall():
                        items.append(self._item(src, fid, line, "a", d, kind))
            frontier = nxt
        return {"targets": targets, "items": [i for i in items if i]}

    def _item(self, src, fid, line, conf, depth, kind):
        if src:
            return {"sym": self.sym(src), "line": line, "conf": conf, "depth": depth}
        f = self.db.execute("SELECT path,lang FROM files WHERE id=?", (fid,)).fetchone()
        return {"sym": {"id": 0, "path": f[0], "kind": "file", "name": f[0].split("/")[-1], "qname": f[0].split("/")[-1], "start": line, "end": line, "sig": "", "lang": f[1]},
                "line": line, "conf": conf, "depth": depth}

    def _via_impl(self, dst):
        """A callee that is an interface method with exactly one implementation -> that implementation (conf i)."""
        r = self.R.get(dst)
        if r and r[3] is not None:
            par = self.R.get(r[3])
            if par and par[2] == "iface":
                impl = self.R.impl_methods(dst, cap=2)
                if len(impl) == 1:
                    return impl[0]
        return None

    def callees(self, text, depth=1, show_all=False):
        """Items {sym|None,name,recv,line,conf,depth}; unresolvable calls are not stored (only counted by name per file)."""
        targets = self.callable_targets(text)
        items, seen = [], set()
        frontier = [t["id"] for t in targets]
        for d in range(1, depth + 1):
            nxt = []
            for tid in frontier:
                for rid, name, recv, line, dst, conf, kind in self.db.execute(
                        "SELECT r.id,n.name,v.name,r.line,r.dst,r.conf,r.kind FROM refs r JOIN names n ON n.id=r.name_id LEFT JOIN names v ON v.id=r.recv_id "
                        "WHERE r.src IN (SELECT id FROM symbols WHERE id=? OR (parent=? AND kind IN ('method','fn'))) AND r.kind IN ('call','handler') ORDER BY r.line", (tid, tid)).fetchall():
                    if dst and conf == "r":
                        impl = self._via_impl(dst)
                        if impl:
                            dst, conf = impl, "i"
                    s = self.sym(dst) if dst else None
                    if s and s["id"] == tid:
                        continue
                    items.append({"sym": s, "name": name if not s else s["qname"], "recv": recv, "line": line, "conf": conf, "depth": d, "from": tid})
                    if s and s["id"] not in seen and (conf in ("r", "i") or show_all):
                        seen.add(s["id"])
                        nxt.append(s["id"])
            frontier = nxt
        return {"targets": targets, "items": items}

    def file_outline(self, path):
        f = self.db.execute("SELECT id,path,nlines,lang FROM files WHERE path=?", (path.replace("\\", "/"),)).fetchone()
        if not f:
            c = self.db.execute("SELECT id,path,nlines,lang FROM files WHERE path" + LIKE + " ORDER BY length(path)", (f"%{esc(path.replace(chr(92), '/'))}%",)).fetchall()
            if not c:
                return None
            f = c[0]
        syms = [_sym(r) for r in self.db.execute(SEL + " WHERE s.file_id=? AND s.kind!='route' ORDER BY s.start, s.end DESC", (f[0],))]
        routes = [_sym(r) for r in self.db.execute(SEL + " WHERE s.file_id=? AND s.kind='route' ORDER BY s.start", (f[0],))]
        imps = []
        for spec, in self.db.execute("SELECT DISTINCT n.name FROM imports i JOIN names n ON n.id=i.spec_id WHERE i.file_id=?", (f[0],)):
            tf = self.R.target_file(f[0], spec)
            if tf:
                imps.append(self.db.execute("SELECT path FROM files WHERE id=?", (tf,)).fetchone()[0])
        return {"path": f[1], "nlines": f[2], "lang": f[3], "symbols": syms, "routes": routes, "imports": imps}

    def route(self, substr, depth=1):
        out = []
        rows = self.db.execute(SEL + " WHERE s.kind='route' AND LOWER(s.name)" + LIKE + " ORDER BY s.name", (f"%{esc(substr.lower())}%",)).fetchall()
        for r in rows:
            rs = _sym(r)
            handlers = [(self.sym(d), c, n) for d, c, n in self.db.execute("SELECT r.dst,r.conf,n.name FROM refs r JOIN names n ON n.id=r.name_id WHERE r.src=? AND r.kind='handler'", (rs["id"],)).fetchall()]
            h = [x for x in handlers if x[0]]
            callees = []
            base = h[-1][0] if h else rs
            for rid, name, line, dst, conf in self.db.execute(
                    "SELECT r.id,n.name,r.line,r.dst,r.conf FROM refs r JOIN names n ON n.id=r.name_id WHERE r.src IN (SELECT id FROM symbols WHERE id=? OR id=?) AND r.kind='call' ORDER BY r.line", (base["id"], rs["id"])).fetchall():
                s = self.sym(dst) if dst else None
                callees.append({"sym": s, "name": s["qname"] if s else name, "conf": conf, "line": line})
            out.append({"route": rs, "handler": h[-1][0] if h else None, "unresolved_handler": [n for d, c, n in handlers if not d], "callees": callees})
        return out

    def show(self, text):
        out = []
        for s in self.callable_targets(text)[:5]:
            p = self.g.root / s["path"]
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                lines = []
            out.append((s, lines[s["start"] - 1:s["end"]]))
        return out

    # --- tests -----------------------------------------------------------------------------------------------------
    def _owner_test(self, src):
        r = self.db.execute("SELECT s.is_test,s.parent,p.is_test FROM symbols s LEFT JOIN symbols p ON p.id=s.parent WHERE s.id=?", (src,)).fetchone()
        if not r:
            return None
        return src if r[0] else (r[1] if r[1] and r[2] else None)

    def _call_edges_to(self, mid):
        """[(src symbol id, conf)] of calls reaching method `mid`, including calls through an interface/base it implements."""
        out = []
        for m, n in [(mid, None)] + self._related(self.sym(mid)):
            for src, conf in self.db.execute("SELECT src,conf FROM refs WHERE dst=? AND kind IN ('call','handler') AND conf IN ('r','h') AND src IS NOT NULL LIMIT 400", (m,)):
                out.append((src, conf if n in (None, 1) else "h"))
        return out

    def static_tests(self, ids):
        """Tests that reach the targets by calls, from the call edges at query time: {test symbol id: (hop, conf)}.
        hop 1 the test body calls a target; hop 2 it calls something that calls a target."""
        res: dict = {}
        mids = [i for i in ids if (self.R.get(i) or (0, 0, ""))[2] in ("fn", "method")]
        for tid in mids:
            for src, c1 in self._call_edges_to(tid):
                ot = self._owner_test(src)
                if ot:
                    if ot not in res or c1 == "r" and res[ot] != (1, "r"):
                        res[ot] = (1, c1)
        for tid in mids:
            for src, c1 in self._call_edges_to(tid):
                row = self.R.get(src)
                if not row or row[2] not in ("fn", "method") or self._owner_test(src):
                    continue
                for src2, c2 in self._call_edges_to(src):
                    ot = self._owner_test(src2)
                    if ot and ot not in res:
                        res[ot] = (2, "r" if c1 == c2 == "r" else "h")
        return res

    def tests(self, text=None, file_path=None, diff=None, include_stale=True):
        ids, ranges = [], None
        if text:
            ids = [s["id"] for s in self.callable_targets(text) if s["kind"] in ("fn", "method")]
            if not ids:
                for s in self.callable_targets(text):   # a class: all its methods
                    ids += [r[0] for r in self.db.execute("SELECT id FROM symbols WHERE parent=? AND kind='method'", (s["id"],))]
        if diff:
            ranges = T.diff_targets(self.db, self.g.root, diff)
        res = T.tests_for(self.db, ids, file_path, ranges, include_stale, static=self.static_tests)
        for r in res:
            row = self.db.execute(SEL + " WHERE s.is_test=1 AND f.path=? AND (s.name=? OR p.name||'.'||s.name=?) LIMIT 1", (r["test_path"], r["test_name"].split(".")[-1], r["test_name"])).fetchone()
            r["sym"] = _sym(row)
        return res
