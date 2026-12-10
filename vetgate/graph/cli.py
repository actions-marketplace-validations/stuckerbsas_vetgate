"""`vetgate graph ...` command line. Functions below (build, run_query) are the API a future MCP server can call."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

from . import deliver, fmt, tests as T
from .query import Q
from .store import Graph, find_db
from .xquery import XQ, cols_text
from .snippets import render_with_snippets


def open_graph(root=None, db=None) -> Graph:
    if db:
        return Graph(root or Path.cwd(), create=False, db=db)
    if root:
        return Graph(root, create=False)
    db = find_db(Path.cwd())
    if db is None:
        raise RuntimeError("no .vetgate/graph.db here or above: run `vetgate graph build <root>`")
    return Graph(db.parent.parent, create=False)


def _mark(conf):
    return fmt.MARK.get(conf, "")


RANK = {"r": 0, "i": 1, "h": 2, "m": 3, "a": 4}
SHOWN = ("r", "i")


def unresolved_line(hidden: dict):
    """`+7 unresolved (~3 ?4 ^?1): --all to list`; None when nothing is hidden."""
    n = sum(hidden.values())
    if not n:
        return None
    parts = " ".join(f"{_mark(c)}{hidden[c]}" for c in ("h", "a", "m") if hidden.get(c))
    return f"+{n} unresolved ({parts}): --all to list"


def _split(merged, show_all):
    """Keep the shown evidence (r, i); everything else is counted by marker. With --all: everything, best evidence first."""
    hidden: dict = {}
    keep = []
    for m in merged:
        if show_all or m["conf"] in SHOWN:
            keep.append(m)
        else:
            hidden[m["conf"]] = hidden.get(m["conf"], 0) + 1
    return keep, hidden


def items_where(q, a):
    out = []
    for s in q.where(a.target, limit=200):
        ins = outs = None
        if a.edges:
            c = q.callers(s["qname"])
            ins = [fmt.ref(i["sym"], conf=i["conf"]) for i in c["items"] if i["conf"] in SHOWN and s["id"] in {t["id"] for t in c["targets"]}][:20]
            outs = [fmt.ref(i["sym"], i["name"], i["conf"]) for i in q.callees(s["qname"])["items"] if i["depth"] == 1 and i["conf"] in SHOWN and i["sym"]][:20] if s["kind"] in ("fn", "method") else []
        out.append(fmt.item(s, ins=ins, outs=outs))
    for d in q.registrations(a.target):    # where the container gets it: `di Scoped IOrders -> F2:Orders`
        outs = [fmt.ref(d["impl_sym"]) if d["impl_sym"] else fmt.raw(d["impl"])] if d["impl"] and d["impl"] != d["svc"] else []
        tail = (" (instance)" if d["impl"] is None else "") + (f" in {d['via']}" if d["via"] else "")
        out.append({"path": d["path"], "s": d["line"], "e": d["line"], "head": f"di {d['life']} {d['svc']}", "tail": tail,
                    "in": [], "out": outs})
    return out


def _lines_tail(m, cap=4):
    ls = sorted(set(m["lines"]))
    more = f" +{len(ls) - cap}" if len(ls) > cap else ""
    return " @" + ",".join(str(x) for x in ls[:cap]) + more + (f" d{m['depth']}" if m["depth"] > 1 else "")


CALL_LINES_CAP = 12
_COMMENT = re.compile(r"^\s*(//|#|\*|/\*|--)")


def _call_line_matcher(targets):
    """A line calls a target when it has `Owner.Name` (call or method group), or `Name(` / `x.Name(` whose receiver is not
    another capitalized type. Properties or fields that share the name (`IsDryRun = ...`, `o.IsDryRun ?`) do not count."""
    owned, names = set(), set()
    for t in targets:
        names.add(t["name"])
        parts = t["qname"].split(".")
        if len(parts) > 1:
            owned.add((parts[-2], t["name"]))
    if not names:
        return None
    qual = [re.compile(r"(?<![\w$])" + re.escape(o) + r"\s*\.\s*" + re.escape(n) + r"(?![\w$])") for o, n in owned]
    owners = {o for o, _ in owned}
    call = re.compile(r"(?:([\w$]+)\s*(?:\?\.|\.|->|::)\s*)?(?<![\w$])(" + "|".join(re.escape(n) for n in sorted(names)) +
                      r")\s*(?:<[^<>()]*>)?\s*\(")

    def hit(text):
        if any(p.search(text) for p in qual):
            return True
        for m in call.finditer(text):
            recv = m.group(1)
            if not recv or not recv[0].isupper() or recv in owners:
                return True
        return False
    return hit


def _all_call_lines(db, root, merged, targets):
    """The index keeps one ref per (caller, name); add every line in the caller's body that calls the target again,
    so `callers` shows (and counts) each call site, not only the first. Depth 1 symbols only; comments skipped."""
    hit = _call_line_matcher(targets)
    if not hit:
        return
    cache: dict = {}
    merged = [m for m in merged if m["depth"] == 1]
    spans: dict = {}   # top-level items: skip every line inside a declared body (other callers, the target itself, classes)
    for m in merged:
        p = m["sym"]["path"]
        if not m["sym"]["id"] and p not in spans:
            spans[p] = db.execute("SELECT s.start,s.end FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.path=? AND s.end>s.start",
                                  (p,)).fetchall()
    for m in merged:
        s = m["sym"]
        if s["path"] not in cache:
            try:
                cache[s["path"]] = (Path(root) / s["path"]).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                cache[s["path"]] = None
        src = cache[s["path"]]
        if not src:
            continue
        top = not s["id"]   # top-level code (e.g. C# Program.cs): the whole file, minus the callers listed apart
        lo, hi = (1, len(src)) if top else (max(1, s["start"]), min(len(src), s["end"]))
        for ln in range(lo, hi + 1):
            text = src[ln - 1]
            if top and any(a <= ln <= b for a, b in spans.get(s["path"], ())):
                continue
            if not _COMMENT.match(text) and hit(text):
                m["lines"].append(ln)


def items_callers(q, a):
    r = q.callers(a.target, a.depth, a.all)
    merged: dict = {}
    for i in r["items"]:
        k = i["sym"]["id"] or i["sym"]["path"]
        m = merged.setdefault(k, {"sym": i["sym"], "lines": [], "conf": i["conf"], "depth": i["depth"]})
        m["lines"].append(i["line"])
        if RANK[i["conf"]] < RANK[m["conf"]]:
            m["conf"] = i["conf"]
    _all_call_lines(q.db, q.g.root, merged.values(), r["targets"])
    keep, hidden = _split(list(merged.values()), a.all)
    keep.sort(key=lambda m: ((RANK[m["conf"]] if a.all else 0), m["depth"], m["sym"]["path"], m["sym"]["start"]))
    items = [fmt.item(m["sym"], tail=_lines_tail(m, CALL_LINES_CAP), text=_mark(m["conf"]) + fmt.head(m["sym"])) for m in keep]
    for it, m in zip(items, keep):
        it["at"] = (m["sym"]["path"], min(m["lines"]))   # exact call line (in the caller's file) for --fmt sig
    r["hidden"] = hidden
    return r, items


def items_callees(q, a):
    r = q.callees(a.target, a.depth, a.all)
    merged: dict = {}
    for i in r["items"]:
        k = i["sym"]["id"] if i["sym"] else (i["name"], i["recv"])
        m = merged.setdefault(k, {**i, "lines": []})
        m["lines"].append(i["line"])
        if RANK[i["conf"]] < RANK[m["conf"]]:
            m["conf"] = i["conf"]
    keep, hidden = _split(list(merged.values()), a.all)
    if a.all:
        keep.sort(key=lambda m: (RANK[m["conf"]], m["depth"], m["line"]))
    items = []
    tpath = {t["id"]: t["path"] for t in r["targets"]}
    for m in keep:
        tl = _lines_tail(m)
        if m["sym"]:
            items.append(fmt.item(m["sym"], tail=tl, text=_mark(m["conf"]) + fmt.head(m["sym"])))
            if tpath.get(m.get("from")):
                items[-1]["at"] = (tpath[m["from"]], min(m["lines"]))   # exact call line (in the target's file)
        else:
            nm = f"{m['recv']}.{m['name']}" if m["recv"] and len(m["recv"]) < 30 else m["name"]
            items.append({"path": None, "s": 0, "e": 0, "head": _mark(m["conf"]) + nm, "tail": tl, "in": [], "out": []})
    r["hidden"] = hidden
    return r, items


def items_file(q, a):
    o = q.file_outline(a.target)
    if o is None:
        return None, []
    items = [fmt.item(s) for s in sorted(o["symbols"] + o["routes"], key=lambda s: (s["start"], -s["end"]))]
    return o, items


def _at(lines):
    return "@" + "/".join(str(x) for x in lines[:3]) if lines else ""


def _tab_refs(tabs):
    """`w:ad_objects@123` = the data-access statement is on line 123 of the file F (printed as `F3:w:ad_objects@123`); `^2` = two calls below the handler."""
    out = []
    for nm, rw, hops, conf, path, lines, cols in tabs:
        lab = ("rw" if len(rw) > 1 else rw) + ":" + nm + cols_text(cols) + _at(lines) + (f"^{hops}" if hops > 1 else "")
        out.append({"path": path, "label": lab, "conf": "h" if conf not in ("r", "i") else "r", "line": None})
    return out


def _ui0_note(db):
    """`ui0` is only a zero among the client calls the graph could link. With unconfirmed ones in the repo it is not proof
    that no screen uses the table: say so, so an agent does not delete something on a false zero."""
    try:
        row = db.execute("SELECT v FROM meta WHERE k='xstats'").fetchone()
        n = int(json.loads(row[0]).get("unconfirmed") or 0) if row else 0
    except (ValueError, TypeError):
        n = 0
    return f"(? {n} UI calls unconfirmed in the repo: not proof of no UI)" if n else ""


def items_route(q, a):
    rs = q.route(a.target, a.depth)
    items, hidden = [], {}
    X = XQ(q) if q.db.execute("SELECT 1 FROM x_edge LIMIT 1").fetchone() else None
    for n, r in enumerate(rs):
        mid = [fmt.ref(r["handler"])] if r["handler"] else []
        outs = []
        for c in r["callees"]:
            if a.all or c["conf"] in SHOWN:
                outs.append(fmt.ref(c["sym"], c["name"], c["conf"]) if c["sym"] else {"path": None, "label": c["name"], "conf": "a", "line": c["line"]})
            else:
                hidden[c["conf"]] = hidden.get(c["conf"], 0) + 1
        if a.all:
            outs.sort(key=lambda o: RANK[o["conf"]])
        if r["unresolved_handler"] and not mid:
            mid = [{"path": None, "label": n, "conf": "a", "line": None} for n in r["unresolved_handler"][:1]]
        it = fmt.item(r["route"])
        it["mid"], it["out"] = mid, outs
        if X is not None and n < 60:
            tabs, ui = X.route_x(r["route"], r["handler"], max(a.depth, 3), a.all)
            ui = [x for x in ui if a.all or not _is_test_path(x[0]["path"])]
            it["ups"] = ([("T", _tab_refs(tabs))] if tabs else []) + ([("@ui", [fmt.ref(u, u["qname"] + _at([ln]), c) for u, c, ln in ui if a.all or c in ("e", "a")])] if ui else [])
            nh = sum(1 for u, c, _ in ui if not (a.all or c in ("e", "a")))
            hold = [u for u, c, ln in ui if a.all or c in ("e", "a")]
            scr = []
            for h in hold[:4]:
                for u in X.ui_up(h, 3, ("r", "i"), a.all, _is_test_path)[:3]:
                    scr.append(fmt.ref(u["sym"], u["sym"]["qname"] + _at(u["lines"]), "r"))
            if scr:
                it["ups"].append(("@scr", scr))
            it["locs"] = [(r["route"]["path"], r["route"]["start"], False)] + [(p, ln, c not in ("r", "i")) for _, _, _, c, p, lns, _cl in tabs[:6] for ln in lns[:1] if p] + [(u["path"], ln, c not in ("e", "a")) for u, c, ln in ui[:4]]
            if nh:
                it["ups"].append(("@ui~", [fmt.raw(f"{nh} heuristic: --all")]))
        items.append(it)
    return {"routes": rs, "hidden": hidden}, items


def _rw(rw, conf):
    return " " + rw + ("" if conf in ("r", "i") else "~")


_TEST_SEG = {"test", "tests", "__tests__", "spec", "specs", "testing", "e2e", "fixtures", "mocks", "__mocks__"}


def _is_test_path(p):
    parts = p.lower().split("/")
    f = parts[-1]
    return any(x in _TEST_SEG for x in parts[:-1]) or ".test." in f or ".spec." in f or f.rsplit(".", 1)[0].endswith(("tests", "test", "spec"))


MIG_KIND = {"c": "create", "a": "alter", "d": "drop", "w": "data"}


def _mig_items(t, show_all=False, keep=4):
    """Migration history of a table, newest last (`mig create@2+data@10`: each kind of change at its own first line), then where
    a new migration goes: the agent writing a schema change needs the folder and the naming of the newest file, and grep for
    the table name does not give either."""
    migs, nxt = t.get("migs") or [], t.get("mig_next")
    if not migs:
        return []
    shown = migs if show_all else migs[-keep:]
    out = []
    if len(migs) > len(shown):
        out.append({"path": None, "s": 0, "e": 0, "head": f"+{len(migs) - len(shown)} older migrations (--all lists them)", "tail": "", "in": [], "out": []})
    for path, kinds, line, klines in shown:
        out.append({"path": path, "s": line, "e": line, "head": "mig " + "+".join(f"{MIG_KIND[k]}@{klines[k]}" for k in kinds), "tail": "",
                    "in": [], "out": [], "locs": [(path, ln, False) for ln in sorted(set(klines.values()))]})
    if nxt and nxt[1]:
        out.append({"path": None, "s": 0, "e": 0, "head": f"new migration -> {nxt[0] or '.'}/ (newest: {nxt[1].rpartition('/')[2]})",
                    "tail": "", "in": [], "out": []})
    return out


def _site_items(t_name, sites):
    """The mapping site(s) of a table node: `map Entity` (explicit ToTable/[Table]/@@map/tableName), `set Entity` (named by convention), `def` (CREATE TABLE)."""
    out = []
    for kind, path, line, ent in sites:
        nm = "" if not ent or ent.lower().replace("_", "") == t_name.lower().replace("_", "") else f" {ent}"
        out.append({"path": path, "s": line, "e": line, "head": f"{kind}{nm} -> {t_name}", "tail": f" @{line}", "in": [], "out": [],
                    "locs": [(path, line, False)]})
    return out


def _ui_up_items(X, holders, a, cap=8):
    """Screens/components that call the data hook/function holding a UI call: `ui2 Qname <hook @call/use/use`."""
    out, seen, extra = [], set(), 0
    for h in holders:
        for u in X.ui_up(h, 3, ("r", "i", "h") if a.all else ("r", "i"), a.all, _is_test_path)[:5]:
            k = (u["sym"]["path"], u["sym"]["qname"])
            if k in seen:
                continue
            seen.add(k)
            if len(out) >= cap:
                extra += 1
                continue
            s = u["sym"]
            out.append({"path": s["path"], "s": s["start"], "e": s["end"], "head": f"ui{u['hops'] + 1} {s['qname']}", "tail": f" <{u['callee']} {_at(u['lines'])}",
                        "in": [], "out": [], "locs": [(s["path"], ln, False) for ln in u["lines"][:2]]})
    if extra:
        out.append({"path": None, "s": 0, "e": 0, "head": f"+{extra} more ui callers (--max-tokens)", "tail": "", "in": [], "out": []})
    return out


def items_table(q, a):
    X = XQ(q)
    res = X.table(a.target, max(a.depth, 4), a.all, col=a.col)
    items, hidden_tests = [], 0
    for t in res:
        w, rd, tst, uis, scripts = [], [], [], [], []
        for x in t["touchers"]:
            s = x["sym"]
            cs = x["cols"].get("w") if "w" in x["rw"] else x["cols"].get("r")
            it = fmt.item(s, tail=_rw(x["rw"], x["conf"]) + cols_text(cs) + _at(x["lines"]), text=f"{s['kind']} {s['qname']}")
            rts = x["routes"]
            if rts:
                refs = [fmt.ref(X.sym(r), f"{X.sym(r)['name']}@{X.sym(r)['start']}", c if c in ("r", "i") else "h") for r, h, c in rts[:2]]
                if len(rts) > 2:
                    refs.append(fmt.raw(f"+{len(rts) - 2}"))
                it["ups"] = [("@rt", refs)]
            it["locs"] = [(s["path"], ln, x["conf"] not in ("r", "i")) for ln in x["lines"][:2]]
            (tst if _is_test_path(s["path"]) or s["kind"] == "test" else scripts if (s["kind"] == "file" and s["path"].lower().endswith(".sql")) else w if "w" in x["rw"] else rd).append(it)
        for u in sorted(t["ui"], key=lambda e: ("w" not in e["rw"], e["sym"]["path"])):
            s = u["sym"]
            if _is_test_path(s["path"]) and not a.all:
                hidden_tests += 1
                continue
            rws = "rw" if len(u["rw"]) > 1 else "".join(u["rw"])
            rn = ",".join(n for n, _ in u["routes"][:2]) + (f",+{len(u['routes']) - 2}" if len(u["routes"]) > 2 else "")
            uis.append({"path": s["path"], "s": s["start"], "e": s["end"], "head": "ui " + s["qname"],
                        "tail": f" {rws}{'' if u['conf'] in ('e', 'a', 'r') else '~'}{_at(sorted(u['lines']))} {rn}", "in": [], "out": [],
                         "locs": [(s["path"], ln, u["conf"] not in ("e", "a", "r")) for ln in sorted(u["lines"])[:2]]})
        uis_holders = [u["sym"] for u in sorted(t["ui"], key=lambda e: ("w" not in e["rw"], e["sym"]["path"])) if not (_is_test_path(u["sym"]["path"]) and not a.all)]
        mig_paths = {m[0] for m in t.get("migs") or []}
        scripts = [s for s in scripts if s.get("path") not in mig_paths]       # already listed as migrations
        label = {"f": "function", "p": "procedure", "g": "trigger", "v": "view"}.get(t.get("kind"), "table")
        head = (f"{label} {t['name']}" + ("" if t["defined"] else " (no definition seen)")
                + (f" col={a.col}" if a.col else "") + f" w{len(w)} r{len(rd)} ui{len(uis)}" + (_ui0_note(q.db) if not uis else "") + (f" sql{len(scripts)}" if scripts else "") + (f" mig{len(t['migs'])}" if t.get("migs") else "") + (f" test{len(tst)}" if tst else "")
                + (f" (+{t['nocol']} accesses without column info)" if a.col and t.get("nocol") else ""))
        items.append({"path": None, "s": 0, "e": 0, "head": head, "tail": "", "in": [], "out": []})
        items += _site_items(t["name"], t["sites"])
        items += _mig_items(t, a.all)
        items += w[:8] + uis[:10] + _ui_up_items(X, uis_holders[:10], a) + rd[:10] + w[8:] + uis[10:] + rd[10:] + scripts[:3] + (tst if a.all else [])
        if len(scripts) > 3 and not a.all:
            items.append({"path": None, "s": 0, "e": 0, "head": f"+{len(scripts) - 3} more sql scripts (--all lists them)", "tail": "", "in": [], "out": []})
        if a.all:
            items += scripts[3:]
    return {"tables": res}, items


CTX_DEFAULT = 3   # snippet lines around each hop when one route/table matched (or for path)
PATH_DEPTH = 9   # default hop limit of `path`; --depth N raises it


def items_path(q, a):
    X = XQ(q)
    if a.to:
        frm, to = a.target, a.to
    else:
        frm, _, to = a.target.rpartition(" ")
    r = X.path(frm.strip(), to.strip(), a.all, maxd=max(PATH_DEPTH, a.depth))
    if r is None:
        return None, []
    if not r["chain"]:
        return r, []
    items = []
    for s, how, lines in r["chain"]:
        items.append(fmt.item(s, text=f"{s['kind']} {s['qname']}", tail=("" if how == "start" else f" <{how}") + (" " + _at(lines) if lines else "")))
        items[-1]["locs"] = [(s["path"], ln, "~" in how) for ln in (lines or [])[:2]] or ([(s["path"], s["start"], False)] if s["kind"] == "route" else [])
    if r["chain"]:
        items.append({"path": None, "s": 0, "e": 0, "head": f"-> table {r['table']} {r['rw']}{'' if r['conf'] in ('r', 'i') else '~'}{cols_text(r.get('cols'))}", "tail": "", "in": [], "out": []})
        tr = X.tables_like(r["table"], 1)
        if tr:
            items += _site_items(r["table"], X.sites(tr[0][0], 2))
        hold = []
        for s, how, lines in r["chain"]:
            if s["kind"] == "route":
                hold += [u for u, c, ln in X.ui_calls(s["id"]) if (a.all or c in ("e", "a")) and not (_is_test_path(u["path"]) and not a.all)]
        for u in hold[:3]:
            items.append({"path": u["path"], "s": u["start"], "e": u["end"], "head": f"ui {u['qname']}", "tail": "", "in": [], "out": [], "locs": [(u["path"], u["start"], False)] if u["kind"] == "file" else []})
        items += _ui_up_items(X, hold[:3], a, 6)
    return r, items


def items_tests(q, a):
    allr = q.tests(a.target if not a.file and not a.diff else None, a.file, a.diff, include_stale=not a.fresh)
    res = [r for r in allr if a.all or r["conf"] == "r"]
    hidden = {"h": len(allr) - len(res)} if len(allr) > len(res) else {}
    items = []
    for r in res:
        s = r["sym"]
        tag = {"coverage": "cov", "static": f"s{r['hop']}", "changed": "chg"}[r["prov"]] + ("!" if r["stale"] else "") + ("~" if r["conf"] != "r" else "")
        if s:
            items.append(fmt.item(s, tail=" " + tag, text="test " + s["qname"]))
        else:
            items.append({"path": r["test_path"] or None, "s": 0, "e": 0, "head": "test " + r["test_name"], "tail": " " + tag, "in": [], "out": []})
    return {"tests": res, "hidden": hidden}, items


def none_table(db, target):
    """Empty `table` answer with the one fact that saves the next turn: how many tables exist and the closest names."""
    import difflib
    names = [n for n, in db.execute("SELECT name FROM x_tab")]
    if not names:
        return "none (0 tables in graph)"
    close = difflib.get_close_matches(target.lower().strip(), names, n=3, cutoff=0.7)   # 0.5 offered `vendor` for `pedido`: a wrong hint costs the turn it should save
    return f"none ({len(names)} tables" + (f"; closest: {','.join(close)}" if close else "; try another word or the English name") + ")"


def none_tests(db, a):
    """Empty `tests` answer: say whether the graph has tests at all, or whether the target itself is unknown."""
    n = db.execute("SELECT COUNT(*) FROM symbols WHERE is_test=1").fetchone()[0]
    if not n:
        return "none (0 tests in graph)"
    if a.target and not a.file and not a.diff:
        nm = re.split(r"::|\.", a.target.strip())[-1]
        if nm and not db.execute("SELECT 1 FROM symbols WHERE name=? LIMIT 1", (nm,)).fetchone():
            return f"none (no symbol '{nm}': where {nm})"
    return f"none ({n} tests in graph; none reach it)"


def run_query(g: Graph, a) -> str:
    from . import xquery
    xquery.COLS_FULL = bool(getattr(a, "cols", False) or getattr(a, "col", None))
    cmd = "where" if a.cmd == "find" else a.cmd   # `find` is the old name of `where`
    if getattr(a, "depth", 1) < 1:
        return "error: --depth must be 1 or more"
    tgt = getattr(a, "target", None)
    if tgt is not None and not tgt.strip() and not (cmd == "tests" and (a.file or a.diff or a.agreement)):
        return "error: empty TARGET"
    if cmd in ("context", "contract"):
        from . import context as CX
        return (CX.context if cmd == "context" else CX.contract)(g, a.target, a.max_tokens, a.all)
    q = Q(g)
    if cmd == "show":
        out = []
        budget = a.max_tokens
        for s, lines in q.show(a.target):
            hdr = f"{s['path']}:{s['start']}-{s['end']} {s['kind']} {s['qname']}"
            body = [f"{s['start'] + i}\t{l}" if a.numbers else l for i, l in enumerate(lines)]
            used = fmt.tokens(hdr)
            kept = []
            for l in body:
                if used + fmt.tokens(l) + 1 + 12 > budget and kept:
                    break
                used += fmt.tokens(l) + 1
                kept.append(l)
            budget -= used
            out.append(hdr)
            out += kept
            if len(kept) < len(body):
                out.append(f"+{len(body) - len(kept)} more lines (--max-tokens {max(a.max_tokens * 2, 1600)})")
            if budget <= 0:
                out.append("+more matches (narrow the symbol)")
                break
        if a.format == "json":
            return json.dumps([{"sym": s, "lines": l} for s, l in q.show(a.target)], ensure_ascii=False)
        return "\n".join(out) if out else "none"
    extra = None
    obj = None
    if cmd == "where":
        items = items_where(q, a)
    elif cmd == "callers":
        obj, items = items_callers(q, a)
        if len(obj["targets"]) > 1:
            extra = ["=" + ",".join(sorted({t["qname"] for t in obj["targets"]})[:4]) + f" x{len(obj['targets'])}: narrow with Class.name or path::name"]
    elif cmd == "callees":
        obj, items = items_callees(q, a)
    elif cmd == "file":
        obj, items = items_file(q, a)
        if obj is None:
            return "none"
        extra = [f"{obj['path']} {obj['lang']} {obj['nlines']}L" + (" imp " + ",".join(obj["imports"][:12]) if obj["imports"] else "")]
        if a.style != "a":   # the header already names the file: no legend needed for a single-file outline
            return _file_text(obj, items, a)
    elif cmd == "route":
        obj, items = items_route(q, a)
    elif cmd == "table":
        obj, items = items_table(q, a)
        if not items:
            return none_table(q.db, a.target)
    elif cmd == "path":
        obj, items = items_path(q, a)
        if obj is None:
            return "none (no such start or table)"
        if not items:
            if obj.get("capped"):
                return f"no path within {obj['maxd']} hops (--depth {obj['maxd'] * 2} to look further; --all allows heuristic edges)"
            return "no path (--all allows heuristic edges)"
        if a.ctx is None:
            a.ctx = CTX_DEFAULT
        return render_with_snippets(g, a, items, "b")
    elif cmd == "suspects":
        from . import suspects as SU
        return SU.render(SU.suspects(q.db, g.root, a.target, _is_test_path, a.all), a.max_tokens)
    elif cmd == "tests":
        if a.agreement:
            return json.dumps(T.agreement(g.db))
        obj, items = items_tests(q, a)
    hidden = (obj or {}).get("hidden") if isinstance(obj, dict) else None
    foot = [unresolved_line(hidden)] if hidden and unresolved_line(hidden) else []
    if a.format == "json":
        recs = [{k: v for k, v in i.items()} for i in items]
        return fmt.render_json({"cmd": cmd, "items": recs, **({"unresolved": sum(hidden.values())} if hidden else {})}, a.max_tokens)
    if not items:
        return chr(10).join([none_tests(q.db, a) if cmd == "tests" else "none"] + foot)
    if cmd in ("table", "route") and getattr(a, "ctx", 0) is None:
        hits = len((obj or {}).get("routes" if cmd == "route" else "tables") or [])
        a.ctx = CTX_DEFAULT if hits <= 1 else 0
        if hits > 1:
            foot = foot + [f"{hits} {cmd}s matched: snippets off (--ctx {CTX_DEFAULT} shows them, or narrow the query)"]
    text = render_with_snippets(g, a, items, a.style, extra_lines=extra, footer=foot) if cmd in ("table", "route") else fmt.render(items, a.style, a.max_tokens, extra_lines=extra, footer=foot)
    if cmd == "tests":
        tl = obj["tests"]
        langs = [(q.db.execute("SELECT lang FROM files WHERE path=?", (r["test_path"],)).fetchone() or [""])[0] for r in tl]
        cmds = T.filter_string(list(zip(langs, tl)))
        text += chr(10) + chr(10).join("run: " + c for c in cmds)
    return text


QUERY_CMDS = ("where", "find", "callers", "callees", "file", "route", "table", "path", "show", "tests", "suspects", "context", "contract")


BATCH_TOKENS = 1600   # shared ceiling of one batch (a single query caps at 800): 5 queries do not dump ~10K chars at once
BATCH_MIN = 250


def run_batch(g, queries) -> str:
    """`q "where X" "callers Y"`: one process, one round trip for the agent; each answer under its own header.
    The answers share BATCH_TOKENS: each query gets the budget left divided by the queries left (an explicit
    --max-tokens in a query is kept); when it runs out, the rest are listed as skipped."""
    import shlex
    out = []
    p = parser()
    left = BATCH_TOKENS
    for i, qs in enumerate(queries):
        if left < BATCH_MIN // 2:
            out.append(f"## {qs}\nskipped: batch budget used ({BATCH_TOKENS} tokens); ask it alone or in a smaller batch")
            continue
        try:
            argv = shlex.split(qs, posix=True)
        except ValueError as e:
            out.append(f"## {qs}\nerror: {e}"); continue
        if argv and argv[0] == "find":
            argv[0] = "where"
        if not argv or argv[0] not in QUERY_CMDS:
            out.append(f"## {qs}\nerror: not a query (use: {', '.join(c for c in QUERY_CMDS if c != 'find')})"); continue
        try:
            a = p.parse_args(argv)
        except SystemExit:
            out.append(f"## {qs}\nerror: bad arguments"); continue
        if "--max-tokens" not in argv:
            a.max_tokens = min(a.max_tokens, max(BATCH_MIN, left // (len(queries) - i)))
        try:
            ans = f"## {qs}\n" + deliver.query(g, a, run_query)
        except (RuntimeError, FileNotFoundError) as e:
            ans = f"## {qs}\nerror: {e}"
        out.append(ans)
        left -= fmt.tokens(ans)
    return chr(10).join(out)


def _file_text(o, items, a):
    lines = [f"{o['path']} {o['lang']} {o['nlines']}L" + (" imp " + ",".join(o["imports"][:12]) if o["imports"] else "")]
    used, n = fmt.tokens(lines[0]), 0
    for it in items:
        l = f"{it['s']}-{it['e']} {it['head']}"
        if n and used + fmt.tokens(l) + 1 > a.max_tokens:
            break
        used += fmt.tokens(l) + 1
        lines.append(l)
        n += 1
    if n < len(items):
        lines.append(f"+{len(items) - n} more (--max-tokens {max(a.max_tokens * 2, 1600)})")
    return "\n".join(lines)


HELP = {
    "build": "build the graph DB for a project root (<root>/.vetgate/graph.db); prints JSON stats",
    "update": "re-index changed files (or only the listed files); prints JSON stats",
    "where": "symbols named/containing TARGET -> '@F1' file group, then 's-e kind Class.name(params)' per line (F1=path in the legend); Class.name or path::name narrows; a type also lists its DI registrations as 'line di Scoped IFoo -> F2:Foo' (Program.cs / Startup.cs / AddX() modules)",
    "callers": "who calls TARGET -> one line per calling symbol 's-e kind Qual.name(params) @call-lines'; '^' via interface; default shows resolved only, then '+N unresolved (~h ?a): --all to list'",
    "callees": "what TARGET calls -> one line per callee 's-e kind Qual.name(params) @call-lines'; '^' interface resolved to its one implementation; default resolved only, then '+N unresolved'; --all lists ~ heuristic and ? ambiguous",
    "file": "outline of one file -> header 'path lang NL imp <imported files>', then 's-e kind name(params)' per symbol",
    "route": "HTTP routes whose 'VERB /path' contains TARGET -> 's-e route VERB /path => handler -> what the handler calls' (ASP.NET, Express, Nest, Laravel, minimal APIs, Next.js app/pages routes)",
    "table": "TABLE (name or part) -> 'table name wN rM uiK' (N symbols write it, M read it, K UI call sites), then the symbols that touch it 's-e kind Qual.name w|r|rw @rt ROUTE', then 'ui <screen/hook> w|r ROUTES' (UI call sites that reach it through an HTTP route); ~ heuristic edge, 'r' = no write seen",
    "path": "path 'FROM' TABLE: shortest chain from a route / file / symbol to a symbol touching TABLE -> one 'F:s-e kind name <how @L' line per hop (@L = exact line inside that node where the chain continues; route nodes: s = declaration line), then '-> table T w|r' (~ heuristic with --all)",
    "show": "source of TARGET (first 5 matches) -> 'path:s-e kind Qual.name' header, then the code lines (--numbers prefixes line numbers)",
    "tests": "tests that exercise TARGET (or --file/--diff) -> 's-e test Class.name s1|s2|cov|chg' (s1 direct call, s2 one hop, cov coverage, ! stale, ~ heuristic), then 'run: <ready test command>'",
    "suspects": "failing TEST (Class.Method, class or test file) -> production files it exercises, best first: 'path  evidence  s-e symbol' (evidence: call, name = FooTests->Foo, type = typeof/nameof, refl = reflection by name, text = path written in the test), then whether every call from the test resolved",
    "context": "everything to read before editing TARGET (symbol or file) in ONE call (<=1500 tokens): signature, outline of its class/file, DTO / interface fields, tables it reaches with schema columns and mapped entity, tests",
    "contract": "ROUTE ('VERB /path') or TABLE -> the data contract side by side: SQL columns | backend entity / DTO fields | TS client interface fields; '-' = missing in that layer, 'only in X' = fields with no column",
    "q": "several queries in ONE call (saves a round trip each): q \"where X\" \"callers Y\" \"table T\" -> each answer under a '## <query>' header",
    "coverage": "ingest a per-test coverage report (lcov/cobertura/json) into the test links; prints JSON",
    "stats": "JSON counts: files, symbols, refs by evidence, db_bytes",
}
HELP.update(deliver.HELP)
LEGEND = ("output: '@F1' groups lines by file (F1=path legend); 's-e' = start-end line; '<-' callers, '=>' handler, '->' callees; "
          "marks: none resolved, ^ via interface, ~ heuristic (unique name), ? ambiguous; --max-tokens N is a hard cap")


def parser():
    p = argparse.ArgumentParser(prog="vetgate graph", description="Incremental code graph for AI agents (compact output). " + LEGEND)
    sub = p.add_subparsers(dest="cmd", required=True, metavar="{build,update,q,where,callers,callees,file,route,table,path,show,tests,suspects,context,contract,coverage,stats,hooks,mcp,instructions}")

    def common(sp, target=True):
        if target:
            sp.add_argument("target")
        sp.add_argument("--root", help="project root (default: nearest .vetgate/graph.db above cwd)")
        sp.add_argument("--db")
        sp.add_argument("--max-tokens", type=int, default=800)
        sp.add_argument("--format", choices=["text", "json"], default="text")
        sp.add_argument("--style", choices=list(fmt.STYLES), default=fmt.DEFAULT_STYLE)
        sp.add_argument("--depth", type=int, default=1)
        sp.add_argument("--ctx", type=int, default=None, help="table/path/route: code lines around each hop's exact line (0 = no snippets; default 3, and 0 when route/table match several)")
        sp.add_argument("--col", help="table: only accesses that touch this column (w(..) = written, r(..) = read; `~` after the list = guessed, not checked against the schema)")
        sp.add_argument("--cols", action="store_true", help="table/route/path: list every column (default: first 3, then '+N'; --col also lists all)")
        sp.add_argument("--edges", action="store_true")
        sp.add_argument("--all", action="store_true", help="also list unresolved edges (~ heuristic, ? ambiguous), best evidence first")
        sp.add_argument("--external", action="store_true", help=argparse.SUPPRESS)   # old flag: external calls are no longer stored
        sp.add_argument("--numbers", action="store_true", help="show: prefix line numbers")
        deliver.add_query_flags(sp)
        return sp
    b = sub.add_parser("build", help=HELP["build"], description=HELP["build"]); b.add_argument("root"); b.add_argument("--db", help="database file (default <root>/.vetgate/graph.db)")
    u = sub.add_parser("update", help=HELP["update"], description=HELP["update"]); u.add_argument("root"); u.add_argument("files", nargs="*"); u.add_argument("--db")
    for n in ("where", "callers", "callees", "file", "route", "table", "show", "suspects", "context", "contract"):
        common(sub.add_parser(n, help=HELP[n], description=HELP[n] + ". " + LEGEND))
    for n in ("context", "contract"):
        sub.choices[n].set_defaults(max_tokens=1500)   # one call replaces 4-5 queries: a larger default budget than 800
    pp = common(sub.add_parser("path", help=HELP["path"], description=HELP["path"] + ". " + LEGEND))
    pp.add_argument("to", nargs="?", help="the table (or put 'FROM TABLE' in one quoted argument)")
    t = common(sub.add_parser("tests", help=HELP["tests"], description=HELP["tests"] + ". " + LEGEND), target=False)
    t.add_argument("target", nargs="?")
    t.add_argument("--agreement", action="store_true", help="static vs coverage on tests that have both"); t.add_argument("--file"); t.add_argument("--diff", metavar="GIT_RANGE"); t.add_argument("--fresh", action="store_true", help="skip stale coverage links")
    c = sub.add_parser("coverage", help=HELP["coverage"], description=HELP["coverage"]); c.add_argument("report"); c.add_argument("--fmt", choices=["lcov", "cobertura", "json"], required=True)
    c.add_argument("--test"); c.add_argument("--root"); c.add_argument("--db")
    bt = sub.add_parser("q", help=HELP["q"], description=HELP["q"])
    bt.add_argument("queries", nargs="+", help="each one quoted: \"where Foo\" \"callers Bar.baz\" \"table orders\"")
    bt.add_argument("--root"); bt.add_argument("--db")
    s = sub.add_parser("stats", help=HELP["stats"], description=HELP["stats"]); s.add_argument("--root"); s.add_argument("--db")
    deliver.register(sub)
    return p


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "find":   # old name of `where`, kept hidden
        argv[0] = "where"
    a = parser().parse_args(argv)
    if a.cmd in deliver.CMDS:
        return deliver.run(a)
    try:
        sys.stdout.reconfigure(errors="replace")   # source snippets may hold characters the console code page lacks
    except Exception:
        pass
    try:
        if a.cmd in ("build", "update"):
            g = Graph(a.root, db=a.db, rebuild=True)   # an old-format db is rebuilt, not refused
            st = g.update(a.files if a.cmd == "update" and a.files else None)
            print(json.dumps({**st, **g.stats()}))
            g.close()
            return 0
        g = open_graph(getattr(a, "root", None), getattr(a, "db", None))
        if a.cmd == "q":
            print(run_batch(g, a.queries))
        elif a.cmd == "stats":
            print(json.dumps(g.stats()))
        elif a.cmd == "coverage":
            print(json.dumps(T.ingest(g.db, g.root, a.fmt, Path(a.report).read_text(encoding="utf-8", errors="replace"), a.test)))
        else:
            text = deliver.query(g, a, run_query)
            print(text)
            if text.startswith("error:"):   # validation (empty TARGET, --depth 0): a usage error, like argparse's
                g.close()
                return 2
        g.close()
    except (RuntimeError, FileNotFoundError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    return 0
