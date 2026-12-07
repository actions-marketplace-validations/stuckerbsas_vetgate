"""Derived cross-layer edges, rebuilt wholesale from the per-file raw facts (x_* tables) at the end of every update that touched them.
Nothing resolved across files is ever stored with the raw facts, so an edit on either side is picked up by construction.
  x_edge kind 'c': a = symbol (or NULL: file level) holding an HTTP client call, b = route symbol          (conf e exact, h heuristic, a ambiguous)
  x_edge kind 't': a = symbol (or NULL) that reads/writes, b = x_tab id, rw r|w                             (conf r exact, h heuristic)"""
from __future__ import annotations

from collections import Counter, defaultdict

from . import xlayer as X
from .resolve import Resolver

GENERIC_CALLEES = {"get", "post", "put", "patch", "delete", "head", "options", "request", "fetch", "send", "then", "catch", "push"}


def _seg_match(c, s):
    """Client segments vs server segments of the same length -> score (higher is better) or None."""
    score = 0
    for a, b in zip(c, s):
        if a == b:
            score += 2 if a != "{}" else 1
        elif a == "{}" or b == "{}":
            score += 0
        else:
            return None
    return score


def _match(c, routes_by_len, catch):
    """-> (candidates [(rid, verb, score)], how) how: 'x' same length, 'c' server catch-all, 'o' prefix offset."""
    out = [(rid, v, sc) for rid, v, s in routes_by_len.get(len(c), ()) if (sc := _seg_match(c, s)) is not None]
    if out:
        return out, "x"
    out = [(rid, v, sc) for rid, v, s in catch if len(c) >= len(s) - 1 and (sc := _seg_match(c[:len(s) - 1], s[:-1])) is not None and sc > 0]
    if out:
        return out, "c"
    for k in (1, 2, 3):                       # base prefix on one side only ('/api' + route, or route + client-side prefix)
        for n in {len(c) - k, len(c) + k}:
            if n < 1:
                continue
            for rid, v, s in routes_by_len.get(n, ()):
                a, b = (c[k:], s) if n == len(c) - k else (c, s[k:])
                if len(a) == len(b) and a:
                    sc = _seg_match(a, b)
                    if sc is not None and sc >= 2:
                        out.append((rid, v, sc))
        if out:
            return out, "o"
    return [], ""


def rebuild(db, root):
    db.execute("DELETE FROM x_edge")
    db.execute("DELETE FROM x_tab")
    R = Resolver(db, root)
    # ---- tables: definitions and model mappings --------------------------------------------------------------------
    defs, dropped, def_at = set(), set(), {}
    for fid, t, k, line in db.execute("SELECT file_id,tbl,kind,line FROM x_def"):
        if k == "c":
            defs.add(t)
            def_at.setdefault(t, (fid, line))
        elif k == "d":
            dropped.add(t)                                   # 'a' (ALTER / index / policy / trigger) only feeds the migration history
    models = db.execute("SELECT file_id,owner,name,ent,tbl,conv,line FROM x_model").fetchall()
    aliases = [m for m in models if m[5] == "alias"]
    models = [m for m in models if m[5] != "alias"]
    explicit = {m[2].lower(): m[4].lower() for m in models if m[4]}          # entity/model name -> explicit table
    known = set(defs) | set(explicit.values())
    votes = Counter()
    resolved = []                                                           # (owner, alias list, table, validated)
    for fid, owner, name, ent, tbl, conv, line in models:
        if tbl:
            resolved.append((fid, owner, ent, name, tbl.lower(), True, line, "map"))
            continue
        if ent and ent.lower() in explicit:
            resolved.append((fid, owner, ent, name, explicit[ent.lower()], True, line, "set"))
            continue
        cands = X.table_candidates(name, conv)
        hit = next((i for i, c in enumerate(cands) if c in defs), None)
        if hit is not None:
            votes[hit] += 1
            resolved.append((fid, owner, ent, name, cands[hit], True, line, "set"))
        else:
            resolved.append((fid, owner, ent, name, cands, False, line, "set"))
    best = votes.most_common(1)[0][0] if votes else 0
    alias_idx = defaultdict(list)                                           # alias -> [(owner, has_set, table, validated)]
    model_tables = {}
    for fid, owner, ent, name, tbl, ok, line, mk in resolved:
        if isinstance(tbl, list):
            tbl = tbl[min(best, len(tbl) - 1)]
        model_tables.setdefault(tbl, (fid, line))
        for a in {name.lower(), (ent or "").lower()} - {""}:
            alias_idx[a].append((owner, ent is not None, tbl, ok))
    by_name = {m[2].lower(): None for m in models}
    for fid, owner, ent, name, tbl, ok, line, mk in resolved:
        if not isinstance(tbl, list) or not by_name.get(name.lower()):
            by_name[name.lower()] = tbl if not isinstance(tbl, list) else tbl[min(best, len(tbl) - 1)]
    for fid, owner, name, ent, tbl, conv, line in aliases:     # another name for a model class (`export { User as UserModel }`)
        if by_name.get((ent or "").lower()):
            alias_idx[name.lower()].append((None, False, by_name[ent.lower()], True))
    colmap: dict = defaultdict(dict)                                         # table -> {normalized column: column} the schema knows
    for t, c in db.execute("SELECT DISTINCT tbl,col FROM x_col"):
        colmap[t][X.norm_col(c)] = c

    def cols_of(tbl, raw, sure):
        """Columns of one data-access statement, kept only if the table is known to have them; unknown schema: raw names, flagged unsure (`~`)."""
        if not raw:
            return None
        names = [c for c in raw.split(",") if c]
        known = colmap.get(tbl)
        if known:
            out = [known[X.norm_col(c)] for c in names if X.norm_col(c) in known]
            return ",".join(dict.fromkeys(out)) or None
        out = [X.snake(c) if sure != "sql" else c for c in names][:8]
        return ",".join(dict.fromkeys(out)) + ("" if sure == "sql" else "~")
    tabs: dict = {}
    tkind: dict = {}                                                         # name -> 'f' function, 'p' procedure, 'g' trigger, 'v' view (absent: table)
    rtn_rows = db.execute("SELECT file_id,name,rkind,line,uses,calls,onx FROM x_rtn").fetchall()
    rtn_def: dict = {}
    for fid, name, rk, line, uses_, calls_, on_ in rtn_rows:
        if rk != "v":
            rtn_def.setdefault(name, (fid, line, rk))
        else:
            tkind[name] = "v"
    for name, (fid, line, rk) in rtn_def.items():
        tkind[name] = rk
        def_at.setdefault(name, (fid, line))

    def tab(name):
        if name not in tabs:
            fid, line = def_at.get(name) or model_tables.get(name) or (None, None)
            tabs[name] = (len(tabs) + 1, 1 if (name in defs or name in model_tables or name in rtn_def) else 0, fid, line)
        return tabs[name][0]

    edges = []                                                              # (kind,a,b,rw,conf,fid,line,ref)
    # ---- ORM accesses ------------------------------------------------------------------------------------------------
    for rowid, fid, src, alias, recv, k, line, ucols in db.execute("SELECT rowid,file_id,src,alias,recv,kind,line,cols FROM x_use"):
        cands = alias_idx.get(alias)
        if not cands:
            continue
        seen = set()
        for owner, has_set, tbl, ok in cands:
            if tbl in seen:
                continue
            conf = "r"
            if owner is not None and has_set:                               # a context member: the receiver must be (a subtype of) the context class
                types = [ty for scope, ty in R.typed(fid, recv or "") if scope is None or src is None or scope in R.chain(src) or scope == R.type_of(src)] if recv else []
                tcs = [R.pick_type(ty, fid) for ty in types]
                tcs = [t for t in tcs if t]
                if tcs:
                    if not any(owner == t or owner in _ancestors(R, t) for t in tcs):
                        continue
                else:
                    conf = "h"
            if not ok:
                conf = "h"
            cl = cols_of(tbl, ucols, "orm")
            if k == "T":                                                    # tracked-entity write: only when the table is known to have a column that is assigned
                if not cl:
                    continue
                if not colmap.get(tbl):
                    conf = "h"
                k = "w"
            seen.add(tbl)
            edges.append(("t", src, tab(tbl), k, conf, fid, line, rowid, cl))
    # ---- raw SQL text --------------------------------------------------------------------------------------------------
    nodefs = not known
    dropped_sql = 0
    for rowid, fid, src, t, k, line, scols in db.execute("SELECT rowid,file_id,src,tbl,kind,line,cols FROM x_sql"):
        if k == "x":                                                        # a call of a function / procedure: only names a script defines count
            if t in rtn_def:
                edges.append(("t", src, tab(t), "x", "r", fid, line, rowid, None))
            continue
        if t in known or t in model_tables:
            edges.append(("t", src, tab(t), k, "r", fid, line, rowid, cols_of(t, scols, "sql" if k == "w" else "orm")))
        elif nodefs:
            edges.append(("t", src, tab(t), k, "h", fid, line, rowid, cols_of(t, scols, "sql" if k == "w" else "orm")))
        else:
            dropped_sql += 1
    for t in rtn_def:
        tab(t)
    for fid, name, rk, line, uses_, calls_, on_ in rtn_rows:                # routine / view -> the tables it reads or writes, the routines it calls
        if name not in tabs and name not in rtn_def and rk != "v":
            continue
        a = tab(name)
        for u in filter(None, (uses_ or "").split(",")):
            t, _, k = u.partition(":")
            if t in known or t in model_tables or t in defs:
                edges.append(("p", a, tab(t), k, "r", fid, line, 0, None))
        for c in filter(None, (calls_ or "").split(",")):
            if c in rtn_def and c != name:
                edges.append(("p", a, tab(c), "x", "r", fid, line, 0, None))
        if on_ and (on_ in known or on_ in model_tables or on_ in defs):
            edges.append(("p", a, tab(on_), "o", "r", fid, line, 0, None))
    for t in defs:
        tab(t)
    for t in model_tables:
        tab(t)
    # ---- HTTP client calls -> routes -----------------------------------------------------------------------------------
    routes_by_len, catch, rkey = defaultdict(list), [], {}
    for rid, verb, path in db.execute("SELECT id,route_method,route_path FROM symbols WHERE kind='route'"):
        if verb in ("QUERY", "MUTATION", "SUBSCRIPTION"):          # RPC procedures / GraphQL fields: matched by name below, never by URL
            continue
        key = X.route_key(path)
        if not key:
            continue
        segs = key.strip("/").split("/")
        rkey[rid] = key
        (catch if segs[-1] == "**" else routes_by_len[len(segs)]).append((rid, verb or "ANY", segs))
    wrappers = {n for (n,) in db.execute("SELECT DISTINCT name FROM x_http WHERE kind='w'")}
    fwd = db.execute("SELECT DISTINCT h.name, s.name FROM x_http h JOIN symbols s ON s.id=h.src WHERE h.kind='f'").fetchall()
    grew = True
    while grew:                                   # f(path) { g(path) } with g a wrapper: f is a wrapper too (fixpoint)
        grew = False
        for callee, owner in fwd:
            if callee in wrappers and owner not in wrappers:
                wrappers.add(owner)
                grew = True
    wrappers -= GENERIC_CALLEES
    stat = Counter()
    for rowid, fid, src, kind, name, verb, key, line in db.execute("SELECT rowid,file_id,src,kind,name,verb,key,line FROM x_http WHERE kind IN ('p','c')"):
        confirmed = kind == "p" or name in wrappers
        stat["found" if confirmed else "unconfirmed"] += 1
        c = key.strip("/").split("/")
        cands, how = _match(c, routes_by_len, catch)
        if not cands:
            continue
        allc = cands
        if verb:
            cands = [x for x in cands if x[1] in (verb, "ANY")]
        else:
            g = [x for x in cands if x[1] in ("GET", "ANY")]
            cands = g or cands
        if not cands:
            continue
        top = max(x[2] for x in cands)
        cands = [x for x in cands if x[2] == top]
        if len(cands) == 1:
            rid = cands[0][0]
            verb_ok = bool(verb) or len({x[1] for x in allc}) == 1
            conf = "e" if (confirmed and how == "x" and verb_ok and not _mixed(c, rkey[rid])) else "h"
            edges.append(("c", src, rid, cands[0][1], conf, fid, line, rowid, None))
            stat[("m_" if confirmed else "mu_") + conf] += 1
        else:
            for rid, v, sc in cands[:4]:
                edges.append(("c", src, rid, v, "a", fid, line, rowid, None))
            stat[("m_" if confirmed else "mu_") + "a"] += 1
    _rpc(db, edges, stat)
    # ---- where each table is defined / mapped (the mapping site is part of the table node) ----------------------------------
    sites = []
    for fid, owner, ent, name, tbl, ok, line, mk in resolved:
        t = tbl if not isinstance(tbl, list) else tbl[min(best, len(tbl) - 1)]
        if t in tabs:
            sites.append((tabs[t][0], mk, fid, line, name if mk == "map" else (ent or name)))
    per = Counter()
    for fid, t, k, line in db.execute("SELECT file_id,tbl,kind,line FROM x_def WHERE kind='c' ORDER BY file_id,line"):
        if t in tabs and per[t] < 2 and t not in rtn_def:
            per[t] += 1
            sites.append((tabs[t][0], "def", fid, line, None))
    for name, (fid, line, rk) in rtn_def.items():
        if name in tabs:
            sites.append((tabs[name][0], "def", fid, line, None))
    # ---- store ---------------------------------------------------------------------------------------------------------
    db.executemany("INSERT INTO x_tab VALUES(?,?,?,?,?,?)", [(i, n, d, f, ln, tkind.get(n)) for n, (i, d, f, ln) in tabs.items()])
    db.execute("DELETE FROM x_site")
    db.executemany("INSERT INTO x_site VALUES(?,?,?,?,?)", sites)
    db.executemany("INSERT INTO x_edge VALUES(?,?,?,?,?,?,?,?,?)", edges)
    import json
    stat.update(routines=len(rtn_def), wrappers=len(wrappers), routes=len(rkey), tables=len(tabs), tables_defined=sum(1 for v in tabs.values() if v[1]),
                tables_dropped=len(dropped & set(tabs)), sql_names_dropped=dropped_sql,
                table_edges_exact=sum(1 for e in edges if e[0] == "t" and e[4] == "r"), table_edges_heur=sum(1 for e in edges if e[0] == "t" and e[4] != "r"))
    db.execute("INSERT OR REPLACE INTO meta VALUES('xstats',?)", (json.dumps(dict(stat)),))


def _rpc(db, edges, stat):
    """URL-less APIs: RPC routers (client chain `a.b.get` <-> router mounts + procedure name) and GraphQL (operation root field <-> resolver name)."""
    rows = db.execute("SELECT rowid,file_id,src,side,a,b,c,line FROM x_rpc").fetchall()
    if not rows:
        return
    defs = [(r[2], r[4], r[5], r[6]) for r in rows if r[3] == "d"]          # (route symbol, owner var, key, verb)
    mounts: dict = defaultdict(set)                                         # child var -> {(parent var, key)}
    for r in rows:
        if r[3] == "m":
            mounts[r[6]].add((r[4], r[5]))

    def chains(owner, seen=()):
        if owner is None:
            return [()]
        if owner in seen or owner not in mounts:
            return [()]
        out = []
        for parent, key in mounts[owner]:
            out += [p + (key,) for p in chains(parent, seen + (owner,))]
        return out[:6] or [()]
    by_key = defaultdict(list)
    for sid, owner, key, verb in defs:
        by_key[key].append((sid, [list(c) + [key] for c in chains(owner)], verb, owner is not None and owner in mounts))
    consts = defaultdict(list)                                              # gql document constant -> [fields]
    for r in rows:
        if r[3] == "k":
            consts[r[4]].append(r[5])
    calls = [(r[0], r[1], r[2], r[5], r[6], r[7]) for r in rows if r[3] == "c"]
    for r in rows:                                                          # a use of a document constant counts as a call of its operations
        if r[3] == "u" and len(consts.get(r[4], ())) == 1:
            calls.append((r[0], r[1], r[2], consts[r[4]][0], "G", r[7]))
    for rowid, fid, src, b, kind, line in calls:
        if kind == "T":
            cc = b.split(".")
            stat["rpc_found"] += 1
            best, hits = 0, []
            for sid, paths, verb, mounted in by_key.get(cc[-1], ()):
                sc = 0
                for p in paths:
                    if p == cc:
                        sc = max(sc, 3)
                    elif len(p) >= 2 and len(cc) >= 2 and (cc[-len(p):] == p or p[-len(cc):] == cc):
                        sc = max(sc, 2)
                    elif len(cc) >= 2 and len(p) >= 2 and p[-2:] == cc[-2:]:
                        sc = max(sc, 1)
                if sc >= 1:
                    if sc > best:
                        best, hits = sc, []
                    if sc == best:
                        hits.append((sid, verb))
            if not hits:
                continue
            if len(hits) == 1:
                conf = "e" if best >= 2 else "h"
                edges.append(("c", src, hits[0][0], hits[0][1], conf, fid, line, rowid, None))
                stat["rpc_" + conf] += 1
            elif len(hits) <= 4:
                for sid, verb in hits:
                    edges.append(("c", src, sid, verb, "a", fid, line, rowid, None))
                stat["rpc_a"] += 1
        else:                                                               # GraphQL: 'query:users,mutation:addUser'
            for part in b.split(","):
                op, _, field = part.partition(":")
                verb = op.upper()
                stat["gql_found"] += 1
                hits = [(sid, v) for sid, _o, key, v in defs if key == field and v == verb]
                if len(hits) == 1:
                    edges.append(("c", src, hits[0][0], verb, "e", fid, line, rowid, None))
                    stat["gql_e"] += 1
                elif 1 < len(hits) <= 4:
                    for sid, v in hits:
                        edges.append(("c", src, sid, v, "a", fid, line, rowid, None))
                    stat["gql_a"] += 1


def _mixed(c, rk):
    """Positions where one side is a parameter and the other a literal: those weaken a match."""
    s = rk.strip("/").split("/")
    return [x for x, y in zip(c, s) if (x == "{}") != (y == "{}")]


def _ancestors(R, cls, depth=0, seen=None):
    seen = seen if seen is not None else set()
    if depth > 6:
        return seen
    for b in R.bases(cls):
        if b not in seen:
            seen.add(b)
            _ancestors(R, b, depth + 1, seen)
    return seen
