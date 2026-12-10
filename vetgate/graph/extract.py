"""Source bytes -> language-neutral facts (symbols, refs, imports, typed names). Driven only by the adapter's captures."""
from __future__ import annotations

import re
from bisect import bisect_right

TYPE_KINDS = {"class", "iface", "struct", "trait", "enum", "record"}
VERBS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "ALL", "QUERY", "MUTATION", "SUBSCRIPTION"}   # the last three: RPC procedures / GraphQL fields
_WS = re.compile(r"\s+")


def _t(src: bytes, n) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", "replace")


def norm_type(t: str) -> str:
    t = re.sub(r"<.*", "", t).replace("?", "").replace("[]", "").replace("$", "").strip()
    return re.split(r"[.\\:]+", t)[-1] if t else ""


def _split_top(s: str, sep=","):
    """Split on `sep` outside <>, (), []."""
    out, depth, cur = [], 0, ""
    for ch in s:
        depth += ch in "<(["
        depth -= ch in ">)]"
        if ch == sep and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    return out + [cur]


def _one_call(recv: str):
    """`helper(a, b)` -> 'helper' when the whole receiver is one call of a bare name, else None."""
    s = recv.strip()
    m = re.match(r"^(\w+)\s*\(", s)
    if not m or not s.endswith(")"):
        return None
    depth = 0
    body = s[m.end() - 1:]
    for i, ch in enumerate(body):
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0:
            return m.group(1) if i == len(body) - 1 else None
    return None


def norm_recv(recv):
    """Receiver expression -> the one identifier that decides its type (`this._svc` -> `_svc`, `new Foo()` -> `Foo`); `?` when it is a
    complex expression; None for a bare call. Keeps the stored strings short and shared."""
    if not recv:
        return None
    m = re.match(r"^\(?new\s+([\w.]+)", recv)
    if m:
        return m.group(1).split(".")[-1]
    if "(" in recv or "[" in recv or " " in recv.strip():
        c = _one_call(recv)
        return f"{c}()" if c else "?"
    parts = [p for p in re.split(r"[.>:\-?!]+", recv) if p]
    return parts[-1].lstrip("$") if parts else "?"


def norm_verb(m: str, strip: str = "") -> str:
    m = (re.sub(strip, "", m) if strip else m).upper()
    return m if m in VERBS else "ANY"


def join_path(prefix: str, p: str) -> str:
    return "/" + "/".join(x.strip("/") for x in (prefix, p) if x and x.strip("/")) if (prefix or p) else "/"


class Facts:
    def __init__(self):
        self.symbols: list[dict] = []   # ord, kind, name, parent(ord|None), start, end, sig, is_test, route_*
        self.refs: list[dict] = []      # src(ord|None), kind, name, recv, line, dst_ord
        self.imports: list[dict] = []   # spec, imported, local, line
        self.typed: list[dict] = []     # scope(ord|None), name, type
        self.reexports: list[dict] = [] # name ('*' = everything, 'default'), spec (None: local), imported
        # cross-layer facts (xlayer.py): HTTP client calls, ORM accesses, SQL text tables, model->table maps, table definitions
        self.http: list[dict] = []      # src(ord|None), kind p(primitive)|c(candidate)|w(wrapper definition), name, verb, key, line
        self.uses: list[dict] = []      # src, alias, recv, kind r|w, line
        self.sqlu: list[dict] = []      # src, table, kind r|w, line
        self.models: list[dict] = []    # owner(ord|None), name, ent, table(explicit|None), line, kind
        self.tdefs: list[dict] = []     # table, kind c|d, line
        self.rpc: list[dict] = []       # src, side d|m|c|k|u, a, b, c, line: URL-less APIs (RPC routers, GraphQL), see xlayer.rpc_*
        self.rtns: list[dict] = []      # name, kind f|p|g|v, line, uses [(table, r|w)], calls [name], on (trigger table): SQL routines and views
        self.tcols: list[dict] = []     # table, col: columns a table is known to have (CREATE/ALTER TABLE, migrations, Prisma models)
        self.di: list[dict] = []        # src, svc, impl(None: an instance the graph cannot type), life, line: DI container registrations


MAINS = frozenset(("call", "callpref", "recvalias", "rettype", "typedcall", "import", "reexport", "exportdefault", "extends", "inject", "field", "typed", "route", "route.before", "prefix", "prefix.before", "test", "group", "http", "httpcand", "dbuse", "sql", "model", "modelctx", "totable", "tabledef", "urlconst", "httpfwd", "modelalias", "rpcmount", "rpccall", "gqlconst", "gqlop", "gqluse", "sproc", "di"))
XMAIN = ("http", "httpcand", "dbuse", "sql", "model", "modelctx", "totable", "tabledef", "urlconst", "httpfwd", "modelalias", "rpcmount", "rpccall", "gqlconst", "gqlop", "gqluse", "sproc")


def _first(caps, key):
    v = caps.get(key)
    return v[0] if v else None


def extract(adapter, src: bytes, path: str = "") -> Facts:
    if adapter.text is not None:       # no grammar: a regex reader over the file text (SQL scripts, ORM schema files)
        return adapter.text(src.decode("utf-8", "replace"))
    tree = adapter.parser().parse(src)
    q = adapter.query()
    if q is None:
        return generic_outline(tree.root_node, src)
    from tree_sitter import QueryCursor
    matches = QueryCursor(q).matches(tree.root_node)
    F = Facts()
    defs = []          # (node, kind, name, params)
    pending = []       # facts needing the symbol table
    for _, caps in matches:
        main = next((k for k in caps if k in MAINS or k.startswith("def.")), None)
        if main is None:
            continue
        node = caps[main][0]
        txt = lambda k: (_t(src, _first(caps, k)) if _first(caps, k) is not None else None)  # noqa: E731
        if main.startswith("def."):
            nm = txt("name")
            if nm:
                defs.append((node, main[4:], nm, txt("params")))
        elif main == "test":
            defs.append((node, "test", txt("name") or "", None))
        else:
            pending.append((main, node, caps, txt))
    # symbol table sorted by position; parent by nesting
    tests = {(n.start_byte, n.end_byte) for n, k, _, _ in defs if k == "test"}
    plain = {(n.start_byte, n.end_byte) for n, k, _, _ in defs if k != "test"}
    defs = [d for d in defs if not (d[1] == "test" and (d[0].start_byte, d[0].end_byte) in plain)]
    order = sorted(range(len(defs)), key=lambda i: (defs[i][0].start_byte, -defs[i][0].end_byte))
    seen_range: dict[tuple, int] = {}
    stack: list[int] = []
    for i in order:
        node, kind, name, params = defs[i]
        key = (node.start_byte, node.end_byte)
        while stack and F.symbols[stack[-1]]["_eb"] <= node.start_byte:
            stack.pop()
        o = len(F.symbols)
        body = node.child_by_field_name("body")
        if kind == "test":
            sig = name
        elif params:
            sig = f"{name}{_WS.sub(' ', params)[:90]}"
        else:
            tail = src[node.child_by_field_name("name").end_byte if node.child_by_field_name("name") else node.start_byte:(body.start_byte if body else node.end_byte)]
            sig = (name + _WS.sub(" ", tail.decode("utf-8", "replace")).rstrip()[:60]).strip()
        F.symbols.append({"ord": o, "kind": kind, "name": name, "parent": stack[-1] if stack else None,
                          "start": node.start_point[0] + 1, "end": node.end_point[0] + 1, "sig": sig, "is_test": 1 if (kind == "test" or key in tests) else 0,
                          "_sb": node.start_byte, "_eb": node.end_byte, "_bs": body.start_byte if body else node.end_byte, "route_method": None, "route_path": None})
        seen_range.setdefault(key, o)
        stack.append(o)
    syms = F.symbols
    starts = [s["_sb"] for s in syms]
    def enclosing(pos: int, want_type=False):
        i = bisect_right(starts, pos) - 1
        i = i if i >= 0 else None
        while i is not None:
            sy = syms[i]
            if sy["_sb"] <= pos < sy["_eb"] and (not want_type or sy["kind"] in TYPE_KINDS):
                return i
            i = sy["parent"]
        return None

    def following(node, container):
        """First symbol starting after `node` whose parent is `container`."""
        for s in syms:
            if s["_sb"] >= node.end_byte and s["parent"] == container and s["kind"] != "route":
                return s["ord"]
        return None

    prefixes: dict[int, str] = {}
    groups: dict[str, str] = {}
    routes = []
    xpend = []
    refseen = set()

    def add_ref(srcord, kind, name, recv, line, dst=None, pos=-1):
        k = (srcord, kind, name, recv)
        if name and k not in refseen:
            refseen.add(k)
            F.refs.append({"src": srcord, "kind": kind, "name": name, "recv": recv, "line": line, "dst_ord": dst, "_pos": pos})

    def ctext(caps, k):   # `txt` reads the loop's `caps`, so comprehensions read captures directly
        n = _first(caps, k)
        return _t(src, n) if n is not None else None

    aliases = [(n.start_byte, n.end_byte, ctext(c, "name").strip(), ctext(c, "recv")) for m, n, c, _ in pending
               if m == "recvalias" and ctext(c, "name") and ctext(c, "recv")]
    preferred = {(n.start_byte, ctext(c, "name")) for m, n, c, _ in pending if m == "callpref"}

    def unalias(rv, pos):
        inner = [a for a in aliases if a[0] <= pos < a[1] and a[2] == rv.strip()]
        return min(inner, key=lambda a: a[1] - a[0])[3] if inner else rv

    for main, node, caps, txt in pending:
        line = node.start_point[0] + 1
        if main in ("call", "callpref"):
            nm = txt("name")
            if main == "call" and (node.start_byte, nm) in preferred:
                continue
            rv = txt("recv")
            if rv and aliases:
                rv = unalias(rv, node.start_byte)
            add_ref(enclosing(node.start_byte), "call", nm.lstrip("$") if nm else nm, norm_recv(_WS.sub(" ", rv)) if rv else None, line, pos=node.start_byte)
        elif main == "import":
            spec = txt("spec")
            if spec:
                F.imports.append({"spec": spec, "imported": txt("imported"), "local": txt("local"), "line": line})
        elif main == "reexport":
            spec = txt("spec")
            if spec:
                F.reexports.append({"name": txt("local") or txt("imported") or "*", "spec": spec, "imported": txt("imported")})
        elif main == "exportdefault":
            if txt("name"):
                F.reexports.append({"name": "default", "spec": None, "imported": txt("name")})
        elif main == "extends":
            add_ref(enclosing(node.start_byte, True), "extends", norm_type(_t(src, node)), None, line)
        elif main in ("inject", "field", "typed"):
            raw = txt("type") or ""
            u = re.match(adapter.type_unwrap, raw) if adapter.type_unwrap else None
            nm, ty = txt("name"), norm_type(u.group(1) if u else raw)
            if not nm or not ty:
                continue
            scope = enclosing(node.start_byte, main != "typed")
            F.typed.append({"scope": scope, "name": nm.lstrip("$"), "type": ty})
            if main == "inject":
                add_ref(scope, "inject", ty, None, line)
        elif main == "rettype":
            scope = enclosing(node.start_byte)
            raw = txt("type") or ""
            if scope is None or not raw:
                continue
            if adapter.ret_unwrap:
                u = re.match(adapter.ret_unwrap, raw)
                raw = u.group(1) if u else raw
            raw = raw.strip()
            parts = [(f"@ret#{i}", e) for i, e in enumerate(_split_top(raw[1:-1]))] if raw.startswith("(") and raw.endswith(")") else [("@ret", raw)]
            for nm, t in parts:
                t = t.strip()
                if raw.startswith("("):    # tuple element `Type name`: drop the name
                    sp = _split_top(t, " ")
                    t = " ".join(x for x in sp[:-1] if x) if len([x for x in sp if x]) > 1 else t
                u = re.match(adapter.type_unwrap, t) if adapter.type_unwrap else None
                ty = norm_type(u.group(1) if u else t)
                if ty:
                    F.typed.append({"scope": scope, "name": nm, "type": ty})
        elif main == "typedcall":
            fn = txt("call")
            if not fn:
                continue
            scope = enclosing(node.start_byte)
            if txt("name"):
                F.typed.append({"scope": scope, "name": txt("name").strip(), "type": f"(){fn}"})
            elif _first(caps, "names") is not None:
                for i, ch in enumerate(c for c in _first(caps, "names").named_children):
                    if ch.type == "identifier":
                        F.typed.append({"scope": scope, "name": _t(src, ch), "type": f"(){fn}#{i}"})
        elif main == "group":
            if txt("name") and txt("path") is not None:
                groups[txt("name")] = join_path(_group_of(groups, txt("recv")), txt("path"))   # var v1 = api.MapGroup("/v1"): nested under api's prefix
        elif main == "di":
            if adapter.di is not None:
                so = enclosing(node.start_byte)
                for svc, impl, life in adapter.di(node, src):
                    if svc:
                        F.di.append({"src": so, "svc": svc, "impl": impl, "life": life, "line": line})
        elif main in ("prefix", "prefix.before"):
            tgt = enclosing(node.start_byte) if main == "prefix" else following(node, enclosing(node.start_byte))
            if tgt is not None and txt("path") is not None:
                prefixes[tgt] = txt("path")
        elif main in ("route", "route.before"):
            routes.append((main, node, caps, txt, line))
        elif main in XMAIN:
            xpend.append((main, node, caps, txt, line))
    _cross_layer(adapter, F, xpend, src, enclosing, routes)
    F.imports = [i for i in F.imports if i["imported"] or i["local"] or not any(j is not i and j["spec"] == i["spec"] and j["line"] == i["line"] and (j["imported"] or j["local"]) for j in F.imports)]
    F.typed = [dict(t) for t in {tuple(sorted(t.items(), key=lambda kv: kv[0])) for t in F.typed}]
    for main, node, caps, txt, line in routes:
        cont = enclosing(node.start_byte)
        attached = main == "route.before" or (cont is not None and syms[cont]["kind"] in ("method", "fn") and node.end_byte <= syms[cont]["_bs"])
        tgt = None if not attached else (cont if main == "route" else following(node, cont))
        meth = txt("method") or ""
        if '"' in meth:                       # MapMethods(path, ["PUT", "PATCH"], ..): the verbs are strings
            vs = re.findall(r'"(\w+)"', meth)
            meth = vs[0] if len(vs) == 1 else "ANY"
        verb = norm_verb(meth, adapter.verb_strip)
        chain, p = [], tgt if tgt is not None else cont
        while p is not None:
            if p in prefixes:
                chain.append(prefixes[p])
            p = syms[p]["parent"]
        rpc = verb in RPC_VERBS
        key_ = _unquote(txt("path")) or (syms[tgt]["name"] if rpc and tgt is not None else "")
        full = join_path("/".join([_group_of(groups, txt("recv")).strip("/")] + ([] if rpc else list(reversed([c.strip("/") for c in chain])))), key_)
        o = len(syms)
        syms.append({"ord": o, "kind": "route", "name": f"{verb} {full}", "parent": cont, "start": node.start_point[0] + 1,
                     "end": node.end_point[0] + 1, "sig": f"{verb} {full}", "is_test": 0, "_sb": node.start_byte, "_eb": node.end_byte,
                     "route_method": verb, "route_path": full})
        if rpc:
            F.rpc.append({"src": o, "side": "d", "a": _owner_var(node, src), "b": key_, "c": verb, "line": line, "_pos": node.start_byte})
        h = txt("handler")
        if h:
            add_ref(o, "handler", h.lstrip("$"), None, line)
        if tgt is not None:
            add_ref(o, "handler", syms[tgt]["name"], None, line, dst=tgt)
        if not attached:   # inline handler: calls inside the route expression belong to the route
            for r in F.refs:
                if r["_pos"] >= node.start_byte and r["_pos"] < node.end_byte and r["src"] == cont and r["kind"] == "call":
                    r["src"] = o
            for r in F.http + F.uses + F.sqlu + F.rpc:
                if node.start_byte <= r["_pos"] < node.end_byte and r["src"] == cont:
                    r["src"] = o
    if adapter.file_routes is not None and path:
        adapter.file_routes(path, tree.root_node, src, F, add_ref)
    return F


RPC_VERBS = ("QUERY", "MUTATION", "SUBSCRIPTION")
_GROUP_CALL = re.compile(r'^(.*?)\.\s*MapGroup\s*\(\s*@?"([^"]*)"\s*\)$', re.S)


def _group_of(groups, recv):
    """Route prefix of a receiver: a group variable (`api`), or an inline group (`app.MapGroup("/api")`, nested ones too)."""
    r = (recv or "").strip()
    if r in groups:
        return groups[r]
    m = _GROUP_CALL.match(r)
    return join_path(_group_of(groups, m.group(1)), m.group(2)) if m else ""


def _unquote(p):
    """A path captured as a whole string node (C# verbatim `@"/a/{x}"`) -> its text; anything else as is."""
    if p and p.startswith('@"') and p.endswith('"') and len(p) >= 3:
        return p[2:-1].replace('""', '"')
    return p
_SKIP_UP = ("object", "arguments", "call_expression", "await_expression", "parenthesized_expression", "as_expression", "satisfies_expression")


def _owner_var(node, src):
    """Name of the variable a router expression is assigned to (`const bookingsRouter = router({...})`), else None."""
    p = node.parent
    while p is not None and p.type in _SKIP_UP:
        p = p.parent
    if p is not None and p.type == "variable_declarator":
        n = p.child_by_field_name("name")
        if n is not None and n.type == "identifier":
            return _t(src, n)
    return None


def _stmt_window(node, src, cap=500):
    """Source from `node` to the end of its enclosing statement/declaration (at most `cap` bytes)."""
    p = node
    while p.parent is not None and not p.type.endswith(("statement", "declaration", "definition")) and p.parent.type not in ("program", "compilation_unit"):
        p = p.parent
    return src[node.start_byte:min(p.end_byte, node.start_byte + cap)].decode("utf-8", "replace")


def _cross_layer(adapter, F, xpend, src, enclosing, routes):
    """Captures of the cross-layer contract -> Facts.http / uses / sqlu / models / tdefs (see adapters.py)."""
    from . import xlayer as X
    consts = {}
    ctxs = []
    seen = {}
    own_routes = {(n.start_byte, n.end_byte) for _, n, _, _, _ in routes}
    def mk(caps):
        return lambda k: (_t(src, _first(caps, k)) if _first(caps, k) is not None else None)
    xpend = [(m, n, c, mk(c), ln) for m, n, c, _t_, ln in xpend]   # the stored accessors are bound late; bind each to its own captures
    for main, node, caps, txt, line in xpend:
        if main == "urlconst" and _first(caps, "url") is not None and txt("name"):
            consts[txt("name")] = X.url_parts(_first(caps, "url"), src)
        elif main == "modelctx" and txt("name"):
            ctxs.append((node.start_byte, node.end_byte, txt("name")))
    wr = adapter.write_re
    for main, node, caps, txt, line in sorted(xpend, key=lambda x: x[0] != "http"):
        if main in ("http", "httpcand"):
            un = _first(caps, "url")
            rng = (node.start_byte, node.end_byte)
            if un is None or rng in seen or rng in own_routes:
                continue
            seen[rng] = 1
            name = txt("name") or ""
            parts = X.url_parts(un, src)
            opts = src[un.end_byte:min(node.end_byte, un.end_byte + 400)].decode("utf-8", "replace")
            verb = X.verb_of_name(name) or X.verb_from_options(opts)
            so = enclosing(node.start_byte)
            if not verb and so is not None:      # generated clients: `urlBuilder_.Append("v2/x")` ... `request_.Method = new HttpMethod("GET")` in the same method
                verb = X.verb_from_body(src[F.symbols[so]["_sb"]:F.symbols[so]["_eb"]][:6000].decode("utf-8", "replace"))
            key = X.key_from_parts(parts, consts, relaxed=(main == "http"))
            if key is None:
                if main == "http" and so is not None:   # a primitive whose URL comes from the enclosing function's own parameter: that function is an HTTP wrapper
                    params = set(re.findall(r"\w+", (F.symbols[so]["sig"] or "")[len(F.symbols[so]["name"]):]))
                    first = next((i for i, (k, v) in enumerate(parts) if k == "v" and v.strip() in params), None)
                    if first is not None and all(k == "v" or not v.strip() for k, v in parts[:first]):   # the parameter IS the path (after an optional base), not one segment of it
                        F.http.append({"src": so, "kind": "w", "name": F.symbols[so]["name"], "verb": None, "key": None, "line": line, "_pos": node.start_byte})
                continue
            F.http.append({"src": so, "kind": "p" if main == "http" else "c", "name": name, "verb": verb, "key": key, "line": line, "_pos": node.start_byte})
        elif main == "httpfwd":     # `g(path)` inside f(path, ...): f forwards its own parameter to g (wrapper chains are closed in xbuild)
            so = enclosing(node.start_byte)
            arg = txt("url")
            if so is not None and arg and txt("name") and arg in set(re.findall(r"\w+", (F.symbols[so]["sig"] or "")[len(F.symbols[so]["name"]):])):
                F.http.append({"src": so, "kind": "f", "name": txt("name"), "verb": None, "key": None, "line": line, "_pos": node.start_byte})
        elif main == "dbuse":
            alias = txt("name")
            if alias:
                win = _stmt_window(node, src)
                kind = "w" if wr and re.search(wr, win) else "r"
                so = enclosing(node.start_byte)
                body = src[F.symbols[so]["_sb"]:F.symbols[so]["_eb"]][:4000].decode("utf-8", "replace") if so is not None and kind == "w" else win
                cols = X.code_cols(adapter.col_lang, win, body, kind == "w") if adapter.col_lang else []
                recv_ = norm_recv(txt("recv")) if txt("recv") else None
                F.uses.append({"src": so, "alias": alias.lower(), "recv": recv_, "kind": kind, "line": line, "_pos": node.start_byte, "cols": ",".join(cols) or None})
                if kind == "r" and so is not None and adapter.col_lang:     # read into a tracked entity that is then assigned and saved: also a write
                    ls = src.rfind(b"\n", 0, node.start_byte) + 1
                    tc = X.tracked_cols(adapter.col_lang, src[ls:node.start_byte].decode("utf-8", "replace"), src[F.symbols[so]["_sb"]:F.symbols[so]["_eb"]][:4000].decode("utf-8", "replace"))
                    if tc:
                        F.uses.append({"src": so, "alias": alias.lower(), "recv": recv_, "kind": "T", "line": line, "_pos": node.start_byte, "cols": ",".join(tc)})
        elif main == "sql":
            text = _t(src, node)
            rtns = []
            uses, defs = X.sql_scan(text, rtns)
            so = enclosing(node.start_byte)
            if rtns:
                X.add_routines(F, rtns, text, 0, line)
            cmap = X.sql_cols(text, [t for t, _ in uses])
            for t, k in uses:
                F.sqlu.append({"src": so, "table": t, "kind": k, "line": line, "_pos": node.start_byte, "cols": ",".join(cmap.get(t, [])) or None})
            for t, c in X.sql_columns(text):
                F.tcols.append({"table": t, "col": c})
            for t, k, off in defs:
                F.tdefs.append({"table": t, "kind": k, "line": line + text.count(chr(10), 0, off)})
        elif main == "model" and txt("name"):
            F.models.append({"owner": enclosing(node.start_byte, True), "name": txt("name"), "ent": txt("ent"), "table": txt("table"), "line": line, "kind": "m", "conv": adapter.table_conv})
        elif main == "rpcmount" and txt("name") and txt("child"):    # router({ key: childRouter }): the child's procedures live under `key`
            owner = _owner_var(node, src)
            if owner:
                F.rpc.append({"src": None, "side": "m", "a": owner, "b": txt("name"), "c": txt("child"), "line": line, "_pos": node.start_byte})
        elif main == "rpccall":                                      # trpc.a.b.useQuery(): the chain without its root is the procedure path
            chain = (txt("recv") or "").replace("?.", ".").split(".")
            if len(chain) >= 3 and all(re.fullmatch(r"[A-Za-z_$][\w$]*", c) for c in chain) and chain[0] not in ("this", "window", "document", "console", "Object", "Array", "Promise"):
                F.rpc.append({"src": enclosing(node.start_byte), "side": "c", "a": None, "b": ".".join(chain[1:]), "c": "T", "line": line, "_pos": node.start_byte})
        elif main in ("gqlconst", "gqlop"):
            ops = X.gql_ops(txt("gql") or "")
            if ops and (main == "gqlconst" or node.parent is None or node.parent.type != "variable_declarator"):
                fields = ",".join(f"{k}:{f}" for k, f in ops)
                if main == "gqlconst":
                    F.rpc.append({"src": None, "side": "k", "a": txt("name"), "b": fields, "c": "G", "line": line, "_pos": node.start_byte})
                else:
                    F.rpc.append({"src": enclosing(node.start_byte), "side": "c", "a": None, "b": fields, "c": "G", "line": line, "_pos": node.start_byte})
        elif main == "sproc" and txt("name"):                        # CommandType.StoredProcedure: the string is a routine name (validated against the defined routines)
            nm = X.canon_table(txt("name"))
            if nm:
                F.sqlu.append({"src": enclosing(node.start_byte), "table": nm, "kind": "x", "line": line, "_pos": node.start_byte, "cols": None})
        elif main == "gqluse" and txt("doc"):
            F.rpc.append({"src": enclosing(node.start_byte), "side": "u", "a": txt("doc"), "b": None, "c": "G", "line": line, "_pos": node.start_byte})
        elif main == "modelalias" and txt("name") and txt("ent"):    # `export { User as UserModel }`: another name for a class that may be a model
            F.models.append({"owner": None, "name": txt("name"), "ent": txt("ent"), "table": None, "line": line, "kind": "m", "conv": "alias"})
        elif main == "totable" and txt("table"):
            inner = [c for c in ctxs if c[0] <= node.start_byte and node.end_byte <= c[1]]
            if inner:
                F.models.append({"owner": None, "name": min(inner, key=lambda c: c[1] - c[0])[2], "ent": None, "table": txt("table"), "line": line, "kind": "m", "conv": adapter.table_conv})
        elif main == "tabledef" and txt("table"):
            F.tdefs.append({"table": txt("table").lower(), "kind": "c", "line": line})
            for c in re.findall(r"\b(\w+)\s*=\s*table\.Column<", _t(src, node)):      # migration builder: columns: table => new { Id = table.Column<..>(..), .. }
                F.tcols.append({"table": txt("table").lower(), "col": c.lower()})


# routes were appended after sorting: nesting lookups above only use pre-route symbols (kind != route), so order is safe.

GENERIC_KINDS = (("function", "fn"), ("method", "method"), ("class", "class"), ("struct", "class"), ("interface", "iface"),
                 ("trait", "class"), ("enum", "class"), ("module", "class"), ("impl", "class"))


def generic_outline(root, src: bytes) -> Facts:
    """No queries for this language: top-level-ish definitions from common node types that carry a `name` field."""
    F = Facts()

    def walk(n, parent):
        for c in n.children:
            t = c.type
            kind = next((k for w, k in GENERIC_KINDS if w in t and t.endswith(("_declaration", "_definition", "_item", "_specifier"))), None)
            nm = c.child_by_field_name("name") if kind else None
            p = parent
            if kind and nm is not None:
                o = len(F.symbols)
                F.symbols.append({"ord": o, "kind": kind, "name": _t(src, nm), "parent": parent, "start": c.start_point[0] + 1,
                                  "end": c.end_point[0] + 1, "sig": _t(src, nm), "is_test": 0, "route_method": None, "route_path": None})
                p = o
            if c.child_count and c.type not in ("string", "comment"):
                walk(c, p)
    walk(root, None)
    return F
