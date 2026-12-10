"""Language adapters: a grammar + declarative tree-sitter queries (lang/<name>.scm) + an optional resolver hook.

Query capture contract (the only thing a language file has to know):
  main captures (the node a fact is about):
    @def.<kind>      a definition (kind: class iface fn method ...); sub-captures @name, @params
    @call            a call/instantiation; @name, optional @recv (receiver text)
    @callpref        a @call that replaces a plain @call of the same name at the same node (`m.Object.F()`, `m.Received().F()`: recv m)
    @recvalias       inside this node, the receiver @name stands for @recv (`m.Setup(x => x.F())`: x is m)
    @rettype         a definition's return type: @name (the definition), @type (a tuple type gives one type per element)
    @typedcall       `x = helper(...)`: @name (or @names, a tuple pattern) takes the return type of @call (a bare function name)
    @import          an import; @spec, optional @imported / @local (binding names)
    @extends         (the name node itself) a base class / implemented interface
    @inject          constructor-injected dependency; @name @type (scope: enclosing class)
    @field           typed field; @name @type (scope: enclosing class)
    @typed           typed parameter; @name @type (scope: enclosing definition)
    @route           HTTP route; @method @path, optional @handler; handler = enclosing def. @route.before: handler is the next def
    @prefix          route prefix of the enclosing def (@prefix.before: of the next def); @path
    @test            a test; @name (marks the same-range method, else creates a 'test' symbol)
    @reexport        `export * from` / `export {a as b} from`: @spec, optional @imported/@local (barrel files)
    @exportdefault   `export default <name>`: @name
    @di              a dependency-injection registration call (whitelisted method name); Adapter.di reads its shape -> Facts.di
  cross-layer captures (xlayer.py / xbuild.py; the core never names a framework):
    @http            HTTP client primitive (fetch, axios.get, HttpClient.GetAsync...): @name callee, @url first-argument expression
    @httpcand        call whose first argument is a path-like string: a client call only if the callee is a derived wrapper (else heuristic)
    @httpfwd         `g(p)` where p is a parameter of the enclosing function (wrapper chains are closed to a fixpoint)
    @urlconst        string constant / field (@name, @url) substituted into URLs of the same file
    @sql             string literal that may hold SQL (scanned: FROM/JOIN read, INSERT/UPDATE/DELETE/MERGE write, CREATE TABLE definition)
    @dbuse           ORM access: @recv, @name (entity set / model name); read vs write from Adapter.write_re over the statement
    @model           model -> table: @name, optional @ent (entity type), optional @table; @modelctx(+@name) scope with @totable(+@table)
    @modelalias      `export { A as B }`: @ent=A, @name=B;  @tabledef  a table created in code (migrations): @table
  Files without a grammar: Adapter.text (.sql definitions, schema.prisma models).
No .scm (or a grammar without queries): generic outline fallback (extract.generic_outline).
Adding a language = a registry row below + lang/<name>.scm."""
from __future__ import annotations

import importlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

LANG_DIR = Path(__file__).parent / "lang"


@dataclass
class Adapter:
    name: str
    exts: tuple
    grammar: Callable                      # () -> tree_sitter.Language
    queries: tuple = ()                    # lang/<file>.scm names, concatenated
    resolver: Callable | None = None       # (importer: Path, spec: str, root: Path) -> Path | None
    parser_fn: Callable | None = None      # () -> an existing tree_sitter.Parser (reuse vetgate's, never a second one)
    verb_strip: str = ""                   # regex removed from a route verb capture (Http..Attribute, Map..)
    test_run: str = ""                     # test command template: {names} {files}
    test_name: str = "{n}"                 # one test name inside {names}
    test_sep: str = "|"
    capitalized_types: bool = False        # a bare Capitalized receiver that is no project type is a library type (C#: Path.Combine)
    file_routes: Callable | None = None    # (path, root_node, src, Facts, add_ref): routes defined by file location (Next.js)
    write_re: str = ""                     # regex: an ORM call that writes (`.Add(`, `.create(`); a data access without it counts as a read
    table_conv: str = "same"               # how an ORM names a table that has no explicit mapping: same | snake | plural (xlayer.table_candidates)
    col_lang: str = ""                     # how xlayer.code_cols reads columns out of an ORM statement: cs | js
    text: Callable | None = None           # (file text) -> Facts, for files without a grammar (SQL scripts, ORM schema files)
    type_unwrap: str = ""                  # regex: a wrapper type whose group 1 is the type that counts (C#: Mock<T> -> T)
    ret_unwrap: str = ""                   # regex: a return-type wrapper whose group 1 is what the caller gets (C#: Task<T> -> T)
    di: Callable | None = None             # (call node, src) -> [(service, impl|None, lifetime)]: a dependency-injection registration
    _lang: object = field(default=None, repr=False)
    _parser: object = field(default=None, repr=False)
    _query: object = field(default=None, repr=False)

    def language(self):
        if self._lang is None:
            self._lang = self.grammar()
        return self._lang

    def parser(self):
        if self._parser is None:
            if self.parser_fn is not None:
                self._parser = self.parser_fn()
            else:
                from tree_sitter import Parser
                self._parser = Parser(self.language())
        return self._parser

    def available(self) -> bool:
        if self.text is not None:
            return True
        try:
            self.language()
            return True
        except Exception:
            return False

    def query(self):
        if self.text is not None:
            return None
        if self._query is None:
            files = [LANG_DIR / f"{q}.scm" for q in self.queries]
            if not files or not all(f.exists() for f in files):
                return None            # no query file: callers fall back to the generic outline
            from tree_sitter import Query
            self._query = Query(self.language(), "\n".join(f.read_text(encoding="utf-8") for f in files))
        return self._query


def _cs():
    from ..languages.csharp.common import CS_LANGUAGE
    return CS_LANGUAGE


def _cs_di(node, src):
    from .di import cs_registrations
    return cs_registrations(node, src)


def _cs_parser():
    from ..languages.csharp.common import cs_parser
    return cs_parser


def _js(ext):
    def lang():
        from ..languages.nodejs import common as c
        return {".js": c._JS, ".ts": c._TS, ".tsx": c._TSX}[ext]
    def parser():
        from ..languages.nodejs.common import PARSERS
        return PARSERS[ext]
    return lang, parser


def _php():
    from ..languages.php.common import PHP
    return PHP


def _php_parser():
    from ..languages.php.common import parser
    return parser


_WS_SKIP = {"node_modules", ".git", "dist", "build", ".next", "out", "coverage", ".turbo", ".cache", "vendor", "target", "bin", "obj"}
_WS_CACHE: dict = {}


def _workspaces(root: Path):
    """package name -> directory, for the package.json files below root (monorepo workspaces: `@scope/pkg/sub`)."""
    key = str(root)
    if key not in _WS_CACHE:
        import json
        import os
        found = {}
        for d, ds, fs in os.walk(root):
            ds[:] = [x for x in ds if x not in _WS_SKIP and not x.startswith(".")]
            if "package.json" in fs:
                try:
                    nm = json.loads((Path(d) / "package.json").read_text(encoding="utf-8", errors="replace")).get("name")
                except Exception:
                    nm = None
                if isinstance(nm, str) and nm:
                    found.setdefault(nm, Path(d))
        _WS_CACHE[key] = sorted(found.items(), key=lambda kv: -len(kv[0]))
    return _WS_CACHE[key]


_ALT_CFG = ("tsconfig.app.json", "tsconfig.base.json", "tsconfig.web.json", "tsconfig.lib.json")


def _alt_alias(importer: Path, spec: str):
    """`paths` aliases declared in the split tsconfig files (Vite/Angular/Nx: tsconfig.json only references them), which xfile does not read."""
    import json
    import os
    from ..languages.nodejs import xfile
    d = str(importer.parent)
    for _ in range(10):
        for name in _ALT_CFG:
            f = os.path.join(d, name)
            if not os.path.isfile(f):
                continue
            try:
                opts = (json.loads(xfile._strip_jsonc(Path(f).read_text(encoding="utf-8-sig"))) or {}).get("compilerOptions") or {}
            except (OSError, ValueError):
                continue
            base = os.path.normpath(os.path.join(d, opts.get("baseUrl") or "."))
            for k, v in (opts.get("paths") or {}).items():
                if not (isinstance(k, str) and isinstance(v, list)):
                    continue
                if k.endswith("*") and spec.startswith(k[:-1]):
                    rest = spec[len(k) - 1:]
                elif k == spec:
                    rest = ""
                else:
                    continue
                for t in v:
                    r = xfile._try_file(os.path.normpath(os.path.join(base, str(t).replace("*", rest))))
                    if r:
                        return Path(r)
        parent = os.path.dirname(d)
        if parent == d or os.path.isdir(os.path.join(d, ".git")):
            break
        d = parent
    return None


def _js_resolver(importer: Path, spec: str, root: Path):
    from ..languages.nodejs import xfile
    p = xfile.resolve_specifier(importer, spec)   # reuse vetgate's tsconfig-aware resolver
    if p is None and not spec.startswith("."):
        p = _alt_alias(importer, spec)
    if p is not None or spec.startswith("."):
        return p
    import os
    for name, base in _workspaces(root):
        if spec == name or spec.startswith(name + "/"):
            sub = spec[len(name) + 1:]
            for cand in ([base / sub, base / "src" / sub] if sub else [base / "src" / "index", base / "index", base]):
                f = xfile._try_file(os.path.normpath(str(cand)))
                if f and "node_modules" not in Path(f).parts and os.path.normcase(f) != os.path.normcase(str(importer)):
                    return Path(f)
    return None


_HTTP = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_APP = re.compile(r"(?:^|/)app/((?:.*/)?)route\.(?:[tj]sx?|[mc][tj]s)$")
_PAGES = re.compile(r"(?:^|/)pages/(api(?:/.*)?)\.(?:[tj]sx?|[mc][tj]s)$")


def _txt(src, n):
    return src[n.start_byte:n.end_byte].decode("utf-8", "replace") if n is not None else None


def _handler_of(src, v):
    """`async () => {}` -> None (inline); `foo` -> foo; `wrap(foo, x)` -> foo (first identifier argument)."""
    if v is None:
        return None
    if v.type == "identifier":
        return _txt(src, v)
    if v.type == "call_expression":
        a = v.child_by_field_name("arguments")
        for c in (a.named_children if a is not None else []):
            if c.type == "identifier":
                return _txt(src, c)
            if c.type == "call_expression":
                return _handler_of(src, c)
    return None


def _next_routes(path, root, src, F, add_ref):
    """Next.js file-based routes: app/**/route.ts exporting GET/POST/..., pages/api/** default export."""
    m = _APP.search(path)
    pages = None if m else _PAGES.search(path)
    if not m and not pages:
        return
    if m:
        segs = [x for x in m.group(1).split("/") if x and not (x.startswith("(") and x.endswith(")")) and not x.startswith("@")]
    else:
        segs = [x for x in pages.group(1).split("/") if x]
        if segs and segs[-1] == "index":
            segs.pop()
    url = "/" + "/".join(segs)
    found = []   # (verb, handler name | None, node)
    for e in root.children:
        if e.type != "export_statement":
            continue
        decl, val = e.child_by_field_name("declaration"), e.child_by_field_name("value")
        is_default = any(c.type == "default" for c in e.children)
        if is_default and pages:
            nm = _txt(src, decl.child_by_field_name("name")) if decl is not None and decl.child_by_field_name("name") is not None else _handler_of(src, val)
            found.append(("ANY", nm, e))
        elif m and decl is not None and decl.type in ("function_declaration", "generator_function_declaration"):
            nm = _txt(src, decl.child_by_field_name("name"))
            if nm in _HTTP:
                found.append((nm, nm, e))
        elif m and decl is not None and decl.type == "lexical_declaration":
            for d in decl.named_children:
                nm = _txt(src, d.child_by_field_name("name")) if d.type == "variable_declarator" else None
                if nm in _HTTP:
                    v = d.child_by_field_name("value")
                    found.append((nm, nm if v is not None and v.type in ("arrow_function", "function_expression", "function") else _handler_of(src, v), e))
        elif m:
            for c in e.named_children:
                if c.type == "export_clause" and e.child_by_field_name("source") is None:
                    for sp in c.named_children:
                        a, b = sp.child_by_field_name("name"), sp.child_by_field_name("alias")
                        v = _txt(src, b) if b is not None else _txt(src, a)
                        if v in _HTTP:
                            found.append((v, _txt(src, a), e))
    for verb, hname, node in found:
        o = len(F.symbols)
        line = node.start_point[0] + 1
        F.symbols.append({"ord": o, "kind": "route", "name": f"{verb} {url}", "parent": None, "start": line, "end": node.end_point[0] + 1,
                          "sig": f"{verb} {url}", "is_test": 0, "_sb": node.start_byte, "_eb": node.end_byte, "route_method": verb, "route_path": url})
        if hname:
            tgt = next((s["ord"] for s in F.symbols if s["name"] == hname and s["parent"] is None and s["kind"] in ("fn", "class")), None)
            add_ref(o, "handler", hname, None, line, dst=tgt)
        else:   # inline anonymous handler: its calls belong to the route
            for r in F.refs:
                if node.start_byte <= r["_pos"] < node.end_byte and r["src"] is None and r["kind"] == "call":
                    r["src"] = o
            for r in F.http + F.uses + F.sqlu:
                if node.start_byte <= r["_pos"] < node.end_byte and r["src"] is None:
                    r["src"] = o


def _xl():
    from . import xlayer
    return xlayer


_JSRUN = dict(file_routes=_next_routes, table_conv="plural", col_lang="js", test_run="{files} -t \"{names}\"", test_name="{n}",
              write_re=r"\.(create|createMany|createManyAndReturn|update|updateMany|upsert|delete|deleteMany|bulkCreate|destroy|findOrCreate|increment|decrement|truncate|restore|save|insert)\s*\(")
_CSWRITE = (r"\.(Add|AddAsync|AddRange|AddRangeAsync|Remove|RemoveRange|Update|UpdateRange|Attach|ExecuteUpdate|ExecuteUpdateAsync|"
            r"ExecuteDelete|ExecuteDeleteAsync|Bulk(?:Insert|Update|Delete|Merge)\w*|Upsert\w*|InsertOnSubmit|DeleteOnSubmit)\s*\(")
REGISTRY: dict[str, Adapter] = {a.name: a for a in [
    Adapter("csharp", (".cs",), _cs, ("csharp",), None, _cs_parser, r"^(Http|Map)|Attribute$",
            'dotnet test --filter "{names}"', "FullyQualifiedName~{n}", "|", True, write_re=_CSWRITE, col_lang="cs",
            type_unwrap=r"^\s*(?:Moq\.)?Mock\s*<\s*([\w.]+)\s*>\s*$", ret_unwrap=r"^\s*(?:[\w.]*\.)?(?:Task|ValueTask)\s*<(.+)>\s*$", di=_cs_di),
    Adapter("javascript", (".js", ".mjs", ".cjs", ".jsx"), _js(".js")[0], ("ecma", "javascript"), _js_resolver, _js(".js")[1], "", **_JSRUN),
    Adapter("typescript", (".ts", ".mts", ".cts"), _js(".ts")[0], ("ecma", "typescript"), _js_resolver, _js(".ts")[1], "", **_JSRUN),
    Adapter("tsx", (".tsx",), _js(".tsx")[0], ("ecma", "typescript"), _js_resolver, _js(".tsx")[1], "", **_JSRUN),
    Adapter("php", (".php",), _php, ("php",), None, _php_parser, "", 'vendor/bin/phpunit --filter "{names}"'),
    Adapter("sql", (".sql",), lambda: None, text=lambda t: _xl().sql_file_facts(t)),
    Adapter("prisma", (".prisma",), lambda: None, text=lambda t: _xl().prisma_facts(t)),
]}
BY_EXT = {e: a for a in REGISTRY.values() for e in a.exts}


def adapter_for(path: str) -> Adapter | None:
    a = BY_EXT.get(Path(path).suffix.lower())
    return a if a is not None and a.available() else None
