"""Cross-file taint for JavaScript / TypeScript: the Node pack's provider for `vetgate/crossfile.py`.

Two halves:

* `Provider` (resolve an import specifier to a file, summarize a file): the exports of a module (named / default /
  `module.exports = {..}` / `exports.x =` / re-exports / classes and class instances) and, for every exported function
  or method, what its return value carries (cheap stage, `probe_function` of the existing TaintAnalyzer with each
  parameter bound to a marker origin) and which parameters reach which sink without a guard (expensive stage: the
  existing security rules run over the file with every parameter seeded with a marker; a finding whose source carries a
  marker is a sink reached from that parameter).
* `XFile`: what the file being analyzed asks while it runs. `call_value()` is the value of a call to an imported
  function (a helper that returns request data, or hands a parameter back, sanitized or not) and
  `sink_findings()` reports, at the sink line of the callee file, a call that passes request data into a parameter that
  reaches a sink there.

There is no second taint engine: markers travel through the same propagation, guards and sanitizers as request data.
"""
from __future__ import annotations

import json
import os
import functools
import time
import re
from contextlib import contextmanager
from pathlib import Path

from ... import crossfile as cf
from ...crossfile import Carrier, Export, FileSummary, FnSummary, ReturnFlow, SinkFlow
from . import common
from .common import (ACTIVE_SINK, FUNCTION_LIKE, REQ_FIELDS, TaintAnalyzer, add_safe_kinds, call_args, callee, enclosing,
                     iter_nodes, line_of, node_text, parser_for, unwrap)

MARK = "@@P"
MARK_RE = re.compile(r"@@P(\d+):(\d+)(?:\.([\w$]+))?@@")
SAFE_RE = common.SAFE_MARK_RE
EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts")
JS_TO_TS = {".js": (".ts", ".tsx"), ".mjs": (".mts",), ".cjs": (".cts",), ".jsx": (".tsx",)}
# sink rule -> kind of sink (the same names security.RULE_SINK_KINDS uses)
RULE_KINDS = {"SQL_INJ": "sql", "CMD_INJ": "cmd", "CODE_INJECTION": "code", "NOSQL_INJ": "nosql", "PATH_TRAVERSAL": "path",
              "SSRF": "ssrf", "OPEN_REDIRECT": "redirect", "XSS_RAW_HTML": "xss"}
LEADING_KINDS = {"ssrf", "redirect"}
MAX_REF_HOPS = 4
FILL_BUDGET_S = 1.5  # wall seconds of return probing per file
REQ_RE = re.compile(r"\b(?:req|request|ctx|event|headers|query|body|params|cookies|searchParams|formData)\b")
HTML_RE = re.compile(r"<(?:[a-zA-Z][a-zA-Z0-9-]*[\s>/]|!doctype)")
SQL_RE = re.compile(r"(?i)(?:select\s[^;]{0,200}?\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)")
REQUEST_FIELDS = set(REQ_FIELDS)


# --------------------------------------------------------------------------------------
# import resolution
# --------------------------------------------------------------------------------------

_isfile_cache: dict[str, bool] = {}


def _isfile(p: str) -> bool:
    hit = _isfile_cache.get(p)
    if hit is None:
        if len(_isfile_cache) > 200_000:
            _isfile_cache.clear()
        hit = _isfile_cache[p] = os.path.isfile(p)
    return hit


def _try_file(base: str) -> str | None:
    root, ext = os.path.splitext(base)
    if ext in EXTS and _isfile(base):
        return base
    if ext in JS_TO_TS:  # `./x.js` written in TypeScript sources names `./x.ts`
        for e in JS_TO_TS[ext]:
            if _isfile(root + e):
                return root + e
    for e in EXTS:
        if _isfile(base + e):
            return base + e
    if os.path.isdir(base):
        for e in EXTS:
            if _isfile(os.path.join(base, "index" + e)):
                return os.path.join(base, "index" + e)
    return None


def _strip_jsonc(text: str) -> str:
    text = re.sub(r'("(?:\\.|[^"\\])*")|/\*.*?\*/|//[^\n]*', lambda m: m.group(1) or "", text, flags=re.S)
    return re.sub(r",(\s*[}\]])", r"\1", text)


_alias_cache: dict[str, list] = {}


def _aliases(directory: str) -> list[tuple[str, str, list[str]]]:
    """[(prefix, base dir, [targets])] from the nearest tsconfig / jsconfig `paths` (and `baseUrl`) above `directory`."""
    if directory in _alias_cache:
        return _alias_cache[directory]
    out: list = []
    d = directory
    for _ in range(10):
        for name in ("tsconfig.json", "jsconfig.json"):
            p = os.path.join(d, name)
            if not os.path.isfile(p):
                continue
            try:
                data = json.loads(_strip_jsonc(Path(p).read_text(encoding="utf-8-sig")))
            except (OSError, ValueError):
                continue
            opts = (data or {}).get("compilerOptions") or {}
            base = os.path.normpath(os.path.join(d, opts.get("baseUrl") or ".")) if (opts.get("baseUrl") or opts.get("paths")) else None
            if base is None:
                continue
            for k, v in (opts.get("paths") or {}).items():
                if isinstance(k, str) and isinstance(v, list):
                    out.append((k, base, [t for t in v if isinstance(t, str)]))
            if opts.get("baseUrl"):
                out.append(("", base, []))
        if out:
            break
        parent = os.path.dirname(d)
        if parent == d or os.path.isdir(os.path.join(d, ".git")):
            break
        d = parent
    if len(_alias_cache) > 2000:
        _alias_cache.clear()
    _alias_cache[directory] = out
    return out


def resolve_specifier(importer: Path, spec: str) -> Path | None:
    """Project file an import / require specifier names, or None (package, built-in, not found)."""
    if not spec or spec.startswith(("node:", "http:", "https:", "data:")):
        return None
    directory = os.path.dirname(str(importer))
    found = None
    if spec.startswith("."):
        found = _try_file(os.path.normpath(os.path.join(directory, spec)))
    else:
        for prefix, base, targets in _aliases(directory):
            if prefix == "":  # baseUrl: `import x from "server/router"`
                first = spec.split("/")[0]
                if first and (os.path.isdir(os.path.join(base, first)) or _isfile(os.path.join(base, first))):
                    found = _try_file(os.path.normpath(os.path.join(base, spec)))
            elif prefix.endswith("*") and spec.startswith(prefix[:-1]):
                rest = spec[len(prefix) - 1:]
                for t in targets:
                    found = _try_file(os.path.normpath(os.path.join(base, t.replace("*", rest))))
                    if found:
                        break
            elif prefix == spec:
                for t in targets:
                    found = _try_file(os.path.normpath(os.path.join(base, t)))
                    if found:
                        break
            if found:
                break
    if not found and spec.startswith(("@/", "~/")):
        # the conventional project-root alias (Next.js, Nuxt, Vite) when no tsconfig / jsconfig declares it: the nearest
        # ancestor folder (or its src/) that holds the path
        rest, d = spec[2:], directory
        for _ in range(10):
            found = _try_file(os.path.normpath(os.path.join(d, rest))) or _try_file(os.path.normpath(os.path.join(d, "src", rest)))
            parent = os.path.dirname(d)
            if found or parent == d or os.path.isdir(os.path.join(d, ".git")):
                break
            d = parent
    if not found or "node_modules" in Path(found).parts or os.path.normcase(found) == os.path.normcase(str(importer)):
        return None
    return Path(found)


# --------------------------------------------------------------------------------------
# imports and exports of one file
# --------------------------------------------------------------------------------------

def import_bindings(root, src: bytes) -> dict[str, tuple[str, str]]:
    """local name -> (specifier, imported name); imported is "default", "module" (the whole require()), "*" or a name."""
    out: dict[str, tuple[str, str]] = {}
    for n in iter_nodes(root):
        if n.type == "import_statement":
            source = n.child_by_field_name("source")
            if source is None:
                for c in n.children:
                    if c.type == "import_require_clause":
                        source = c.child_by_field_name("source")
                        ident = next((x for x in c.children if x.type == "identifier"), None)
                        if source is not None and ident is not None:
                            out[node_text(ident, src)] = (node_text(source, src).strip("'\""), "module")
                continue
            spec = node_text(source, src).strip("'\"")
            for c in n.children:
                if c.type != "import_clause":
                    continue
                for x in c.children:
                    if x.type == "identifier":
                        out[node_text(x, src)] = (spec, "default")
                    elif x.type == "namespace_import":
                        ident = next((y for y in x.children if y.type == "identifier"), None)
                        if ident is not None:
                            out[node_text(ident, src)] = (spec, "*")
                    elif x.type == "named_imports":
                        for sp in x.children:
                            if sp.type == "import_specifier":
                                nm = sp.child_by_field_name("name")
                                al = sp.child_by_field_name("alias") or nm
                                if nm is not None and al is not None:
                                    out[node_text(al, src)] = (spec, node_text(nm, src))
        elif n.type == "variable_declarator":
            value, name = unwrap(n.child_by_field_name("value")), n.child_by_field_name("name")
            if value is None or name is None:
                continue
            prop = None
            req = value
            if req.type == "member_expression":  # require('./x').y
                p = req.child_by_field_name("property")
                prop = node_text(p, src) if p is not None else None
                req = unwrap(req.child_by_field_name("object"))
            if req is None or req.type != "call_expression" or callee(req, src) != ("", "require"):
                continue
            args = call_args(req)
            if not args or args[0].type != "string":
                continue
            spec = node_text(args[0], src).strip("'\"")
            if name.type == "identifier":
                out[node_text(name, src)] = (spec, prop or "module") if prop != "default" else (spec, "default")
            elif name.type == "object_pattern" and prop is None:
                for c in name.children:
                    if c.type == "shorthand_property_identifier_pattern":
                        out[node_text(c, src)] = (spec, node_text(c, src))
                    elif c.type == "pair_pattern":
                        k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                        if k is not None and v is not None and v.type == "identifier":
                            out[node_text(v, src)] = (spec, node_text(k, src).strip("'\""))
    return out


class _Exports:
    """Walks the top level of one file and builds its export table (vetgate.crossfile.Export)."""

    def __init__(self, root, src: bytes):
        self.root, self.src = root, src
        self.imports = import_bindings(root, src)
        self.fn_nodes: dict[str, object] = {}
        self.fn_names: dict[str, str] = {}
        self.funcs: dict[str, object] = {}
        self.classes: dict[str, object] = {}
        self.news: dict[str, object] = {}
        self.objs: dict[str, object] = {}
        self.interfaces: dict[str, object] = {}
        self._classes: dict[int, Export] = {}
        self.fn_exports: dict[str, Export] = {}
        self.module = Export("module")
        self._index_decls()
        self._walk()
        self.resolve_returns()

    # ---- local declarations
    def _index_decls(self):
        for c in self.root.children:
            d = c.child_by_field_name("declaration") if c.type == "export_statement" else c
            if d is None:
                continue
            if d.type in {"function_declaration", "generator_function_declaration"}:
                nm = d.child_by_field_name("name")
                if nm is not None:
                    self.funcs.setdefault(node_text(nm, self.src), d)
            elif d.type in {"class_declaration", "abstract_class_declaration"}:
                nm = d.child_by_field_name("name")
                if nm is not None:
                    self.classes.setdefault(node_text(nm, self.src), d)
            elif d.type == "interface_declaration":
                nm = d.child_by_field_name("name")
                if nm is not None:
                    self.interfaces[node_text(nm, self.src)] = d
            elif d.type in {"lexical_declaration", "variable_declaration"}:
                for v in d.children:
                    if v.type != "variable_declarator":
                        continue
                    nm, val = v.child_by_field_name("name"), unwrap(v.child_by_field_name("value"))
                    if nm is None or nm.type != "identifier" or val is None:
                        continue
                    name = node_text(nm, self.src)
                    if val.type in {"arrow_function", "function_expression", "function"}:
                        self.funcs.setdefault(name, val)
                    elif val.type in {"class", "class_expression"}:
                        self.classes.setdefault(name, val)
                    elif val.type == "new_expression":
                        self.news.setdefault(name, val)
                    elif val.type == "object":
                        self.objs.setdefault(name, val)

    # ---- export builders
    def fn_export(self, node, name: str) -> Export:
        key = f"{name}@{node.start_byte}"
        if key in self.fn_exports:
            return self.fn_exports[key]
        self.fn_nodes[key] = node
        self.fn_names[key] = name
        exp = self.fn_exports[key] = Export("fn", fn=key)
        return exp

    def resolve_returns(self):
        """Factories: a function that returns an object of methods / a class instance (`createService(db)`). Methods of the
        returned object are exports too, so this runs until no new function shows up."""
        done: set[str] = set()
        while True:
            todo = [k for k in list(self.fn_nodes) if k not in done]
            if not todo:
                return
            for key in todo:
                done.add(key)
                node = self.fn_nodes[key]
                body = node.child_by_field_name("body")
                if body is None or node.type == "method_definition" and self.fn_names[key].endswith(".constructor"):
                    continue
                rets = [body] if body.type != "statement_block" else [
                    r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
                local = self._locals(body) if body.type == "statement_block" else {}
                for r in rets:
                    val = r if r.type != "return_statement" else next((c for c in r.children if c.is_named), None)
                    if val is None:
                        continue
                    e = self._export_with_locals(val, local, self.fn_names[key])
                    if e is not None and e.kind in {"object", "instance", "class", "ref", "fn", "call"}:
                        self.fn_exports[key].ret = e
                        break

    def _locals(self, block) -> dict:
        out: dict = {}
        for st in block.children:
            if st.type in {"lexical_declaration", "variable_declaration"}:
                for v in st.children:
                    if v.type == "variable_declarator":
                        nm, val = v.child_by_field_name("name"), unwrap(v.child_by_field_name("value"))
                        if nm is not None and nm.type == "identifier" and val is not None:
                            out[node_text(nm, self.src)] = val
            elif st.type in {"function_declaration", "class_declaration"}:
                nm = st.child_by_field_name("name")
                if nm is not None:
                    out[node_text(nm, self.src)] = st
        return out

    def _export_with_locals(self, node, local: dict, hint: str):
        n = unwrap(node)
        if n is not None and n.type == "identifier" and node_text(n, self.src) in local:
            return self.export_of(local[node_text(n, self.src)], hint)
        return self.export_of(n, hint)

    def class_export(self, cls) -> Export:
        if cls.id in self._classes:
            return self._classes[cls.id]
        nm = cls.child_by_field_name("name")
        cname = node_text(nm, self.src) if nm is not None else "<anonymous>"
        exp = self._classes[cls.id] = Export("class", name=cname)
        for c in cls.children:  # members of a local base class first, so the subclass overrides them
            if c.type == "class_heritage":
                base = next((x for x in iter_nodes(c) if x.type in {"identifier", "type_identifier"}), None)
                bnode = self.classes.get(node_text(base, self.src)) if base is not None else None
                if bnode is not None and bnode.id != cls.id:
                    exp.members.update(self.class_export(bnode).members)
        body = cls.child_by_field_name("body")
        for m in (body.children if body is not None else []):
            if m.type == "method_definition":
                mn = m.child_by_field_name("name")
                if mn is None:
                    continue
                mname = node_text(mn, self.src)
                if any(x.type in {"get", "set"} and not x.is_named for x in m.children[:2]) and mname not in {"constructor"}:
                    pass  # accessors are still functions: summarized like methods
                fe = self.fn_export(m, f"{cname}.{mname}")
                if mname == "constructor":
                    exp.ctor = fe.fn
                else:
                    exp.members[mname] = fe
            elif m.type in {"public_field_definition", "field_definition"}:
                mv = unwrap(m.child_by_field_name("value"))
                mn = m.child_by_field_name("name") or m.child_by_field_name("property")
                if mv is not None and mv.type in {"arrow_function", "function_expression"} and mn is not None:
                    exp.members[node_text(mn, self.src)] = self.fn_export(mv, f"{cname}.{node_text(mn, self.src)}")
        return exp

    def ctor_export(self, ctor) -> Export | None:
        """instance export for `new <ctor>(...)`: the constructor is a local class, an imported class or ns.Class."""
        ctor = unwrap(ctor)
        if ctor is None:
            return None
        text = node_text(ctor, self.src)
        if ctor.type == "identifier":
            if text in self.classes:
                return Export("instance", cls=self.class_export(self.classes[text]))
            if text in self.imports:
                return Export("instance", cls=Export("ref", ref=self.imports[text]))
        elif ctor.type == "member_expression":
            obj, prop = unwrap(ctor.child_by_field_name("object")), ctor.child_by_field_name("property")
            if obj is not None and obj.type == "identifier" and prop is not None and node_text(obj, self.src) in self.imports:
                spec, imported = self.imports[node_text(obj, self.src)]
                if imported in {"*", "module"}:
                    return Export("instance", cls=Export("ref", ref=(spec, node_text(prop, self.src))))
        return None

    def object_export(self, obj) -> Export:
        exp = Export("object")
        for c in obj.children:
            if c.type == "pair":
                k, v = c.child_by_field_name("key"), c.child_by_field_name("value")
                if k is not None and v is not None and k.type != "computed_property_name":
                    kn = node_text(k, self.src).strip("'\"`")
                    e = self.export_of(v, kn)
                    if e is not None:
                        exp.members[kn] = e
            elif c.type == "method_definition":
                mn = c.child_by_field_name("name")
                if mn is not None:
                    exp.members[node_text(mn, self.src)] = self.fn_export(c, node_text(mn, self.src))
            elif c.type == "shorthand_property_identifier":
                e = self.export_of(c, node_text(c, self.src))
                if e is not None:
                    exp.members[node_text(c, self.src)] = e
        return exp

    def export_of(self, node, hint: str = "<anonymous>", depth: int = 0) -> Export | None:
        n = unwrap(node)
        if n is None or depth > 4:
            return None
        t = n.type
        if t in {"identifier", "shorthand_property_identifier", "type_identifier"}:
            nm = node_text(n, self.src)
            if nm in self.funcs:
                return self.fn_export(self.funcs[nm], nm)
            if nm in self.classes:
                return self.class_export(self.classes[nm])
            if nm in self.news:
                return self.ctor_export(self.news[nm].child_by_field_name("constructor"))
            if nm in self.objs:
                return self.object_export(self.objs[nm])
            if nm in self.imports:
                return Export("ref", ref=self.imports[nm])
            return None
        if t in {"arrow_function", "function_expression", "function", "function_declaration", "generator_function_declaration"}:
            return self.fn_export(n, hint)
        if t in {"class", "class_declaration", "class_expression"}:
            return self.class_export(n)
        if t == "object":
            return self.object_export(n)
        if t == "new_expression":
            return self.ctor_export(n.child_by_field_name("constructor"))
        if t == "call_expression" and callee(n, self.src)[1] in {"freeze", "seal"} and call_args(n):
            return self.export_of(call_args(n)[0], hint, depth + 1)
        req = n
        prop = None
        if t == "member_expression":
            p = n.child_by_field_name("property")
            prop = node_text(p, self.src) if p is not None else None
            req = unwrap(n.child_by_field_name("object"))
        if req is not None and req.type == "call_expression" and callee(req, self.src) == ("", "require"):
            a = call_args(req)
            if a and a[0].type == "string":
                return Export("ref", ref=(node_text(a[0], self.src).strip("'\""), prop or "module"))
        if t == "call_expression":  # `export const orders = createOrders(pool)`: what the factory returns
            f = n.child_by_field_name("function")
            ce = self.export_of(f, hint, depth + 1) if f is not None else None
            if ce is not None:
                return Export("call", cls=ce)
        return None

    # ---- top level
    def _walk(self):
        m = self.module
        for c in self.root.children:
            if c.type == "export_statement":
                self._export_statement(c)
            elif c.type == "expression_statement":
                a = c.children[0] if c.children else None
                if a is not None and a.type == "assignment_expression":
                    self._assignment(a)

    def _export_statement(self, st):
        m = self.module
        decl, value = st.child_by_field_name("declaration"), st.child_by_field_name("value")
        source = st.child_by_field_name("source")
        is_default = any(not x.is_named and x.type == "default" for x in st.children)
        if decl is not None:
            if decl.type in {"function_declaration", "generator_function_declaration"}:
                nm = decl.child_by_field_name("name")
                e = self.fn_export(decl, node_text(nm, self.src) if nm is not None else "default")
                if nm is not None:
                    m.members[node_text(nm, self.src)] = e
                if is_default:
                    m.default = e
            elif decl.type in {"class_declaration", "abstract_class_declaration"}:
                nm = decl.child_by_field_name("name")
                e = self.class_export(decl)
                if nm is not None:
                    m.members[node_text(nm, self.src)] = e
                if is_default:
                    m.default = e
            elif decl.type == "interface_declaration":
                nm = decl.child_by_field_name("name")
                if nm is not None:
                    m.members[node_text(nm, self.src)] = Export("interface", name=node_text(nm, self.src))
            elif decl.type in {"lexical_declaration", "variable_declaration"}:
                for v in decl.children:
                    if v.type == "variable_declarator":
                        nm, val = v.child_by_field_name("name"), v.child_by_field_name("value")
                        if nm is not None and nm.type == "identifier" and val is not None:
                            e = self.export_of(val, node_text(nm, self.src))
                            if e is not None:
                                m.members[node_text(nm, self.src)] = e
            return
        if value is not None:
            e = self.export_of(value, "default")
            if e is not None and is_default:
                m.default = e
            return
        if source is not None:
            spec = node_text(source, self.src).strip("'\"")
            clause = next((x for x in st.children if x.type == "export_clause"), None)
            ns = next((x for x in st.children if x.type == "namespace_export"), None)
            if clause is not None:
                for sp in clause.children:
                    if sp.type == "export_specifier":
                        nm = sp.child_by_field_name("name")
                        al = sp.child_by_field_name("alias") or nm
                        if nm is not None:
                            ref = Export("ref", ref=(spec, node_text(nm, self.src)))
                            if node_text(al, self.src) == "default":
                                m.default = ref
                            else:
                                m.members[node_text(al, self.src)] = ref
            elif ns is not None:
                ident = next((x for x in ns.children if x.type == "identifier"), None)
                if ident is not None:
                    m.members[node_text(ident, self.src)] = Export("ref", ref=(spec, "*"))
            else:
                m.star.append(spec)
            return
        clause = next((x for x in st.children if x.type == "export_clause"), None)
        if clause is not None:
            for sp in clause.children:
                if sp.type == "export_specifier":
                    nm = sp.child_by_field_name("name")
                    al = sp.child_by_field_name("alias") or nm
                    if nm is None:
                        continue
                    e = self.export_of(nm, node_text(nm, self.src))
                    if e is not None:
                        if node_text(al, self.src) == "default":
                            m.default = e
                        else:
                            m.members[node_text(al, self.src)] = e

    def _assignment(self, a):
        left, right = a.child_by_field_name("left"), a.child_by_field_name("right")
        if left is None or right is None or left.type != "member_expression":
            return
        text = node_text(left, self.src)
        m = self.module
        if text == "module.exports":
            e = self.export_of(right, "module.exports")
            if e is not None:
                m.value = e
            return
        mm = re.fullmatch(r"(?:module\.)?exports\.([\w$]+)", text)
        if mm:
            e = self.export_of(right, mm.group(1))
            if e is not None:
                m.members[mm.group(1)] = e


BOOL_CALLS = {"test", "has", "includes", "startsWith", "endsWith", "match", "some", "every", "isArray", "isInteger", "isSafeInteger",
              "isFinite", "isNaN", "isUUID", "isEmail", "isURL", "isInt", "isNumeric", "isAlphanumeric"}
GUARD_EXTRA_RE = re.compile(r"\bNumber\.is\w+\(|\bisNaN\(|\bisFinite\(|\bvalidator\.\w+\(")


def _boolish(n, src: bytes) -> bool:
    """The expression can only be true / false: a comparison, negation, membership or regex test, or a combination."""
    n = unwrap(n)
    if n is None:
        return False
    if n.type in {"true", "false"}:
        return True
    if n.type == "unary_expression":
        return node_text(n, src).startswith("!") or _boolish(n.child_by_field_name("argument"), src)
    if n.type == "binary_expression":
        op = n.child_by_field_name("operator")
        o = node_text(op, src) if op is not None else ""
        if o in {"&&", "||"}:
            return _boolish(n.child_by_field_name("left"), src) and _boolish(n.child_by_field_name("right"), src)
        return o in {"==", "===", "!=", "!==", "<", ">", "<=", ">=", "instanceof", "in"}
    if n.type == "call_expression":
        return callee(n, src)[1] in BOOL_CALLS
    return False


def _fn_guards(an: TaintAnalyzer, fn, src: bytes) -> tuple[list[int], list[int], str]:
    """Parameters the function VALIDATES: it throws when a content check of the parameter fails, or it returns only
    booleans computed from the parameter by such a check. The checks are the engine's own (RETURN_GUARDS)."""
    out: list[int] = []
    strict: list[int] = []
    texts: list[str] = []
    try:
        params = an._params(fn)
        names = [node_text(p, src) if p.type == "identifier" else None for p in params]
        if not any(names):
            return out, strict, ""
        body = fn.child_by_field_name("body")
        if body is None:
            return out, strict, ""

        def checks(text: str) -> bool:
            return any(p.search(text) for p in common.RETURN_GUARDS) or bool(GUARD_EXTRA_RE.search(text))

        throws: list[str] = []   # condition texts of `if (...) throw`
        tconds: list = []
        rets: list = []
        for n in iter_nodes(body, common.FUNCTION_LIKE):
            if n.type == "if_statement":
                cons = n.child_by_field_name("consequence")
                if cons is not None and any(t.type == "throw_statement" for t in iter_nodes(cons, common.FUNCTION_LIKE)):
                    c = n.child_by_field_name("condition")
                    if c is not None:
                        throws.append(node_text(c, src))
                        tconds.append(c)
            elif n.type == "return_statement":
                rets.append(next((c for c in n.children if c.is_named), None))
        if body.type != "statement_block":
            rets = [body]
        pred = bool(rets) and all(r is not None and _boolish(r, src) and checks(node_text(r, src)) for r in rets)
        for i, nm in enumerate(names):
            if not nm:
                continue
            word = re.compile(r"\b" + re.escape(nm) + r"\b")
            if any(word.search(t) and checks(t) for t in throws):
                out.append(i)
                texts += [t for t in throws if word.search(t) and checks(t)]
            elif pred and any(word.search(node_text(r, src)) for r in rets):
                out.append(i)
                texts += [node_text(r, src) for r in rets if r is not None and word.search(node_text(r, src))]
            if i in out:
                try:  # structural: the allow-list / anchored-pattern test the engine already trusts for same-file validators
                    ok = any(nm in an._allow_check_paths(c) and re.sub(r"\s+", "", node_text(c, src)).startswith("(!") for c in tconds) or                         (pred and any(nm in an._allow_check_paths(r) for r in rets if r is not None))
                except RecursionError:
                    ok = False
                if ok:
                    strict.append(i)
    except RecursionError:
        pass
    return out, strict, " ".join(texts)[:600]


def _param_names(an: TaintAnalyzer, fn) -> list[str]:
    out = []
    for p in an._params(fn):
        out.append(node_text(p, an.src) if p.type == "identifier" else "{...}")
    return out


def _used_props(an: TaintAnalyzer, fn, prm) -> list[str]:
    """Properties the function reads from a parameter (`p.id`, `p['id']`, `{ id } = p`, `({ id })`)."""
    props: list[str] = []
    if prm.type == "object_pattern":
        for c in prm.children:
            if c.type == "shorthand_property_identifier_pattern":
                props.append(node_text(c, an.src))
            elif c.type == "pair_pattern":
                k = c.child_by_field_name("key")
                if k is not None and k.type != "computed_property_name":
                    props.append(node_text(k, an.src).strip("'\"`"))
        return props
    if prm.type != "identifier":
        return props
    name = node_text(prm, an.src)
    body = fn.child_by_field_name("body")
    for n in iter_nodes(body) if body is not None else []:
        if n.type == "member_expression":
            o = n.child_by_field_name("object")
            p = n.child_by_field_name("property")
            if o is not None and o.type == "identifier" and p is not None and node_text(o, an.src) == name:
                props.append(node_text(p, an.src))
        elif n.type == "subscript_expression":
            o, idx = n.child_by_field_name("object"), n.child_by_field_name("index")
            if o is not None and o.type == "identifier" and idx is not None and idx.type == "string" and node_text(o, an.src) == name:
                props.append(node_text(idx, an.src).strip("'\"`"))
        elif n.type == "variable_declarator":
            nm, val = n.child_by_field_name("name"), unwrap(n.child_by_field_name("value"))
            if nm is not None and nm.type == "object_pattern" and val is not None and val.type == "identifier" and node_text(val, an.src) == name:
                props += _used_props(an, fn, nm)
    props += [f for f in REQ_FIELDS if f not in props]  # a request object handed over whole
    return list(dict.fromkeys(props))


def _bound(an: TaintAnalyzer, fn, i: int, prm):
    sb = fn.start_byte
    props = _used_props(an, fn, prm)
    return (i, f"{MARK}{sb}:{i}@@", {p: f"{MARK}{sb}:{i}.{p}@@" for p in props})


@contextmanager
def isolated():
    """Run a nested analysis without disturbing the one in progress (single-slot caches, active sink kind)."""
    saved = (dict(common._TA_CACHE), dict(common._MB_CACHE), ACTIVE_SINK["kind"])
    ACTIVE_SINK["kind"] = None
    try:
        yield
    finally:
        common._TA_CACHE.clear()
        common._TA_CACHE.update(saved[0])
        common._MB_CACHE.clear()
        common._MB_CACHE.update(saved[1])
        ACTIVE_SINK["kind"] = saved[2]


def _pseudo_safe(text: str) -> tuple:
    m = SAFE_RE.search(text or "")
    return tuple(k for k in m.group(1).split(",") if k == common.UPLOAD_PATH_MARK) if m else ()


def _fold_rest(vals: list, fsum) -> list:
    """`f(...parts)`: every argument from the rest parameter's position on flows into that one parameter."""
    rest = getattr(fsum, "rest", None)
    if rest is None or rest >= len(vals):
        return vals
    tail = vals[rest:]
    fields: dict = {}
    for _, f, _a in tail:
        for k, v in f.items():
            fields.setdefault(k, v)
    return vals[:rest] + [(next((x[0] for x in tail if x[0]), None), fields, any(x[2] for x in tail))]


def _nested_field(f: dict, pfield: str):
    """Origin of a deeper path under `pfield` (`tenant.schema` stored by a middleware when the callee reads `req.tenant`)."""
    pre = pfield + "."
    return next((v for k, v in f.items() if v and k.startswith(pre)), None)


def _carriers(origin: str | None, fn_sb: int | None = None) -> list[Carrier]:
    """Carriers named by one origin text of a probe (markers of parameters, or the callee's own request data)."""
    if not origin:
        return []
    m = SAFE_RE.search(origin)
    safe = tuple(sorted(m.group(1).split(","))) if m else ()
    marks = [x for x in MARK_RE.findall(origin) if fn_sb is None or int(x[0]) == fn_sb]
    if marks:
        return [Carrier(param=int(i), pfield=prop or None, safe=safe) for _, i, prop in dict.fromkeys(marks)]
    if MARK in origin:
        return []
    return [Carrier(param=None, origin=SAFE_RE.sub("", origin), safe=safe)]


BUDGET_FLOOR_S = float(os.environ.get("VETGATE_XFILE_BUDGET", "3"))
BUDGET_SHARE = float(os.environ.get("VETGATE_XFILE_JS_SHARE", "0.08"))
_NOHIT = object()


BUDGET_KEY = "js"  # one budget for the whole scan: a monorepo has a project root per package, and each must not get its own


def _budget_key(path: Path) -> str:
    return BUDGET_KEY


def _over_budget(path: Path) -> bool:
    return cf.over_budget(_budget_key(path), BUDGET_SHARE, BUDGET_FLOOR_S)
_impl_cache: dict[str, dict[str, list]] = {}  # project root -> interface name -> [(file, class)]
MAX_IMPL_FILES = 600
_IMPL_RE = re.compile(r"class\s+([A-Za-z_$][\w$]*)[^{;]*?\bimplements\b([^{;]*)")
_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")


def _implementers(iface_file: Path, iname: str) -> list[tuple[Path, str]]:
    """(file, class) pairs declaring `class X implements <iname>` in the project around the interface's file (bounded walk).
    One walk per project builds the whole interface -> classes index (it used to re-read up to 600 files per interface)."""
    try:
        from ...globallimit import project_root
        root = project_root(iface_file)
    except Exception:  # noqa: BLE001
        root = iface_file.parent
    key = str(root)
    index = _impl_cache.get(key)
    if index is None:
        index = {}
        seen = 0
        skip = {"node_modules", ".git", "dist", "build", ".next", "coverage", "vendor"}
        for dirpath, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
            for fn in files:
                if not fn.endswith((".ts", ".tsx", ".mts")) or fn.endswith(".d.ts"):
                    continue
                seen += 1
                if seen > MAX_IMPL_FILES:
                    break
                fp = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(fp) > 400_000:
                        continue
                    text = Path(fp).read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                if "implements" in text:
                    for m in _IMPL_RE.finditer(text):
                        for nm in set(_IDENT_RE.findall(m.group(2))):
                            index.setdefault(nm, []).append((Path(fp), m.group(1)))
            if seen > MAX_IMPL_FILES:
                break
        if len(_impl_cache) > 8:
            _impl_cache.clear()
        _impl_cache[key] = index
    return index.get(iname, [])


class Provider:
    language = "nodejs"
    _opened: dict = {}

    def resolve(self, importer: Path, spec: str):
        return resolve_specifier(importer, spec)

    def summarize(self, path: Path, source: bytes) -> FileSummary | None:
        if max((len(x) for x in source[:200_000].split(b"\n")), default=0) > 3000:
            return None  # minified bundle
        with isolated():
            root = parser_for(path).parse(source).root_node
            ex = _Exports(root, source)
            summary = FileSummary(path=str(path), module=ex.module, rel=path.name)
            if not ex.fn_nodes:
                return summary
            an = TaintAnalyzer(root, source)
            an.xf = XFile(path, root, source, imports=ex.imports)
            for key, node in ex.fn_nodes.items():
                params = an._params(node)
                fs = FnSummary(key=key, name=ex.fn_names[key], params=_param_names(an, node), line=line_of(node),
                               sqlish=bool(SQL_RE.search(node_text(node, source))),
                               htmlish=bool(HTML_RE.search(node_text(node, source))),
                               readsrequest=bool(REQ_RE.search(node_text(node, source))))
                fs.guards, fs.strict_guards, fs.guard_text = _fn_guards(an, node, source)
                fs.rest = next((i for i, p in enumerate(params) if p.type == "rest_pattern"), None)  # type: ignore[attr-defined]
                fs.lazy = functools.partial(self._fill, path, source, key, summary)
                summary.fns[key] = fs
        return summary

    def _open(self, path: Path, source: bytes):
        """(tree root, exports, analyzer) of a file, kept for the few files being filled at a time."""
        ck = (str(path), len(source), hash(source))
        hit = self._opened.get(ck)
        if hit is None:
            root = parser_for(path).parse(source).root_node
            ex = _Exports(root, source)
            an = TaintAnalyzer(root, source)
            an.xf = XFile(path, root, source, imports=ex.imports)
            hit = (root, ex, an)
            if len(self._opened) >= 6:
                self._opened.pop(next(iter(self._opened)))
            self._opened[ck] = hit
        return hit

    def _fill(self, path: Path, source: bytes, key: str, summary: FileSummary, fs: FnSummary) -> None:
        """Probe one function for what it returns (per parameter, per mode) and what it stores on its parameters."""
        if _over_budget(path):
            fs.unknown = True  # callers keep the single-file behaviour for this function, never "returns nothing tainted"
            return
        with cf.timed(_budget_key(path)):
            self._fill_inner(path, source, key, summary, fs)

    def _fill_inner(self, path: Path, source: bytes, key: str, summary: FileSummary, fs: FnSummary) -> None:
        with isolated():
            try:
                root, ex, an = self._open(path, source)
            except Exception:
                return
            node = ex.fn_nodes.get(key)
            if node is None:
                return
            params = an._params(node)
            rf = ReturnFlow()
            if summary.fill_seconds > FILL_BUDGET_S:  # this file already cost too much: its remaining functions are UNKNOWN (callers keep the
                fs.unknown = True                     # single-file behaviour, generic pass-through), never "returns nothing tainted"
                return
            t0 = time.monotonic()
            try:
                quiet: set = set()  # a parameter whose "any" probe returned nothing has no "leading" flow either (a subset)
                for mode, whole_l, fields_d in (("any", rf.whole, rf.fields), ("leading", rf.lead_whole, rf.lead_fields)):
                    if mode == "leading" and "base" in quiet:
                        w, f = None, {}
                    else:
                        w, f = an.probe_function(node, [], mode)
                    if mode == "any" and not w and not any(f.values()):
                        quiet.add("base")
                    whole_l += _carriers(w)
                    for k, v in f.items():
                        if v and "." not in k:
                            fields_d[k] = _carriers(v)
                    for i, prm in enumerate(params):
                        if mode == "leading" and i in quiet:
                            continue
                        bound = _bound(an, node, i, prm)
                        w, f = an.probe_function(node, [bound], mode)
                        if mode == "any" and not w and not any(f.values()):
                            quiet.add(i)
                        whole_l += _carriers(w, node.start_byte)
                        for k, v in f.items():
                            if v and "." not in k:
                                fields_d.setdefault(k, []).extend(_carriers(v, node.start_byte))
            except RecursionError:
                rf = ReturnFlow()
            fs.returns = rf
            summary.fill_seconds += time.monotonic() - t0
            try:  # request data stored on a parameter (middleware): req.returnTo = ..., res.locals.x = ..., ctx.state.x = ...
                pnames = [node_text(x, source) for x in params[:3] if x.type == "identifier"]
                if pnames and fs.params:
                    for k, v in list(an.tainted(node, "any").items()):
                        root_name, _, rest = k.partition(".")
                        if v and rest and root_name in pnames and MARK not in v and len(fs.writes) < 12                                 and not rest.split(".")[0] in {"query", "body", "params", "headers", "cookies"}:
                            fs.writes[f"{pnames.index(root_name)}:{rest}"] = v
            except RecursionError:
                pass

    def compute_sinks(self, summary: FileSummary, path: Path, source: bytes) -> None:
        if _over_budget(path):
            raise RuntimeError("cross-file work budget used up")  # ensure_sinks: not done, no sinks reported (single-file result)
        with cf.timed(_budget_key(path)):
            self._compute_sinks(summary, path, source)

    def _compute_sinks(self, summary: FileSummary, path: Path, source: bytes) -> None:
        from . import security
        with isolated():
            root = parser_for(path).parse(source).root_node
            ex = _Exports(root, source)
            if not ex.fn_nodes:
                return
            by_sb = {node.start_byte: key for key, node in ex.fn_nodes.items()}
            seen: set = set()
            an0 = TaintAnalyzer(root, source)
            clean_sigs: set = set()
            hit_keys: set = set()  # functions that reached some sink in a pass
            props_by_fn: dict[str, set] = {}

            def run(only: int | None, prop_only: str | None = None, clean: bool = False) -> int:
                """One security pass with the parameters (all, or only index `only`) of every exported function seeded.
                `clean`: the server-made path of an uploaded file (`param.path`) counts as clean data; only collects what is still reached."""
                an = TaintAnalyzer(root, source)
                an.upload_path_clean = clean
                an.xf = XFile(path, root, source, imports=ex.imports)
                for key, node in ex.fn_nodes.items():
                    params = an._params(node)
                    for i, prm in enumerate(params):
                        if only is not None and i != only:
                            continue
                        _, whole, fields = _bound(an, node, i, prm)
                        if prop_only is not None:  # one field alone: its marker cannot be hidden behind another
                            if prop_only not in fields:
                                continue
                            whole, fields = None, {prop_only: fields[prop_only]}
                        for mode in ("any", "leading"):
                            an.ext_seeds[(node.id, i, mode)] = (whole, fields)
                        props_by_fn.setdefault(key, set()).update(f for f in fields if f not in REQUEST_FIELDS)
                common._TA_CACHE.update(key=(root.id, id(source)), obj=an)
                try:
                    findings = security.analyze(root, source)
                except RecursionError:
                    return 0
                found = 0
                tagged: list = []
                for f in findings:
                    kind = RULE_KINDS.get(f.get("rule"))
                    text = f.get("source") or ""
                    if kind is None or MARK not in text:
                        continue
                    for sb, i, prop in dict.fromkeys(MARK_RE.findall(text)):
                        key = by_sb.get(int(sb))
                        fs = summary.fns.get(key) if key else None
                        if fs is None:
                            continue
                        where = f.get("file") or str(path)
                        sig = (key, int(i), prop, f["rule"], where, f["line"])
                        if clean:
                            clean_sigs.add(sig)
                            continue
                        if sig in seen:
                            continue
                        seen.add(sig)
                        found += 1
                        hit_keys.add(key)
                        chain = f.get("chain") or ""
                        if f.get("file") and f["file"] != str(path):
                            chain = f"{fs.name} -> {Path(f['file']).name}" + (f" ({chain})" if chain else "")
                        flow = SinkFlow(param=int(i), pfield=prop or None, kind=kind, rule=f["rule"], file=where,
                                        line=f["line"], severity=f.get("severity", "medium"),
                                        confidence=float(f.get("confidence", 1.0) or 1.0), sink=str(f.get("sink") or ""),
                                        guard=str(f.get("guard") or ""), reason=str(f.get("reason") or ""),
                                        mode="leading" if kind in LEADING_KINDS else "any", chain=chain,
                                        safe=_pseudo_safe(text))
                        fs.sinks.append(flow)
                        if flow.safe:
                            tagged.append((flow, sig))
                if tagged and not clean:
                    # a sink named by an uploaded file's server-made path may be fed by something else too (the client's file name):
                    # it only counts as "upload path" when it is still reached with that path taken out
                    clean_sigs.clear()
                    run(only, prop_only, True)
                    for flow, sig in tagged:
                        if sig in clean_sigs:
                            flow.safe = ()
                return found

            # A finding names one origin, so a sink fed by two parameters shows only the first: when anything was
            # found, each parameter index is seeded alone to see the ones the first pass hid.
            if run(None):
                # a finding names one origin: another function (e.g. a constructor field) can hide this one, so every function counts
                most = max((len(an0._params(n)) for n in ex.fn_nodes.values()), default=0)
                if most > 1:
                    for k in range(min(most, 4)):
                        run(k)
                props_hit = sorted(set().union(*props_by_fn.values()))[:10]
                for prop in props_hit:
                    run(None, prop)


PROVIDER = Provider()


# --------------------------------------------------------------------------------------
# the file being analyzed
# --------------------------------------------------------------------------------------

class XFile:
    def __init__(self, path: Path, root, src: bytes, imports: dict | None = None, provider: Provider = PROVIDER):
        self.path, self.root, self.src, self.provider = path, root, src, provider
        if imports is None:
            imports = import_bindings(root, src)
        keep: dict[str, bool] = {}
        # only bindings that name a project file matter (packages and built-ins are resolved to None here)
        self.imports = {n: b for n, b in imports.items()
                        if keep.setdefault(b[0], resolve_specifier(path, b[0]) is not None)}
        self._root_key: str | None = None
        self._base: Path | None = None
        self._targets: dict[tuple, tuple | None] = {}
        self._calls: dict[int, list] = {}
        self._types: dict[str, str | None] | None = None
        self._class_fields: dict[int, dict] = {}
        self._inits: dict | None = None
        self._values: dict[tuple, object] = {}
        self._reported: set = set()
        self._ee: dict[int, object] = {}

    # ---- display
    @property
    def root_key(self) -> str:
        if self._root_key is None:
            try:
                from ...globallimit import project_root
                self._base = project_root(self.path)
            except Exception:  # noqa: BLE001
                self._base = self.path.resolve().parent
            self._root_key = str(self._base)
        return self._root_key

    def rel(self, p) -> str:
        self.root_key
        try:
            return Path(p).resolve().relative_to(self._base.resolve()).as_posix()  # type: ignore[union-attr]
        except (ValueError, OSError):
            return Path(p).name

    # ---- module / export lookup
    def _summary(self, from_path: Path, spec: str):
        p = self.provider.resolve(from_path, spec)
        if p is None:
            return None
        bkey = BUDGET_KEY
        if cf.over_budget(bkey, BUDGET_SHARE, BUDGET_FLOOR_S):  # no new file is parsed / summarized now; known ones stay usable
            hit = cf._state.by_root.get(self.root_key, {}).get(str(p))
            fs = hit[1] if hit is not None else None
        else:
            with cf.timed(bkey):
                fs = cf.summary_of(self.provider, p, self.root_key)
        if fs is not None:
            fs.rel = self.rel(p)
        return fs

    def _module_export(self, fs: FileSummary, imported: str, hops: int):
        """(owner summary, export) for `imported` of module `fs`; follows re-exports."""
        mod = fs.module
        exp = None
        if imported == "default":
            exp = mod.default or mod.value
        elif imported in {"module", "*"}:
            exp = mod.value if (imported == "module" and mod.value is not None) else mod
        else:
            exp = mod.members.get(imported)
            if exp is None and mod.value is not None and hops < MAX_REF_HOPS:  # module.exports = {..} / = require('./impl')
                r = self._follow(fs, mod.value, hops)
                if r is not None:
                    m = self._member(r[0], r[1], imported, hops + 1)
                    if m is not None:
                        return m
            if exp is None and mod.default is not None and imported == "default":
                exp = mod.default
            if exp is None:
                for spec in mod.star:
                    if hops >= MAX_REF_HOPS:
                        break
                    sub = self._summary(Path(fs.path), spec)
                    if sub is not None:
                        r = self._module_export(sub, imported, hops + 1)
                        if r is not None:
                            return r
        return self._follow(fs, exp, hops) if exp is not None else None

    def _follow(self, fs: FileSummary, exp: Export, hops: int):
        while exp is not None and exp.kind in {"ref", "call"}:
            if exp.kind == "call":
                r = self._follow(fs, exp.cls, hops + 1) if exp.cls is not None and hops < MAX_REF_HOPS else None
                if r is None or r[1].kind != "fn" or r[1].ret is None:
                    return None
                fs, exp = r[0], r[1].ret
                hops += 1
                continue
            if hops >= MAX_REF_HOPS or exp.ref is None:
                return None
            sub = self._summary(Path(fs.path), exp.ref[0])
            if sub is None:
                return None
            r = self._module_export(sub, exp.ref[1], hops + 1)
            if r is None:
                return None
            fs, exp = r
            hops += 1
        return fs, exp

    def _members_of(self, fs: FileSummary, exp: Export, hops: int):
        """(owner, members dict) of a class / object / instance / module."""
        if exp.kind == "instance":
            cls = exp.cls
            if cls is None:
                return fs, {}
            r = self._follow(fs, cls, hops)
            return (r[0], r[1].members) if r is not None else (fs, {})
        if exp.kind == "module" and exp.value is not None and exp.value.kind in {"object", "instance", "class"}:
            return self._members_of(fs, exp.value, hops)
        return fs, exp.members

    def _member(self, fs: FileSummary, exp: Export, name: str, hops: int):
        if exp.kind in {"ref", "call"}:
            r = self._follow(fs, exp, hops)
            if r is None:
                return None
            fs, exp = r
        owner, members = self._members_of(fs, exp, hops)
        m = members.get(name)
        if m is None and exp.kind == "module":
            for spec in exp.star:
                sub = self._summary(Path(fs.path), spec)
                if sub is not None and hops < MAX_REF_HOPS:
                    r = self._module_export(sub, name, hops + 1)
                    if r is not None:
                        return r
            return None
        if m is None:
            return None
        return self._follow(owner, m, hops)

    def _binding(self, name: str):
        key = ("bind", name)
        if key in self._targets:
            return self._targets[key]
        self._targets[key] = None
        b = self.imports.get(name)
        out = None
        if b is not None:
            fs = self._summary(self.path, b[0])
            if fs is not None:
                out = self._module_export(fs, b[1], 0)
        if out is None and self.over_budget():
            self._targets.pop(key, None)  # skipped for speed, not "not found": ask again when the budget allows
        else:
            self._targets[key] = out
        return out

    # ---- types of locals (`const svc = new OrderService()`, `svc: OrderService`)
    def _local_types(self) -> dict[str, str | None]:
        if self._types is not None:
            return self._types
        types: dict[str, str | None] = {}

        def put(name, tname):
            if not tname:
                return
            if name in types and types[name] != tname:
                types[name] = None  # two different types for one name: ambiguous, never guess
            else:
                types[name] = tname
        for n in iter_nodes(self.root):
            if n.type == "variable_declarator":
                nm = n.child_by_field_name("name")
                if nm is None or nm.type != "identifier":
                    continue
                val = unwrap(n.child_by_field_name("value"))
                ann = n.child_by_field_name("type")
                if val is not None and val.type == "new_expression":
                    c = val.child_by_field_name("constructor")
                    put(node_text(nm, self.src), node_text(c, self.src) if c is not None else None)
                elif ann is not None:
                    put(node_text(nm, self.src), self._type_text(ann))
            elif n.type in {"required_parameter", "optional_parameter"}:
                pat, ann = n.child_by_field_name("pattern"), n.child_by_field_name("type")
                if pat is not None and pat.type == "identifier" and ann is not None:
                    put(node_text(pat, self.src), self._type_text(ann))
        self._types = types
        return types

    def _type_text(self, ann) -> str | None:
        t = re.sub(r"[^\w$.]", "", node_text(ann, self.src))
        return t or None

    def _class_member_types(self, cls) -> dict[str, str]:
        """`this.x` -> type name for a class: constructor parameter properties, typed fields, `this.x = new C()`."""
        if cls.id in self._class_fields:
            return self._class_fields[cls.id]
        out: dict[str, str] = {}
        body = cls.child_by_field_name("body")
        for m in (body.children if body is not None else []):
            if m.type in {"public_field_definition", "field_definition"}:
                nm = m.child_by_field_name("name") or m.child_by_field_name("property")
                ann = m.child_by_field_name("type")
                val = unwrap(m.child_by_field_name("value"))
                if nm is None:
                    continue
                if ann is not None and self._type_text(ann):
                    out[node_text(nm, self.src)] = self._type_text(ann)
                elif val is not None and val.type == "new_expression":
                    c = val.child_by_field_name("constructor")
                    if c is not None:
                        out[node_text(nm, self.src)] = node_text(c, self.src)
            elif m.type == "method_definition":
                mn = m.child_by_field_name("name")
                if mn is None or node_text(mn, self.src) != "constructor":
                    continue
                ptypes = {}
                plist = m.child_by_field_name("parameters")
                for p in (plist.children if plist is not None else []):
                    if p.type not in {"required_parameter", "optional_parameter"}:
                        continue
                    pat, ann = p.child_by_field_name("pattern"), p.child_by_field_name("type")
                    if pat is None or pat.type != "identifier" or ann is None or not self._type_text(ann):
                        continue
                    ptypes[node_text(pat, self.src)] = self._type_text(ann)
                    if any(c.type == "accessibility_modifier" or (not c.is_named and c.type == "readonly") or c.type == "override_modifier"
                           for c in p.children):
                        out[node_text(pat, self.src)] = self._type_text(ann)  # NestJS: constructor(private svc: OrderService)
                for a in iter_nodes(m.child_by_field_name("body")) if m.child_by_field_name("body") is not None else []:
                    if a.type != "assignment_expression":
                        continue
                    lf, rt = a.child_by_field_name("left"), unwrap(a.child_by_field_name("right"))
                    if lf is None or rt is None or lf.type != "member_expression" or node_text(lf.child_by_field_name("object"), self.src) != "this":
                        continue
                    field = node_text(lf.child_by_field_name("property"), self.src)
                    if rt.type == "new_expression" and rt.child_by_field_name("constructor") is not None:
                        out[field] = node_text(rt.child_by_field_name("constructor"), self.src)
                    elif rt.type == "identifier" and node_text(rt, self.src) in ptypes:
                        out[field] = ptypes[node_text(rt, self.src)]
        self._class_fields[cls.id] = out
        return out

    def _type_target(self, tname: str):
        """(owner, class export) for a type / constructor name that is imported; None otherwise. An interface stands for
        the one class that implements it in the project."""
        parts = tname.split(".")
        t = self._binding(parts[0])
        if t is None:
            return None
        fs, exp = t
        for seg in parts[1:]:
            r = self._member(fs, exp, seg, 0)
            if r is None:
                return None
            fs, exp = r
        if exp.kind == "interface":
            return self._implementation(fs, exp.name)
        return (fs, exp) if exp.kind in {"class", "instance", "object", "module"} else None

    def _implementation(self, fs: FileSummary, iname: str):
        impls = _implementers(Path(fs.path), iname)
        if len(impls) != 1:
            return None  # none or ambiguous: never guess
        path, cname = impls[0]
        sub = cf.summary_of(self.provider, path, self.root_key)
        if sub is None:
            return None
        sub.rel = self.rel(path)
        exp = sub.module.members.get(cname)
        if exp is None and sub.module.default is not None and sub.module.default.name == cname:
            exp = sub.module.default
        if exp is None or exp.kind != "class":
            return None
        return sub, exp

    # ---- values of expressions that name a project function / object / instance
    def _local_inits(self) -> dict[str, object]:
        """name -> initializer of a `const x = <expr>` (names declared twice are dropped: never guess)."""
        if self._inits is not None:
            return self._inits
        out: dict = {}
        dup: set = set()
        for n in iter_nodes(self.root):
            if n.type != "variable_declarator":
                continue
            nm, val = n.child_by_field_name("name"), unwrap(n.child_by_field_name("value"))
            if nm is None or nm.type != "identifier" or val is None:
                continue
            name = node_text(nm, self.src)
            if name in out:
                dup.add(name)
            out[name] = val
        for d in dup:
            out.pop(d, None)
        self._inits = out
        return out

    def _expr_export(self, expr, depth: int = 0):
        """(owner, export) of what an expression evaluates to, when it is something a project file exports: an imported
        name, a member of one, `new Imported()`, a call to an imported factory, a typed / initialised local, this.field."""
        e = unwrap(expr)
        if e is None or depth > 6:
            return None
        if depth == 0:
            hit = self._ee.get(e.id, _NOHIT)
            if hit is not _NOHIT:
                return hit
            r = self._expr_export_inner(e, 0)
            if r is not None or not self.over_budget():
                self._ee[e.id] = r
            return r
        return self._expr_export_inner(e, depth)

    def _expr_export_inner(self, e, depth: int):
        t = e.type
        if t == "identifier":
            nm = node_text(e, self.src)
            r = self._binding(nm)
            if r is not None:
                return r
            init = self._local_inits().get(nm)
            if init is not None and init.id != e.id and init.type in {"new_expression", "call_expression", "identifier", "member_expression"}:
                r = self._expr_export(init, depth + 1)
                if r is not None:
                    return r
            tn = self._local_types().get(nm)
            return self._type_target(tn) if tn else None
        if t == "new_expression":
            c = e.child_by_field_name("constructor")
            r = self._type_target(node_text(c, self.src)) if c is not None and c.type in {"identifier", "member_expression"} else None
            if r is not None and r[1].kind == "class":
                return r[0], Export("instance", cls=r[1])
            return r
        if t == "call_expression":
            f = e.child_by_field_name("function")
            r = self._expr_export(f, depth + 1) if f is not None else None
            if r is not None and r[1].kind == "fn" and r[1].ret is not None:
                return r[0], r[1].ret
            return None
        if t == "member_expression":
            o, prop = unwrap(e.child_by_field_name("object")), e.child_by_field_name("property")
            if o is None or prop is None:
                return None
            pname = node_text(prop, self.src)
            if o.type == "this":
                cls = enclosing(e, {"class_declaration", "class", "abstract_class_declaration"})
                tn = self._class_member_types(cls).get(pname) if cls is not None else None
                return self._type_target(tn) if tn else None
            base = self._expr_export(o, depth + 1)
            return self._member(base[0], base[1], pname, 0) if base is not None else None
        return None

    # ---- call targets
    def _root_name(self, call) -> str | None:
        fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
        while fn is not None and fn.type in {"member_expression", "call_expression", "await_expression", "parenthesized_expression",
                                              "non_null_expression", "subscript_expression"}:
            nxt = fn.child_by_field_name("object") or fn.child_by_field_name("function")
            if nxt is None:
                nxt = next((c for c in fn.children if c.is_named), None)
            fn = nxt
        if fn is None:
            return None
        return node_text(fn, self.src) if fn.type in {"identifier", "this"} else ("new" if fn.type == "new_expression" else None)

    def ref_fn(self, expr):
        """(summary, FnSummary) of a function value that is not being called here (a handler passed by reference)."""
        r = self._expr_export(expr)
        if r is None or r[1].kind != "fn" or not r[1].fn:
            return None
        fsum = r[0].fns.get(r[1].fn)
        return (r[0], fsum) if fsum is not None else None

    def fn_targets(self, call) -> list[tuple[FileSummary, FnSummary]]:
        hit = self._calls.get(call.id)
        if hit is not None:
            return hit
        out: list = []
        root = self._root_name(call)
        if root is None or (root not in self.imports and root not in {"this", "new"} and root not in self._local_types()
                            and root not in self._local_inits()):
            self._calls[call.id] = out
            return out
        if self.over_budget():
            return out  # unresolved for now (single-file reading); not remembered, so it can still resolve when the budget allows
        self._calls[call.id] = []
        with cf.timed(self.bkey):
            return self._fn_targets(call, out)

    @property
    def bkey(self) -> str:
        return BUDGET_KEY

    def over_budget(self) -> bool:
        return cf.over_budget(self.bkey, BUDGET_SHARE, BUDGET_FLOOR_S)

    def _fn_targets(self, call, out: list) -> list:
        fn = call.child_by_field_name("function") or call.child_by_field_name("constructor")
        target = None
        try:
            if fn is not None and call.type == "new_expression":
                t = self._expr_export(fn)
                if t is not None and t[1].kind == "class" and t[1].ctor:
                    target = (t[0], t[1].ctor)
            elif fn is not None:
                t = self._expr_export(fn)
                if t is not None and t[1].kind == "fn" and t[1].fn:
                    target = (t[0], t[1].fn)
        except RecursionError:
            target = None
        if target is not None:
            fsum = target[0].fns.get(target[1])
            if fsum is not None:
                out.append((target[0], fsum))
        if out or not self.over_budget():
            self._calls[call.id] = out
        else:
            self._calls.pop(call.id, None)  # skipped for speed: resolve again when the budget allows
        return out

    def sqlish(self, expr) -> bool:
        """The expression is (a variable holding) a call to a project function that builds SQL text."""
        e = unwrap(expr)
        if e is not None and e.type == "identifier":
            init = self._local_inits().get(node_text(e, self.src))
            e = unwrap(init) if init is not None else None
        if e is None or e.type != "call_expression":
            return False
        return any(f.sqlish for _, f in self.fn_targets(e))

    def htmlish(self, expr) -> bool:
        """The expression is (a variable holding) a call to a project function that builds HTML markup."""
        e = unwrap(expr)
        if e is not None and e.type == "identifier":
            init = self._local_inits().get(node_text(e, self.src))
            e = unwrap(init) if init is not None else None
        if e is None or e.type != "call_expression":
            return False
        return any(f.htmlish for _, f in self.fn_targets(e))

    def strict_guard_params(self, call) -> list[int]:
        """Argument positions a project function validates structurally (see `_fn_guards`)."""
        try:
            return sorted({i for _, f in self.fn_targets(call) for i in f.strict_guards})
        except Exception:
            return []

    def guard_call(self, call, patterns=None) -> bool:
        """The call goes to a project function that validates one of its parameters (see `_fn_guards`). Without `patterns`:
        any guard (a candidate). With the active sink's `patterns`: a structural guard, or a check of the kind this sink
        accepts (a hostname test guards a fetch, not an SQL string)."""
        try:
            if patterns is None:
                return any(f.guards for _, f in self.fn_targets(call))
            return any(f.strict_guards or (f.guards and any(p.search(f.guard_text) for p in patterns)) for _, f in self.fn_targets(call))
        except Exception:
            return False

    def resolves(self, call) -> bool:
        return bool(self.fn_targets(call))

    # ---- values of calls (return flows)
    def _arg_values(self, an: TaintAnalyzer, call, taint, aliases, mode):
        vals = []
        for a in call_args(call):
            if a.type == "spread_element":
                vals.append((None, {}, False))
                continue
            w, f = an._value(a, taint, aliases, mode)
            ua = unwrap(a)
            alias = ua is not None and ua.type == "identifier" and node_text(ua, self.src) in aliases
            if alias:
                f = {**{fld: f"HTTP request data '{node_text(ua, self.src)}.{fld}'" for fld in REQ_FIELDS}, **f}
            vals.append((w, f, alias))
        return vals

    @staticmethod
    def _from_carrier(c: Carrier, vals, fsum: FnSummary, fs: FileSummary, name: str):
        tail = f" -> returned by {name}() ({fs.rel}:{fsum.line})"
        if c.param is None:
            o = c.origin
            return add_safe_kinds(o + tail, c.safe) if c.safe else (o + tail if o else None)
        if c.param >= len(vals):
            return None
        w, f, alias = vals[c.param]
        o = (f.get(c.pfield) or _nested_field(f, c.pfield) or (w if not alias else None)) if c.pfield else w
        if not o:
            return None
        o = o + tail
        return add_safe_kinds(o, c.safe) if c.safe else o

    def call_value(self, an: TaintAnalyzer, call, taint, aliases, mode):
        targets = self.fn_targets(call)
        if not targets:
            return None
        name = callee(call, self.src)[1] or "constructor"
        vals = self._arg_values(an, call, taint, aliases, mode)
        passes = any(w or any(f.values()) for w, f, _ in vals)
        whole, fields = None, {}
        for fs, fsum in targets:
            if fsum.unknown:
                return None
            if not passes and not fsum.readsrequest:
                continue  # nothing tainted goes in and the callee has no request source of its own: nothing to learn
            fsum.ensure()
            if fsum.unknown:
                return None
            rf = fsum.returns
            if rf.empty():
                continue
            lead = mode == "leading"
            for c in (rf.lead_whole if lead else rf.whole):
                o = self._from_carrier(c, _fold_rest(vals, fsum), fsum, fs, name)
                if o:
                    whole = whole or o
                    break
            for k, cs in (rf.lead_fields if lead else rf.fields).items():
                for c in cs:
                    o = self._from_carrier(c, _fold_rest(vals, fsum), fsum, fs, name)
                    if o:
                        fields.setdefault(k, o)
                        break
        return whole, fields  # a resolved callee that returns nothing tainted: the value is clean, not unknown

    # ---- sink flows
    def sink_findings(self, ctx, call) -> list[dict]:
        targets = self.fn_targets(call)
        if not targets or self.over_budget():
            return []
        with cf.timed(self.bkey):
            return self._sink_findings(ctx, call, targets)

    def _sink_findings(self, ctx, call, targets) -> list[dict]:
        an = ctx.taint
        scope = an.scope_of(call)
        if scope is None:
            return []
        aliases = an.request_aliases(scope)
        taint = an.tainted(scope, "any")
        vals = self._arg_values(an, call, taint, aliases, "any")
        if not any(w or any(f.values()) for w, f, _ in vals):
            return []
        from . import security
        out: list[dict] = []
        args = call_args(call)
        for fs, fsum in targets:
            if not cf.ensure_sinks(self.provider, fs, Path(fs.path)):
                continue
            tvals = _fold_rest(vals, fsum)
            for flow in fsum.sinks:
                if flow.param >= len(tvals) or flow.param >= len(args):
                    continue
                w, f, alias = tvals[flow.param]
                arg = args[flow.param]
                if flow.param == getattr(fsum, "rest", None):  # the first argument of the rest list that carries something
                    arg = next((a for a, v in zip(args[flow.param:], vals[flow.param:]) if v[0] or any(v[1].values())), arg)
                if flow.pfield:
                    cand = f.get(flow.pfield) or _nested_field(f, flow.pfield) or (w if not alias else None)
                else:
                    cand = w
                if not cand:
                    continue
                if flow.safe and common.UPLOAD_ORIGIN_RE.search(cand):
                    continue  # the callee only uses the server-made path of an uploaded file, and that is what the caller passes
                sig = (call.id, flow.file, flow.line, flow.rule)
                if sig in self._reported:
                    continue
                saved = (an.sink_kind, ACTIVE_SINK["kind"])
                an.sink_kind = ACTIVE_SINK["kind"] = flow.kind
                try:
                    if flow.pfield:  # one field of an object / request argument: its own origin, judged for this kind
                        origin = an.kind_filter(cand)
                    elif flow.mode == "leading":
                        guarded = an.guarded_names(scope, security.URL_GUARDS, at=call)
                        lead = an.tainted_excluding(scope, "leading", guarded)
                        origin = an.leading_taint(arg, lead, aliases)
                    else:
                        origin = an.taint_at(call, arg)
                finally:
                    an.sink_kind, ACTIVE_SINK["kind"] = saved
                if not origin:
                    continue
                self._reported.add(sig)
                where = f"{self.rel(self.path)}:{line_of(call)}"
                chain = f" (through {flow.chain})" if flow.chain else ""
                shown = SAFE_RE.sub('', origin)
                if flow.safe and MARK in shown:  # still a probe of a parameter: keep the note for the next caller up
                    shown = common.add_safe_kinds(shown, flow.safe)
                fd = common.make_finding(flow.rule, flow.line, severity=flow.severity, confidence=flow.confidence,
                                         source=f"{shown} via {where}", guard=flow.guard,
                                         sink=f"{flow.sink} in {fs.rel if flow.file == fs.path else self.rel(flow.file)}{chain}",
                                         reason=flow.reason)
                fd["module"] = "nodejs-security"
                fd["file"] = flow.file
                fd["chain"] = flow.chain
                fd["xfile"] = True
                out.append(fd)
        return out


    def prepare(self, an: TaintAnalyzer) -> None:
        """Middleware that stores request data on the request / response / context (`req.returnTo = req.query.next`,
        `ctx.state.filter = picked`) feeds the inline handlers registered after it on the same router."""
        seeds: dict[int, dict] = {}
        by_recv: dict[str, dict] = {}
        verbs = common.HTTP_VERBS
        calls = [n for n in iter_nodes(self.root) if n.type == "call_expression"]
        for n in calls:
            recv, name = callee(n, self.src)
            if not recv or name not in verbs:
                continue
            args = call_args(n)
            handler = unwrap(args[-1]) if args else None
            mws = args[:-1] if name != "use" else args
            writes: dict[str, tuple] = {}
            for a in mws:
                u = unwrap(a)
                if u is None or u.type not in {"identifier", "member_expression", "call_expression", "arrow_function", "function_expression", "function"}:
                    continue
                target = self.ref_fn(u) if u.type != "call_expression" else None
                if target is None and u.type != "call_expression":  # a middleware written in this file (inline or named)
                    local = [u] if u.type in common.FUNCTION_LIKE else (an.functions.get(node_text(u, self.src), [])
                                                                       if u.type == "identifier" else [])
                    for fn_node in local[:1] if len(local) == 1 else []:
                        for k, v in self._local_writes(an, fn_node).items():
                            writes[k] = (v, None, fn_node)
                if target is None:
                    r = self._expr_export(u)
                    if r is not None and r[1].kind == "fn" and r[1].fn and r[0].fns.get(r[1].fn) is not None:
                        target = (r[0], r[0].fns[r[1].fn])
                if target is not None:
                    target[1].ensure()
                    for k, v in target[1].writes.items():
                        writes[k] = (v, target[0], target[1])
            if name == "use":
                by_recv.setdefault(recv, {}).update(writes)
                continue
            if handler is None or handler.type not in {"arrow_function", "function_expression", "function"}:
                continue
            allw = {**by_recv.get(recv, {}), **writes}
            if not allw:
                continue
            hp = an._params(handler)
            for k, (origin, fs, fsum) in allw.items():
                i, _, rest = k.partition(":")
                if int(i) < len(hp) and hp[int(i)].type == "identifier":
                    where = f"{fsum.name}() ({fs.rel}:{fsum.line})" if fs is not None else f"a middleware (line {line_of(fsum)})"
                    seeds.setdefault(handler.id, {})[f"{node_text(hp[int(i)], self.src)}.{rest}"] =                         f"{SAFE_RE.sub('', origin)} -> stored by {where if fs is None else 'middleware ' + where}"
        an.ext_scope_taint = seeds

    def _local_writes(self, an: TaintAnalyzer, fn) -> dict:
        """Request data a same-file middleware stores on its request / response parameter (same rule as the cross-file summary)."""
        out: dict[str, str] = {}
        params = an._params(fn)
        pnames = [node_text(x, self.src) for x in params[:3] if x.type == "identifier"]
        if not pnames:
            return out
        for k, v in list(an.tainted(fn, "any").items()):
            root_name, _, rest = k.partition(".")
            if v and rest and root_name in pnames and MARK not in v and len(out) < 12                     and rest.split(".")[0] not in {"query", "body", "params", "headers", "cookies"}:
                out[f"{pnames.index(root_name)}:{rest}"] = v
        return out

    def handler_findings(self, ctx, call) -> list[dict]:
        """`router.get('/x', ctrl.show)`: a project function passed by reference as a route handler. Its first parameter is
        the request, so every sink its summary reaches from a request field is reported at the sink line."""
        recv, name = callee(call, self.src)
        if name not in common.HTTP_VERBS or not recv:
            return []
        args = call_args(call)
        if len(args) < 2 or unwrap(args[0]).type not in {"string", "template_string", "regex"}:
            return []
        cands = []
        for a in args[1:]:
            u = unwrap(a)
            if u is None:
                continue
            if u.type in {"identifier", "member_expression"}:
                cands.append(u)
            elif u.type == "call_expression":  # asyncHandler(ctrl.show)
                cands += [x for x in (unwrap(y) for y in call_args(u)) if x is not None and x.type in {"identifier", "member_expression"}]
            elif u.type == "array":
                cands += [x for x in u.named_children if x.type in {"identifier", "member_expression"}]
        out: list[dict] = []
        for c in cands:
            r = self.ref_fn(c)
            if r is None:
                continue
            fs, fsum = r
            if not cf.ensure_sinks(self.provider, fs, Path(fs.path)):
                continue
            pname = fsum.params[0] if fsum.params else "req"
            for flow in fsum.sinks:
                if flow.param != 0 or flow.pfield not in REQUEST_FIELDS:
                    continue
                sig = ("handler", flow.file, flow.line, flow.rule)
                if sig in self._reported:
                    continue
                self._reported.add(sig)
                fd = common.make_finding(flow.rule, flow.line, severity=flow.severity, confidence=flow.confidence,
                                         source=f"HTTP request data '{pname}.{flow.pfield}' via {self.rel(self.path)}:{line_of(call)} (handler registered here)",
                                         guard=flow.guard, sink=f"{flow.sink} in {self.rel(flow.file)}", reason=flow.reason)
                fd["module"] = "nodejs-security"
                fd["file"] = flow.file
                fd["chain"] = flow.chain
                fd["xfile"] = True
                out.append(fd)
        return out


def attach(path: Path, root, source: bytes) -> None:
    """Give the analyzer of this file a cross-file resolver when the file imports anything from the project."""
    try:
        text = source if len(source) < 2_000_000 else b""
        if b"require" not in text and b"import" not in text:
            return
        xf = XFile(path, root, source)
        if not xf.imports:
            return
        an = common.analyzer_for(root, source)
        an.xf = xf
        xf.prepare(an)
    except Exception:  # noqa: BLE001  (never break the scan)
        return


def rule_xfile(node, ctx, out) -> None:
    xf = ctx.taint.xf
    if xf is None or node.type not in {"call_expression", "new_expression"}:
        return
    try:
        out.extend(xf.sink_findings(ctx, node))
        out.extend(xf.handler_findings(ctx, node))
    except RecursionError:
        return
    except Exception:  # noqa: BLE001
        return
