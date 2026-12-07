"""Language-neutral reference resolution over the stored symbols. Conf: r exact, h unique-name heuristic, a ambiguous, x external."""
from __future__ import annotations

import os
import re
from pathlib import Path

from .adapters import REGISTRY
from .extract import TYPE_KINDS

CALLABLE = {"fn", "method", "class", "iface", "struct", "trait", "enum", "record"}
STOP = {"add", "get", "set", "remove", "map", "select", "where", "tostring", "tolist", "count", "first", "any", "all", "from", "of",
        "create", "update", "delete", "find", "save", "run", "init", "start", "stop", "close", "open", "send", "then", "catch", "log",
        "push", "pop", "join", "split", "keys", "values", "has", "put", "post", "use", "next", "done", "emit", "on", "off", "off",
        "dispose", "execute", "equals", "parse", "validate", "build", "load", "read", "write", "clear", "reset", "toarray", "contains"}
SELF = {"this", "self", "base", "$this", "super", "parent", "static"}
UP = {"base", "super", "parent"}   # receivers that start the member search in the base classes


def _last(recv: str | None):
    """`this.svc` / `$this->svc` / `_svc` / `Foo` -> ('svc'|'Foo'); None when the receiver is not a plain name path."""
    m = re.match(r"^\(?new\s+([\w.]+)", recv or "")
    if m:   # `new Foo(...).bar()`: the receiver's type is Foo
        return m.group(1).split(".")[-1]
    if not recv or "(" in recv or "[" in recv or " " in recv.strip():
        return None
    parts = [p for p in re.split(r"[.>:\-?!]+", recv.replace("?.", ".")) if p]
    return parts[-1].lstrip("$") if parts else None


class Resolver:
    def __init__(self, db, root: Path):
        self.db, self.root = db, root
        self._named, self._get, self._imports, self._fid, self._typed, self._files = {}, {}, {}, {}, {}, {}

    # --- cached lookups -----------------------------------------------------------------------------------------
    def named(self, name, fid=None):
        """Symbols called `name`; with fid: only those in the same language family as that file (a PHP call never lands in JS)."""
        if name not in self._named:
            self._named[name] = self.db.execute("SELECT s.id,s.file_id,s.kind,s.parent,s.name,f.lang FROM symbols s JOIN files f ON f.id=s.file_id WHERE s.name=? AND s.kind NOT IN ('route','test')", (name,)).fetchall()
        rows = self._named[name]
        if fid is None:
            return rows
        fam = self._family(fid)
        return [r for r in rows if self._fam(r[5]) == fam]

    @staticmethod
    def _fam(lang):
        return "js" if lang in ("javascript", "typescript", "tsx") else lang

    def _family(self, fid):
        f = self.file(fid)
        return self._fam(f[2]) if f else None

    def get(self, sid):
        if sid not in self._get:
            self._get[sid] = self.db.execute("SELECT id,file_id,kind,parent,name FROM symbols WHERE id=?", (sid,)).fetchone()
        return self._get[sid]

    def file(self, fid):
        if fid not in self._files:
            self._files[fid] = self.db.execute("SELECT id,path,lang FROM files WHERE id=?", (fid,)).fetchone()
        return self._files[fid]

    def imports(self, fid):
        if fid not in self._imports:
            f = self.file(fid)
            ad = REGISTRY.get(f[2]) if f else None
            out = {}
            for spec, imported, local in self.db.execute("SELECT a.name,b.name,c.name FROM imports i JOIN names a ON a.id=i.spec_id LEFT JOIN names b ON b.id=i.imported_id LEFT JOIN names c ON c.id=i.local_id WHERE i.file_id=?", (fid,)):
                nm = local or imported
                if not nm and ad is not None and ad.resolver is None:
                    nm = re.split(r"[./\\:]+", spec)[-1]
                if nm:
                    out[nm] = (spec, imported)
            self._imports[fid] = out
        return self._imports[fid]

    def target_file(self, fid, spec):
        f = self.file(fid)
        ad = REGISTRY.get(f[2]) if f else None
        p = None
        if ad is not None and ad.resolver is not None:
            try:
                p = ad.resolver(self.root / f[1], spec, self.root)
            except Exception:
                p = None
        if p is None:
            return None
        try:
            rel = os.path.relpath(str(p), str(self.root)).replace("\\", "/")
        except ValueError:
            return None
        if rel not in self._fid:
            r = self.db.execute("SELECT id FROM files WHERE path=?", (rel,)).fetchone()
            self._fid[rel] = r[0] if r else None
        return self._fid[rel]

    def typed(self, fid, name):
        k = (fid, name)
        if k not in self._typed:
            self._typed[k] = self.db.execute("SELECT t.scope,y.name FROM typed t JOIN names y ON y.id=t.type_id WHERE t.file_id=? AND t.name_id=(SELECT id FROM names WHERE name=?)", (fid, name)).fetchall()
        return self._typed[k]

    def chain(self, sid):
        out = []
        while sid is not None and len(out) < 12:
            out.append(sid)
            r = self.get(sid)
            sid = r[3] if r else None
        return out

    def type_of(self, sid):
        for s in self.chain(sid):
            r = self.get(s)
            if r and r[2] in TYPE_KINDS:
                return s
        return None

    def bases(self, cls):
        out = []
        for (nm,) in self.db.execute("SELECT n.name FROM refs r JOIN names n ON n.id=r.name_id WHERE r.src=? AND r.kind='extends'", (cls,)):
            c = [s for s in self.named(nm, self.get(cls)[1]) if s[2] in TYPE_KINDS]
            out += [s[0] for s in c]
        return out

    def member(self, cls, name, depth=0, seen=None):
        seen = seen or set()
        if cls in seen or depth > 6:
            return None
        seen.add(cls)
        r = self.db.execute("SELECT id FROM symbols WHERE parent=? AND name=? AND kind IN ('method','fn') LIMIT 1", (cls, name)).fetchone()
        if r:
            return r[0]
        for b in self.bases(cls):
            m = self.member(b, name, depth + 1, seen)
            if m:
                return m
        return None

    def adapter_of(self, fid):
        f = self.file(fid)
        return REGISTRY[f[2]]

    def reexp(self, fid):
        return self.db.execute("SELECT a.name,b.name,c.name FROM reexp e JOIN names a ON a.id=e.name_id LEFT JOIN names b ON b.id=e.spec_id LEFT JOIN names c ON c.id=e.imported_id WHERE e.file_id=?", (fid,)).fetchall()

    def export_of(self, fid, name, depth=0, seen=None):
        """Symbol that file `fid` exports as `name` ('default' = the default export): its own definition, `export default x`,
        or through barrel re-exports (`export * from`, `export {a as b} from`), followed up to 6 files deep."""
        seen = seen if seen is not None else set()
        if (fid, name) in seen or depth > 6:
            return None
        seen.add((fid, name))
        rx = self.reexp(fid)
        if name == "default":
            for n, spec, imp in rx:
                if n == "default" and spec is None and imp:
                    d = self.in_file(fid, imp)
                    if d:
                        return d
        else:
            d = self.in_file(fid, name)
            if d:
                return d
        for n, spec, imp in rx:
            if spec is None or not (n == name or (n == "*" and name != "default")):
                continue
            tf = self.target_file(fid, spec)
            if tf is not None:
                d = self.export_of(tf, (imp or name) if n == name else name, depth + 1, seen)
                if d:
                    return d
        return None

    def implementors(self, tid, depth=0):
        """Classes that extend/implement type `tid` (direct and indirect), lazily."""
        seen = set()
        for (c,) in self.db.execute("SELECT DISTINCT src FROM refs WHERE kind='extends' AND dst=?", (tid,)).fetchall():
            if c in seen:
                continue
            seen.add(c)
            yield c
            if depth < 4:
                yield from self.implementors(c, depth + 1)

    def impl_methods(self, mid, cap=None):
        """Methods that implement/override method `mid` in classes below its type; stops after `cap` when given."""
        r = self.get(mid)
        if not r or r[3] is None:
            return []
        out = []
        for c in self.implementors(r[3]):
            m = self.db.execute("SELECT id FROM symbols WHERE parent=? AND name=? AND kind IN ('method','fn') LIMIT 1", (c, r[4])).fetchone()
            if m:
                out.append(m[0])
                if cap and len(out) >= cap:
                    break
        return out

    def in_file(self, fid, name):
        r = self.db.execute("SELECT id FROM symbols WHERE file_id=? AND name=? AND kind NOT IN ('route','test') ORDER BY parent IS NOT NULL LIMIT 1", (fid, name)).fetchone()
        return r[0] if r else None

    def pick_type(self, name, fid):
        c = [s for s in self.named(name, fid) if s[2] in TYPE_KINDS]
        if not c:
            return None
        same = [s for s in c if s[1] == fid]
        if same:
            return same[0][0]
        top = [s for s in c if s[3] is None]
        if top and len(top) < len(c):   # a type nested in another file's class needs `Outer.Name` there: a bare name is a top-level one
            c = top
        b = self.imports(fid).get(name)
        if b:
            tf = self.target_file(fid, b[0])
            if tf is not None:
                d = self.export_of(tf, b[1] or "default") if b[1] is None else self.export_of(tf, b[1])
                if d is None and b[1] is None:
                    d = self.export_of(tf, name)
                if d is not None and any(s[0] == d for s in c):
                    return d
            m = [s for s in c if s[1] == tf]
            if m:
                return m[0][0]
        return c[0][0] if len(c) == 1 else c[0][0] if len({s[1] for s in c}) == 1 else None

    def ret_of(self, fid, src, cls, spec):
        """'helper' / 'helper#i' -> the (element) return type recorded for helper, found as a member of the caller's class,
        a function of the same file, or a member of a `using static` class; None when unknown."""
        fn, _, idx = spec.partition("#")
        m = self.member(cls, fn) if cls else None
        if m is None:
            loc = [s for s in self.named(fn, fid) if s[1] == fid and s[2] in ("fn", "method")]
            m = loc[0][0] if len(loc) == 1 else None
        if m is None:
            m = self.static_member(fid, fn)
        if m is None:
            return None
        r = self.db.execute("SELECT y.name FROM typed t JOIN names n ON n.id=t.name_id JOIN names y ON y.id=t.type_id WHERE t.scope=? AND n.name=?",
                            (m, f"@ret#{idx}" if idx else "@ret")).fetchone()
        if not r or r[0] in ("object", "dynamic", "void") or re.match(r"^T([A-Z]\w*)?$", r[0]):
            return None     # says nothing about the value (or a generic parameter)
        return r[0]

    def ext_for(self, fid, name, types):
        """The one extension method `name` (C# `static R name(this T x, ...)`, same language family) whose `this` type is one of
        `types` (type names, most specific first); None when there is none or more than one."""
        k = ("ext", name)
        if k not in self._named:
            rows = self.db.execute("SELECT s.id,s.sig,f.lang FROM symbols s JOIN files f ON f.id=s.file_id WHERE s.name=? AND s.kind='method' AND s.sig LIKE '%(this %'", (name,)).fetchall()
            out = []
            for sid, sig, lang in rows:
                m = re.search(r"\(\s*this\s+([^\s,)]+(?:<[^>]*>)?\??)", sig or "")
                if m:
                    out.append((sid, re.split(r"[.]", re.sub(r"<.*|\?|\[\]", "", m.group(1)))[-1], lang))
            self._named[k] = out
        fam = self._family(fid)
        cands = [(sid, t) for sid, t, lang in self._named[k] if self._fam(lang) == fam]
        for t in types:
            hit = {sid for sid, tt in cands if tt == t}
            if hit:
                return hit.pop() if len(hit) == 1 else None
        return None

    def type_names(self, tc):
        """A project type and the names of its bases / interfaces (nearest first)."""
        out, seen, todo = [], set(), [tc]
        while todo and len(out) < 12:
            t = todo.pop(0)
            if t in seen:
                continue
            seen.add(t)
            r = self.get(t)
            if r:
                out.append(r[4])
            todo += self.bases(t)
        return out

    def member_or_ext(self, fid, tc, name):
        return self.member(tc, name) or self.ext_for(fid, name, self.type_names(tc))

    def static_member(self, fid, name):
        """The one member called `name` among the project types this file imports by name (C# `using static`)."""
        hits = set()
        for nm in self.imports(fid):
            t = self.pick_type(nm, fid) if nm[:1].isupper() else None
            m = self.member(t, name) if t else None
            if m:
                hits.add(m)
        return hits.pop() if len(hits) == 1 else None

    # --- the resolution ------------------------------------------------------------------------------------------
    def resolve(self, fid, src, kind, name, recv):
        """-> (dst_id | None, conf)"""
        cands = self.named(name, fid)
        if kind in ("extends", "inject"):
            t = self.pick_type(name, fid)
            return (t, "r") if t else (None, "a" if [s for s in cands if s[2] in TYPE_KINDS] else "x")
        imp = self.imports(fid)
        cls = self.type_of(src) if src is not None else None
        mc = re.match(r"^(\w+)\(\)$", recv or "")
        if mc:      # helper(...).name(): the helper's return type
            ty = self.ret_of(fid, src, cls, mc.group(1))
            tc = self.pick_type(ty, fid) if ty else None
            if tc:
                m = self.member_or_ext(fid, tc, name)
                return (m, "r") if m else (None, "x")
        r = _last(recv)
        if recv is None or (r in SELF if r else False):
            if cls:
                if r in UP:
                    m = next((m for m in (self.member(b, name) for b in self.bases(cls)) if m), None)
                else:
                    m = self.member(cls, name)
                if m:
                    return m, "r"
                if recv is not None:
                    return None, "x"   # this./base. member that is not in project code (framework base class)
            if recv is None:
                loc = [s for s in cands if s[1] == fid and s[2] in ("fn", "method")]
                if len(loc) == 1:
                    return loc[0][0], "r"
                b = imp.get(name)
                if b:
                    tf = self.target_file(fid, b[0])
                    if tf is None and self.adapter_of(fid).resolver is not None:
                        return None, "e"      # imported from a package outside the project
                    if tf is not None:
                        d = self.export_of(tf, "default") if b[1] is None else self.export_of(tf, b[1])
                        if d is None and b[1] is None:
                            d = self.export_of(tf, name)
                        if d is None and (b[1] in (None, "default")):
                            tops = self.db.execute("SELECT id FROM symbols WHERE file_id=? AND parent IS NULL AND kind IN ('fn','class')", (tf,)).fetchall()
                            d = tops[0][0] if len(tops) == 1 else None
                        if d:
                            return d, "r"
                s = self.static_member(fid, name)
                if s:
                    return s, "r"
                t = self.pick_type(name, fid)   # `new Foo()` / Foo(): the class itself
                if t:
                    return t, "r"
        elif r:
            for scope, ty in self.typed(fid, r):
                if ty.startswith("()"):
                    if not (scope is None or scope in self.chain(src) or (cls is not None and scope == cls)):
                        continue
                    ty = self.ret_of(fid, src, cls, ty[2:])
                    if not ty:
                        continue
                if scope is None or scope in self.chain(src) or (cls is not None and scope == cls):
                    tc = self.pick_type(ty, fid)
                    if tc:
                        m = self.member_or_ext(fid, tc, name)
                        return (m, "r") if m else (None, "x")
                    allc = [t[0] for t in self.named(ty, fid) if t[2] in TYPE_KINDS]
                    if not allc:
                        m = self.ext_for(fid, name, [ty])     # a library type with a project extension method (DateTime.AsUtc())
                        return (m, "r") if m else (None, "e")   # typed, and the type is not project code
                    ms = {self.member(t, name) for t in allc} - {None}
                    return (ms.pop(), "h") if len(ms) == 1 else (None, "a" if ms else "x")
            b = imp.get(r)
            if b:
                tf = self.target_file(fid, b[0])
                if tf is None and self.adapter_of(fid).resolver is not None:
                    return None, "e"
                if tf is not None:
                    if b[1] is None:    # `import * as ns` or a default import
                        d = self.export_of(tf, name)
                        dc = self.export_of(tf, "default")
                        if not d and dc and self.get(dc)[2] in TYPE_KINDS:
                            d = self.member(dc, name)
                    else:               # named import of a class/object: its member
                        ex = self.export_of(tf, b[1])
                        d = self.member(ex, name) if ex and self.get(ex)[2] in TYPE_KINDS else None
                    d = d or self.in_file(tf, name)
                    if d:
                        return d, "r"
            tc = self.pick_type(r, fid)     # static call Foo.Bar()
            if tc is None and r[:1].isupper() and not self.named(r) and self.adapter_of(fid).capitalized_types:
                return None, "e"            # `Path.Combine(...)`: a library type, nothing in the project is called Path
            if tc:   # (the receiver may also be `new Foo(...)`, stored as Foo: an extension method on Foo counts)
                m = self.member_or_ext(fid, tc, name)
                return (m, "r") if m else (None, "x")   # a project class without that member: inherited from a library
        callable_ = [s for s in cands if s[2] in ("fn", "method", "class")]
        if not callable_:
            return None, "x"
        if len(callable_) == 1 and name.lower() not in STOP and (recv is None or r not in ("console", "Math", "JSON", "Object", "Array")):
            return callable_[0][0], "h"
        return None, "a"
