"""Failing test -> production files it exercises, ranked. Evidence (all language-neutral, no project names):
  call  the test (method, or its file) calls into the file (resolved / heuristic edges)
  name  naming convention: FooTests / FooBarTests -> class Foo(Bar); foo.x.test.tsx -> foo.tsx
  type  typeof(X) / nameof(X) in the test
  refl  GetMethod("m") / GetProperty / GetField: reflection by name (<=3 owners)
  text  a file path / file name written in the test (tests that read source as text)
Output: one line per suspect file 'path  evidence  s-e symbol, ...' (symbols the test reaches there), best first, then a
completeness line: 'complete' when every call from the test resolved, else '+N unresolved calls (--all)'."""
from __future__ import annotations

import os
import re
from collections import defaultdict

RX_TYPE = re.compile(r"typeof\(\s*([A-Z]\w+)")
RX_NAMEOF = re.compile(r"nameof\(\s*([A-Z]\w+)")
RX_REFL = re.compile(r"Get(?:Method|Property|Field)\(\s*\"(\w+)\"")
RX_PATH = re.compile(r"[\"'`@]([^\"'`\n]*?([\w.-]+\.(?:cs|ts|tsx|js|jsx|py|php|sql|json|ps1|psm1)))[\"'`]")
TYPE_KINDS = ("class", "interface", "record", "struct", "enum")
CODE_KINDS = ("fn", "method")
WEIGHT = {"call": 3, "name": 3, "type": 2, "refl": 2, "text": 1}


def resolve_target(db, target, is_test_path):
    """-> (list of test file ids, set of focused test symbol ids or None)."""
    t = target.replace("\\", "/").strip()
    if "/" in t or re.search(r"\.(cs|tsx?|jsx?|py|php)$", t):
        from .query import LIKE, esc
        rows = db.execute("SELECT id,path FROM files WHERE path=? OR path" + LIKE, (t, "%/" + esc(t.lstrip("./")))).fetchall()
        return [r[0] for r in rows], None
    parts = [p for p in re.split(r"[.:]+", t) if p]
    if not parts:
        return [], None
    last, prev = parts[-1], (parts[-2] if len(parts) > 1 else None)
    fids, focus = set(), set()
    # Class.Method
    if prev:
        for sid, fid in db.execute("SELECT s.id,s.file_id FROM symbols s JOIN symbols p ON p.id=s.parent WHERE s.name=? AND p.name=?", (last, prev)):
            fids.add(fid); focus.add(sid)
    if not fids:   # a class (or a method name alone)
        for sid, fid, kind in db.execute("SELECT id,file_id,kind FROM symbols WHERE name=?", (last,)):
            path = db.execute("SELECT path FROM files WHERE id=?", (fid,)).fetchone()[0]
            if is_test_path(path) or db.execute("SELECT is_test FROM symbols WHERE id=?", (sid,)).fetchone()[0]:
                fids.add(fid)
                if kind not in TYPE_KINDS:
                    focus.add(sid)
    return sorted(fids), (focus or None)


class Index:
    def __init__(self, db, is_test_path):
        self.db = db
        self.files = {fid: (p, l) for fid, p, l in db.execute("SELECT id,path,lang FROM files")}
        self.code = {fid for fid, (p, _) in self.files.items() if not is_test_path(p)}
        self.cls, self.meth, self.base = defaultdict(set), defaultdict(set), defaultdict(set)
        for n, fid in db.execute("SELECT name,file_id FROM symbols WHERE kind IN ('class','interface','record','struct','enum')"):
            if fid in self.code:
                self.cls[n].add(fid)
        for n, fid in db.execute("SELECT name,file_id FROM symbols WHERE kind IN ('fn','method')"):
            if fid in self.code:
                self.meth[n].add(fid)
        for fid in self.code:
            fn = self.files[fid][0].rsplit("/", 1)[-1]
            self.base[fn.lower()].add(fid)
            self.base["stem:" + fn.rsplit(".", 1)[0].lower()].add(fid)


def suspects(db, root, target, is_test_path, show_all=False):
    """-> dict(test_files=[paths], items=[{path, ev:[...], syms:[(s,e,qname)]}], unresolved=int) or None if no test found."""
    fids, focus = resolve_target(db, target, is_test_path)
    if not fids:
        return None
    ix = Index(db, is_test_path)
    ev = defaultdict(set)
    syms = defaultdict(dict)
    unresolved = 0
    confs = ("r", "h", "a") if show_all else ("r", "h")
    for fid in fids:
        q = ("SELECT d.file_id,d.start,d.end,d.name,p.name,r.conf,r.src FROM refs r JOIN symbols d ON d.id=r.dst LEFT JOIN symbols p ON p.id=d.parent "
             "WHERE r.file_id=? AND r.kind IN ('call','handler','inject','extends')")
        for dfid, s, e, n, pn, conf, src in db.execute(q, (fid,)):
            if dfid not in ix.code:
                continue
            if conf not in confs:
                unresolved += 1
                continue
            ev[dfid].add("call")
            if focus is None or src in focus or _parent_in(db, src, focus):
                syms[dfid][(s, e)] = f"{pn}.{n}" if pn else n
        path, lang = ix.files[fid]
        fn = path.rsplit("/", 1)[-1]
        m = re.match(r"(\w+?)(Tests?|Spec|Specs)\.\w+$", fn)
        if m:
            b = m.group(1)
            for k in range(len(b), 2, -1):
                if b[:k] in ix.cls and (k == len(b) or b[k].isupper()):
                    for x in ix.cls[b[:k]]:
                        ev[x].add("name")
                    break
        m = re.match(r"([^.]+)\..*?(test|spec)\.[jt]sx?$", fn, re.I)
        if m:
            for x in ix.base.get("stem:" + m.group(1).lower(), ()):
                ev[x].add("name")
        try:
            src = open(os.path.join(str(root), path), encoding="utf-8", errors="replace").read()
        except OSError:
            src = ""
        for n in RX_TYPE.findall(src) + RX_NAMEOF.findall(src):
            for x in ix.cls.get(n, ()):
                ev[x].add("type")
        for n in RX_REFL.findall(src):
            if len(ix.meth.get(n, ())) <= 3:
                for x in ix.meth[n]:
                    ev[x].add("refl")
                    for s_, e_, pn in db.execute("SELECT s.start,s.end,p.name FROM symbols s LEFT JOIN symbols p ON p.id=s.parent WHERE s.file_id=? AND s.name=?", (x, n)):
                        syms[x][(s_, e_)] = f"{pn}.{n}" if pn else n
        for full, b in RX_PATH.findall(src):
            want = full.replace("\\", "/").lstrip("./").lower()
            hit = {x for x in ix.base.get(b.lower(), ()) if "/" not in want or ix.files[x][0].lower().endswith(want)}
            if len(hit) <= 3:
                for x in hit:
                    ev[x].add("text")
    items = []
    for x, kinds in ev.items():
        score = sum(WEIGHT[k] for k in kinds) + (2 if syms.get(x) and focus else 0)
        items.append({"path": ix.files[x][0], "ev": sorted(kinds, key=lambda k: -WEIGHT[k]), "score": score,
                      "syms": sorted((s, e, n) for (s, e), n in syms.get(x, {}).items())})
    items.sort(key=lambda i: (-i["score"], i["path"]))
    return {"test_files": [ix.files[f][0] for f in fids], "focused": bool(focus), "items": items, "unresolved": unresolved}


def _parent_in(db, sid, focus):
    r = db.execute("SELECT parent FROM symbols WHERE id=?", (sid,)).fetchone()
    return bool(r and r[0] in focus)


def render(res, max_tokens=800, max_files=8):
    if res is None:
        return "none (no test file or test named like that)"
    out = ["test " + ", ".join(res["test_files"][:3]) + (f" +{len(res['test_files']) - 3}" if len(res["test_files"]) > 3 else "")]
    if not res["items"]:
        out.append("no production file reached")
    used = len(out[0]) // 4
    shown = 0
    for it in res["items"][:max_files]:
        s = ", ".join(f"{a}-{b} {n}" for a, b, n in it["syms"][:4]) + (f" +{len(it['syms']) - 4}" if len(it["syms"]) > 4 else "")
        line = f"{it['path']}  {','.join(it['ev'])}" + (f"  {s}" if s else "")
        if used + len(line) // 4 > max_tokens and shown:
            break
        used += len(line) // 4
        out.append(line)
        shown += 1
    if shown < len(res["items"]):
        out.append(f"+{len(res['items']) - shown} more files with weaker evidence (--max-tokens)")
    if not any("call" in it["ev"] for it in res["items"]):
        out.append("no resolved call from the test: evidence is name/type/reflection/text only, verify")
    elif res["unresolved"]:
        out.append(f"+{res['unresolved']} unresolved calls from the test (--all)")
    else:
        out.append("all calls from the test resolved")
    return "\n".join(out)
