"""SQLite persistence + incremental update. Language-neutral: knows only adapters' Facts."""
from __future__ import annotations

import hashlib
import os
import sqlite3
import sys
import time
from pathlib import Path

from .adapters import adapter_for
from .extract import extract
from .resolve import Resolver

SKIP_DIRS = {"node_modules", ".git", "bin", "obj", "dist", "build", ".next", ".vetgate", "out", "target", "vendor", "__pycache__",
             "coverage", ".nuxt", ".turbo", ".cache", "bower_components", "packages-lock", ".idea", ".vs", "wwwroot"}
MAX_BYTES = 1_500_000
SCHEMA_VERSION = "8"
SCHEMA = """
CREATE TABLE IF NOT EXISTS files(id INTEGER PRIMARY KEY, path TEXT UNIQUE, lang TEXT, mtime_ns INTEGER, size INTEGER, hash TEXT, nlines INTEGER);
CREATE TABLE IF NOT EXISTS names(id INTEGER PRIMARY KEY, name TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS symbols(id INTEGER PRIMARY KEY, file_id INTEGER, kind TEXT, name TEXT, parent INTEGER, start INTEGER, end INTEGER,
  sig TEXT, is_test INTEGER DEFAULT 0, route_method TEXT, route_path TEXT);
CREATE TABLE IF NOT EXISTS refs(id INTEGER PRIMARY KEY, file_id INTEGER, src INTEGER, kind TEXT, name_id INTEGER, recv_id INTEGER, line INTEGER, dst INTEGER, conf TEXT);
CREATE TABLE IF NOT EXISTS imports(file_id INTEGER, spec_id INTEGER, imported_id INTEGER, local_id INTEGER, line INTEGER);
CREATE TABLE IF NOT EXISTS reexp(file_id INTEGER, name_id INTEGER, spec_id INTEGER, imported_id INTEGER);
CREATE TABLE IF NOT EXISTS typed(file_id INTEGER, scope INTEGER, name_id INTEGER, type_id INTEGER);
CREATE TABLE IF NOT EXISTS xnames(name_id INTEGER, file_id INTEGER, PRIMARY KEY(name_id, file_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS x_http(file_id INTEGER, src INTEGER, kind TEXT, name TEXT, verb TEXT, key TEXT, line INTEGER);
CREATE TABLE IF NOT EXISTS x_use(file_id INTEGER, src INTEGER, alias TEXT, recv TEXT, kind TEXT, line INTEGER, cols TEXT);
CREATE TABLE IF NOT EXISTS x_sql(file_id INTEGER, src INTEGER, tbl TEXT, kind TEXT, line INTEGER, cols TEXT);
CREATE TABLE IF NOT EXISTS x_col(file_id INTEGER, tbl TEXT, col TEXT);
CREATE TABLE IF NOT EXISTS x_rtn(file_id INTEGER, name TEXT, rkind TEXT, line INTEGER, uses TEXT, calls TEXT, onx TEXT);
CREATE INDEX IF NOT EXISTS i_xn_file ON x_rtn(file_id);
CREATE TABLE IF NOT EXISTS x_di(file_id INTEGER, src INTEGER, svc TEXT, impl TEXT, life TEXT, line INTEGER);
CREATE INDEX IF NOT EXISTS i_xdi_file ON x_di(file_id);
CREATE INDEX IF NOT EXISTS i_xdi_svc ON x_di(svc);
CREATE INDEX IF NOT EXISTS i_xdi_impl ON x_di(impl);
CREATE TABLE IF NOT EXISTS x_rpc(file_id INTEGER, src INTEGER, side TEXT, a TEXT, b TEXT, c TEXT, line INTEGER);
CREATE INDEX IF NOT EXISTS i_xr_file ON x_rpc(file_id);
CREATE INDEX IF NOT EXISTS i_xc_file ON x_col(file_id);
CREATE TABLE IF NOT EXISTS x_model(file_id INTEGER, owner INTEGER, name TEXT, ent TEXT, tbl TEXT, conv TEXT, line INTEGER);
CREATE TABLE IF NOT EXISTS x_def(file_id INTEGER, tbl TEXT, kind TEXT, line INTEGER);
CREATE TABLE IF NOT EXISTS x_tab(id INTEGER PRIMARY KEY, name TEXT UNIQUE, defined INTEGER, fid INTEGER, line INTEGER, kind TEXT);
CREATE TABLE IF NOT EXISTS x_site(tid INTEGER, kind TEXT, fid INTEGER, line INTEGER, ent TEXT);
CREATE INDEX IF NOT EXISTS i_xsite ON x_site(tid);
CREATE TABLE IF NOT EXISTS x_edge(kind TEXT, a INTEGER, b INTEGER, rw TEXT, conf TEXT, fid INTEGER, line INTEGER, ref INTEGER, cols TEXT);
CREATE INDEX IF NOT EXISTS i_xh_file ON x_http(file_id);
CREATE INDEX IF NOT EXISTS i_xu_file ON x_use(file_id);
CREATE INDEX IF NOT EXISTS i_xs_file ON x_sql(file_id);
CREATE INDEX IF NOT EXISTS i_xm_file ON x_model(file_id);
CREATE INDEX IF NOT EXISTS i_xd_file ON x_def(file_id);
CREATE INDEX IF NOT EXISTS i_xe_b ON x_edge(kind, b);
CREATE INDEX IF NOT EXISTS i_xe_a ON x_edge(kind, a);
CREATE INDEX IF NOT EXISTS i_sym_name ON symbols(name);
CREATE INDEX IF NOT EXISTS i_sym_file ON symbols(file_id);
CREATE INDEX IF NOT EXISTS i_sym_parent ON symbols(parent);
CREATE INDEX IF NOT EXISTS i_ref_name ON refs(name_id);
CREATE INDEX IF NOT EXISTS i_ref_dst ON refs(dst);
CREATE INDEX IF NOT EXISTS i_ref_file ON refs(file_id);
CREATE INDEX IF NOT EXISTS i_ref_src ON refs(src);
CREATE INDEX IF NOT EXISTS i_imp_file ON imports(file_id);
CREATE INDEX IF NOT EXISTS i_typed_file ON typed(file_id, name_id);
CREATE INDEX IF NOT EXISTS i_rex_file ON reexp(file_id);
CREATE INDEX IF NOT EXISTS i_x_file ON xnames(file_id);
"""


def _sig_tail(sy):
    """The signature without the leading name (it is stored in `name`)."""
    sig = sy["sig"] or ""
    return sig[len(sy["name"]):] if sig.startswith(sy["name"]) else "" + sig


def find_db(start) -> Path | None:
    p = Path(start).resolve()
    for d in [p, *p.parents]:
        if (d / ".vetgate" / "graph.db").exists():
            return d / ".vetgate" / "graph.db"
    return None


class Graph:
    def __init__(self, root, create=True, db=None, rebuild=False):
        self.root = Path(root).resolve()
        d = self.root / ".vetgate"
        self.path = Path(db) if db else d / "graph.db"
        if create:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        self.rebuilt = False   # True: an old-format db was dropped, the next update() scans everything
        self.db = self._open()
        old = self._old_format()
        if old:
            self.db.close()
            if not (create and rebuild):
                raise RuntimeError(f"graph database {old} (this vetgate writes {SCHEMA_VERSION}): run `vetgate graph build <root>` to rebuild it")
            # build/update on an old-format db: the stored rows can't be reused, start over from an empty db (full scan)
            print(f"vetgate graph: database {old}, rebuilding it (format {SCHEMA_VERSION})", file=sys.stderr)
            try:
                self.path.unlink()
            except OSError as e:
                raise RuntimeError(f"graph database {old} must be rebuilt but {self.path} can't be deleted ({e.strerror}): close what has it open (MCP server, another agent) or delete it, then run `vetgate graph build <root>`") from None
            self.db = self._open()
            self.rebuilt = True
        self.db.executescript(SCHEMA)
        self.db.execute("INSERT OR IGNORE INTO meta VALUES('schema',?)", (SCHEMA_VERSION,))
        self._names_cache = None
        from . import tests as _t   # own table, own module
        _t.ensure_schema(self.db)

    def _open(self):
        db = sqlite3.connect(str(self.path))
        db.execute("PRAGMA synchronous=OFF")
        db.execute("PRAGMA journal_mode=MEMORY")
        return db

    def _old_format(self) -> str | None:
        """'from an older format' / 'format N' when the stored db was written by another schema version, else None."""
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(refs)")}
        if cols and "name_id" not in cols:
            return "from an older format"
        if not self.db.execute("SELECT 1 FROM sqlite_master WHERE name='meta'").fetchone():
            return None
        have = self.db.execute("SELECT v FROM meta WHERE k='schema'").fetchone()
        return f"format {have[0]}" if have and have[0] != SCHEMA_VERSION else None

    @property
    def _names(self) -> dict:
        """string -> id cache, loaded on first write (queries never need it)."""
        if self._names_cache is None:
            self._names_cache = {n: i for n, i in self.db.execute("SELECT name,id FROM names")}
        return self._names_cache

    def nid(self, s):
        """Short integer id of a string (names table): every repeated string is stored once."""
        if s is None:
            return None
        i = self._names.get(s)
        if i is None:
            i = self.db.execute("INSERT INTO names(name) VALUES(?)", (s,)).lastrowid
            self._names[s] = i
        return i

    def close(self):
        self.db.commit()
        self.db.close()

    def _git_files(self):
        """Tracked + untracked-not-ignored files when the root is a git checkout (respects .gitignore), else None."""
        from .. import gitsafe   # hardened git: no hooks/fsmonitor/config-driven commands from the scanned repo
        top = gitsafe.toplevel(self.root)
        if top is None or Path(top).resolve() != self.root:
            return None   # not the root of its own checkout: don't let git pick up a parent repository
        p = gitsafe.run(self.root, "ls-files", "-co", "--exclude-standard", "-z", timeout=120)
        if p is None or p.returncode != 0:
            return None
        out = p.stdout if isinstance(p.stdout, str) else p.stdout.decode("utf-8", "replace")
        return [x for x in out.split("\0") if x]

    def scan(self) -> dict:
        out = {}
        gf = self._git_files()
        if gf is not None:
            for rel in gf:
                parts = rel.split("/")
                f = parts[-1]
                if any(x in SKIP_DIRS or x.startswith(".venv") for x in parts[:-1]):
                    continue
                if adapter_for(f) is None or f.endswith((".min.js", ".d.ts", "-min.js", ".bundle.js")):
                    continue
                try:
                    st = os.stat(os.path.join(self.root, rel))
                except OSError:
                    continue
                if st.st_size <= MAX_BYTES:
                    out[rel] = (st.st_mtime_ns, st.st_size)
            return out
        for d, ds, fs in os.walk(self.root):
            # nested git checkouts/worktrees (a `.git` file or dir below the root) are other projects or copies
            ds[:] = [x for x in ds if x not in SKIP_DIRS and not x.startswith(".venv")
                     and not os.path.exists(os.path.join(d, x, ".git"))]
            for f in fs:
                if adapter_for(f) is None or f.endswith((".min.js", ".d.ts", "-min.js", ".bundle.js")):
                    continue
                full = os.path.join(d, f)
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                if st.st_size <= MAX_BYTES:
                    out[os.path.relpath(full, self.root).replace("\\", "/")] = (st.st_mtime_ns, st.st_size)
        return out

    def update(self, files=None) -> dict:
        t0 = time.perf_counter()
        db = self.db
        known = {p: (i, m, s, h) for i, p, m, s, h in db.execute("SELECT id,path,mtime_ns,size,hash FROM files")}
        if files and not self.rebuilt:  # explicit file list: only these are looked at (deletions included when the file is gone)
            rel = {os.path.relpath(os.path.abspath(os.path.join(self.root, f)), self.root).replace("\\", "/") for f in files}
            scanned = {}
            for p in rel:
                try:
                    st = os.stat(self.root / p)
                except OSError:
                    continue
                if adapter_for(p) and st.st_size <= MAX_BYTES:
                    scanned[p] = (st.st_mtime_ns, st.st_size)
            gone = {p for p in rel if p in known and p not in scanned}
        else:
            scanned = self.scan()
            gone = set(known) - set(scanned)
        changed, hashes, blobs = [], {}, {}
        for p, (m, s) in scanned.items():
            k = known.get(p)
            if k and k[1] == m and k[2] == s:
                continue
            data = (self.root / p).read_bytes()
            h = hashlib.sha1(data).hexdigest()
            if k and k[3] == h:
                db.execute("UPDATE files SET mtime_ns=?,size=? WHERE id=?", (m, s, k[0]))
                continue
            changed.append(p)
            hashes[p], blobs[p] = h, data
        # rename detection: a vanished file whose content hash re-appears under a new path keeps its symbols
        renamed = 0
        old_hash = {known[p][3]: p for p in gone}
        for p in [c for c in changed if c not in known]:
            op = old_hash.get(hashes[p])
            if op:
                db.execute("UPDATE files SET path=?,mtime_ns=?,size=? WHERE path=?", (p, scanned[p][0], scanned[p][1], op))
                db.execute("UPDATE test_links SET test_path=? WHERE test_path=?", (p, op))
                db.execute("UPDATE test_links SET target_path=? WHERE target_path=?", (p, op))
                changed.remove(p)
                gone.discard(op)
                del old_hash[hashes[p]]
                renamed += 1
        drop = [known[p][0] for p in gone] + [known[p][0] for p in changed if p in known]
        old_syms, old_names, dirty = [], set(), set()
        for fid in drop:
            for sid, nm in db.execute("SELECT id,name FROM symbols WHERE file_id=?", (fid,)):
                old_syms.append(sid)
                old_names.add(nm)
        in_drop = set(drop)
        xdirty = self._x_touched(drop)
        for i in range(0, len(old_syms), 500):
            chunk = old_syms[i:i + 500]
            for rid, fid in db.execute(f"SELECT id,file_id FROM refs WHERE dst IN ({','.join('?' * len(chunk))})", chunk):
                if fid not in in_drop:
                    dirty.add(rid)
        from . import tests as T
        paths = {p for p in changed} | set(gone)
        T.on_files_changed(db, paths)
        for fid in drop:
            for t in ("symbols", "refs", "imports", "typed", "reexp", "xnames", "x_http", "x_use", "x_sql", "x_model", "x_def", "x_col", "x_rpc", "x_rtn", "x_di"):
                db.execute(f"DELETE FROM {t} WHERE file_id=?", (fid,))
        for p in gone:
            db.execute("DELETE FROM files WHERE path=?", (p,))
        nextsym = (db.execute("SELECT MAX(id) FROM symbols").fetchone()[0] or 0) + 1
        new_names, new_files, parse_err = set(), [], 0
        for p in changed:
            data = blobs[p]
            ad = adapter_for(p)
            m, s = scanned[p]
            nl = data.count(b"\n") + 1
            if p in known:
                fid = known[p][0]
                db.execute("UPDATE files SET lang=?,mtime_ns=?,size=?,hash=?,nlines=? WHERE id=?", (ad.name, m, s, hashes[p], nl, fid))
            else:
                fid = db.execute("INSERT INTO files(path,lang,mtime_ns,size,hash,nlines) VALUES(?,?,?,?,?,?)", (p, ad.name, m, s, hashes[p], nl)).lastrowid
            new_files.append(fid)
            ad.query()   # a broken .scm must fail loudly, not per file
            try:
                F = extract(ad, data, p)
            except Exception as ex:   # one unparsable file never stops the build
                parse_err += 1
                self.last_error = f"{p}: {ex!r}"
                continue
            ids = self._ingest(fid, F, nextsym)
            nextsym += len(ids)
            xdirty = xdirty or bool(F.http or F.uses or F.sqlu or F.models or F.tdefs or F.tcols or F.rpc or F.rtns or any(sy["kind"] == "route" for sy in F.symbols))
            new_names.update(sy["name"] for sy in F.symbols)
        n = old_names | new_names
        todo = set(dirty)
        for fid in new_files:
            todo.update(r[0] for r in db.execute("SELECT id FROM refs WHERE file_id=? AND dst IS NULL", (fid,)))
        nl = [self._names[x] for x in n if x in self._names]
        for i in range(0, len(nl), 500):
            chunk = nl[i:i + 500]
            todo.update(r[0] for r in db.execute(f"SELECT id FROM refs WHERE name_id IN ({','.join('?' * len(chunk))})", chunk))
        # refs that were unresolvable (not stored, only their names per file) and now have a candidate: re-extract those files' refs
        nn = [self._names[x] for x in new_names if x in self._names]
        again = set()
        for i in range(0, len(nn), 500):
            chunk = nn[i:i + 500]
            again.update(r[0] for r in db.execute(f"SELECT DISTINCT file_id FROM xnames WHERE name_id IN ({','.join('?' * len(chunk))})", chunk))
        again -= set(new_files)
        for fid in again:
            todo.update(self._reextract_refs(fid))
        self._resolve(todo)
        db.execute("DELETE FROM xnames WHERE file_id NOT IN (SELECT id FROM files)")
        if xdirty or not db.execute("SELECT 1 FROM meta WHERE k='xbuilt'").fetchone():
            from . import xbuild
            xbuild.rebuild(db, self.root)
            db.execute("INSERT OR REPLACE INTO meta VALUES('xbuilt','1')")
        db.commit()
        return {"files": len(scanned), "changed": len(changed), "deleted": len(gone), "renamed": renamed, "re_resolved": len(todo),
                "errors": parse_err, "seconds": round(time.perf_counter() - t0, 3)}

    def _ingest(self, fid, F, nextsym, ids=None):
        """Store one file's facts; symbols get ids from nextsym (or the given ord->id map). Returns {ord: id}."""
        db, nid = self.db, self.nid
        if ids is None:
            ids = {sy["ord"]: nextsym + k for k, sy in enumerate(F.symbols)}
            db.executemany("INSERT INTO symbols VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                           [(ids[sy["ord"]], fid, sy["kind"], sy["name"], ids.get(sy["parent"]), sy["start"], sy["end"], _sig_tail(sy), sy["is_test"], sy["route_method"], sy["route_path"]) for sy in F.symbols])
        db.executemany("INSERT INTO refs(file_id,src,kind,name_id,recv_id,line,dst,conf) VALUES(?,?,?,?,?,?,?,?)",
                       [(fid, ids.get(r["src"]), r["kind"], nid(r["name"]), nid(r["recv"]), r["line"], ids.get(r["dst_ord"]), "r" if r["dst_ord"] is not None else None) for r in F.refs])
        db.executemany("INSERT INTO x_http VALUES(?,?,?,?,?,?,?)", [(fid, ids.get(h["src"]), h["kind"], h["name"], h["verb"], h["key"], h["line"]) for h in F.http])
        db.executemany("INSERT INTO x_use VALUES(?,?,?,?,?,?,?)", [(fid, ids.get(u["src"]), u["alias"], u["recv"], u["kind"], u["line"], u.get("cols")) for u in F.uses])
        db.executemany("INSERT INTO x_sql VALUES(?,?,?,?,?,?)", [(fid, ids.get(u["src"]), u["table"], u["kind"], u["line"], u.get("cols")) for u in F.sqlu])
        db.executemany("INSERT INTO x_col VALUES(?,?,?)", [(fid, c["table"], c["col"]) for c in F.tcols])
        db.executemany("INSERT INTO x_rtn VALUES(?,?,?,?,?,?,?)", [(fid, r["name"], r["kind"], r["line"], ",".join(f"{t}:{k}" for t, k in r["uses"]), ",".join(r["calls"]), r["on"]) for r in F.rtns])
        db.executemany("INSERT INTO x_rpc VALUES(?,?,?,?,?,?,?)", [(fid, ids.get(r["src"]), r["side"], r["a"], r["b"], r["c"], r["line"]) for r in F.rpc])
        db.executemany("INSERT INTO x_model VALUES(?,?,?,?,?,?,?)", [(fid, ids.get(m["owner"]), m["name"], m["ent"], m["table"], m.get("conv", "same"), m["line"]) for m in F.models])
        db.executemany("INSERT INTO x_di VALUES(?,?,?,?,?,?)", [(fid, ids.get(d["src"]), d["svc"], d["impl"], d["life"], d["line"]) for d in F.di])
        db.executemany("INSERT INTO x_def VALUES(?,?,?,?)", [(fid, d["table"], d["kind"], d["line"]) for d in F.tdefs])
        db.executemany("INSERT INTO imports VALUES(?,?,?,?,?)", [(fid, nid(i["spec"]), nid(i["imported"]), nid(i["local"]), i["line"]) for i in F.imports])
        db.executemany("INSERT INTO reexp VALUES(?,?,?,?)", [(fid, nid(e["name"]), nid(e["spec"]), nid(e["imported"])) for e in F.reexports])
        db.executemany("INSERT INTO typed VALUES(?,?,?,?)", [(fid, ids.get(t["scope"]), nid(t["name"]), nid(t["type"])) for t in F.typed])
        return ids

    def _x_touched(self, fids) -> bool:
        """Do these files hold (or define the routes of) cross-layer facts? Then the derived edges must be rebuilt."""
        for fid in fids:
            for t in ("x_http", "x_use", "x_sql", "x_model", "x_def", "x_col", "x_rpc", "x_rtn"):
                if self.db.execute(f"SELECT 1 FROM {t} WHERE file_id=? LIMIT 1", (fid,)).fetchone():
                    return True
            if self.db.execute("SELECT 1 FROM symbols WHERE file_id=? AND kind='route' LIMIT 1", (fid,)).fetchone():
                return True
        return False

    def _reextract_refs(self, fid):
        """Re-parse one file for its refs only (its symbols keep their ids: same bytes, same extraction order)."""
        path, = self.db.execute("SELECT path FROM files WHERE id=?", (fid,)).fetchone()
        ad = adapter_for(path)
        try:
            F = extract(ad, (self.root / path).read_bytes(), path)
        except Exception:
            return []
        sids = [r[0] for r in self.db.execute("SELECT id FROM symbols WHERE file_id=? ORDER BY id", (fid,))]
        if len(sids) != len(F.symbols):
            return []
        self.db.execute("DELETE FROM refs WHERE file_id=?", (fid,))
        self.db.execute("DELETE FROM xnames WHERE file_id=?", (fid,))
        top = self.db.execute("SELECT COALESCE(MAX(id),0) FROM refs").fetchone()[0]
        ids = {sy["ord"]: sids[k] for k, sy in enumerate(F.symbols)}
        F.imports, F.typed, F.reexports = [], [], []
        F.http, F.uses, F.sqlu, F.models, F.tdefs, F.tcols, F.rpc, F.rtns, F.di = [], [], [], [], [], [], [], [], []   # unchanged file: its cross-layer rows are still stored
        self._ingest(fid, F, 0, ids)
        return [r[0] for r in self.db.execute("SELECT id FROM refs WHERE file_id=? AND id>?", (fid, top))]

    def _resolve(self, ids):
        R = Resolver(self.db, self.root)
        ids = list(ids)
        upd, drop, xs = [], [], set()
        for i in range(0, len(ids), 800):
            chunk = ids[i:i + 800]
            rows = self.db.execute(f"SELECT r.id,r.file_id,r.src,r.kind,n.name,v.name,r.dst,r.conf FROM refs r JOIN names n ON n.id=r.name_id LEFT JOIN names v ON v.id=r.recv_id WHERE r.id IN ({','.join('?' * len(chunk))})", chunk).fetchall()
            for rid, fid, src, kind, name, recv, dst, conf in rows:
                d, c = R.resolve(fid, src, kind, name, recv)
                if c in ("x", "e") and kind != "handler":
                    drop.append((rid,))      # unresolvable / external: not stored per call site
                    if c == "x":
                        xs.add((self.nid(name), fid))
                else:
                    upd.append((d, c, rid))
        self.db.executemany("UPDATE refs SET dst=?,conf=? WHERE id=?", upd)
        self.db.executemany("DELETE FROM refs WHERE id=?", drop)
        self.db.executemany("INSERT OR IGNORE INTO xnames VALUES(?,?)", xs)

    def stats(self) -> dict:
        q = lambda s: self.db.execute(s).fetchone()[0]  # noqa: E731
        import json
        xs = self.db.execute("SELECT v FROM meta WHERE k='xstats'").fetchone()
        xs = json.loads(xs[0]) if xs else {}
        return {**({"x": xs} if xs else {}), "files": q("SELECT COUNT(*) FROM files"), "symbols": q("SELECT COUNT(*) FROM symbols"), "refs": q("SELECT COUNT(*) FROM refs"),
                "resolved": q("SELECT COUNT(*) FROM refs WHERE conf='r'"), "heuristic": q("SELECT COUNT(*) FROM refs WHERE conf='h'"),
                "ambiguous": q("SELECT COUNT(*) FROM refs WHERE conf='a'"), "external": q("SELECT COUNT(*) FROM xnames"),
                "db_bytes": self.path.stat().st_size}
