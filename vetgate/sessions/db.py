"""SQLite + FTS5 store and incremental indexer."""
from __future__ import annotations

import os
import sqlite3
import sys
import time
from pathlib import Path

from ..memory.util import parse_ts
from .extract import extract

VERSION = "2"
SCHEMA = """
CREATE TABLE IF NOT EXISTS info(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE IF NOT EXISTS sessions(sid TEXT PRIMARY KEY, path TEXT, size INTEGER, mtime_ns INTEGER, first TEXT, last TEXT,
  kind TEXT, template TEXT, title TEXT, cwd TEXT, events INTEGER, n_human INTEGER, ndocs INTEGER, dhash TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS summaries(sid TEXT PRIMARY KEY, dhash TEXT, model TEXT, backend TEXT, cost REAL, tin INTEGER, tout INTEGER, tags TEXT, text TEXT);
CREATE VIRTUAL TABLE IF NOT EXISTS sfts USING fts5(text, tags, tokenize='unicode61 remove_diacritics 2');
CREATE TABLE IF NOT EXISTS docs(id INTEGER PRIMARY KEY, sid TEXT, idx INTEGER, turn INTEGER, ts TEXT, kind TEXT, ok INTEGER, sig TEXT, meta TEXT);
CREATE INDEX IF NOT EXISTS docs_sid ON docs(sid, turn);
CREATE INDEX IF NOT EXISTS docs_sig ON docs(sig) WHERE sig != '';
CREATE TABLE IF NOT EXISTS files(sid TEXT, idx INTEGER, turn INTEGER, ts TEXT, path TEXT, lpath TEXT, op TEXT, lo INTEGER, hi INTEGER, sym TEXT);
CREATE INDEX IF NOT EXISTS files_sid ON files(sid, turn);
CREATE INDEX IF NOT EXISTS files_path ON files(lpath);
CREATE VIRTUAL TABLE IF NOT EXISTS fts USING fts5(text, files, fix, tokenize='unicode61 remove_diacritics 2');
"""


def connect(path: str, create: bool = True) -> sqlite3.Connection:
    p = Path(path)
    if not create and not p.exists():
        raise FileNotFoundError(f"no session index at {path} (run: vetgate sessions index <dir>)")
    if str(path) != ":memory:":
        p.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(path)
    c.executescript(SCHEMA)
    v = c.execute("SELECT v FROM info WHERE k='version'").fetchone()
    if v is None:
        c.execute("INSERT OR REPLACE INTO info VALUES('version',?)", (VERSION,))
    elif v[0] != VERSION:
        raise ValueError(f"index version {v[0]} != {VERSION}: delete {path} and re-index")
    return c


def _drop(c, sid):
    c.execute("DELETE FROM fts WHERE rowid IN (SELECT id FROM docs WHERE sid=?)", (sid,))
    c.execute("DELETE FROM docs WHERE sid=?", (sid,))
    c.execute("DELETE FROM files WHERE sid=?", (sid,))
    c.execute("DELETE FROM sessions WHERE sid=?", (sid,))


def _store(c, path, st, rec):
    m = rec["meta"]
    sid = m["session"]
    _drop(c, sid)
    for d in rec["docs"]:
        cur = c.execute("INSERT INTO docs(sid,idx,turn,ts,kind,ok,sig,meta) VALUES(?,?,?,?,?,?,?,?)",
                        (sid, d["idx"], d["turn"], d["ts"], d["kind"], d["ok"], d["sig"], d["meta"]))
        c.execute("INSERT INTO fts(rowid,text,files,fix) VALUES(?,?,?,?)", (cur.lastrowid, d["text"], d["files"], d["fix"]))
    c.executemany("INSERT INTO files VALUES(?,?,?,?,?,?,?,?,?,?)",
                  [(sid, f["idx"], f["turn"], f["ts"], f["path"], f["path"].lower(), f["op"], f["lo"], f["hi"], f["sym"]) for f in rec["files"]])
    c.execute("INSERT INTO sessions VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              (sid, str(path), st.st_size, st.st_mtime_ns, m["first"], m["last"], m["kind"], m["template"], m["title"], m["cwd"],
               m["events"], m["n_human"], len(rec["docs"]), m.get("dhash", "")))


def index_dir(src: str, db: str, before: str | None = None, graph=None, log=None, limit: int | None = None) -> dict:
    """Index every *.jsonl directly inside `src` (non-recursive). Incremental: only new/changed (size+mtime). `before` ISO ts:
    skip sessions that started at/after it (leave-out evaluation)."""
    t0 = time.time()
    c = connect(db)
    cut = parse_ts(before) if before else None
    old = {r[0]: (r[1], r[2]) for r in c.execute("SELECT sid,size,mtime_ns FROM sessions")}
    tot = {"seen": 0, "indexed": 0, "unchanged": 0, "failed": 0, "skipped_before": 0, "docs": 0}
    ents = sorted((e for e in os.scandir(src) if e.is_file() and e.name.endswith(".jsonl")), key=lambda e: e.name)
    for e in ents:
        tot["seen"] += 1
        st = e.stat()
        sid = e.name[:-6]
        if old.get(sid) == (st.st_size, st.st_mtime_ns):
            tot["unchanged"] += 1
            continue
        if limit and tot["indexed"] >= limit:
            continue
        try:
            rec = extract(e.path, graph)
            if cut and (parse_ts(rec["meta"]["first"]) or cut) >= cut:
                tot["skipped_before"] += 1
                continue
            with c:
                _store(c, e.path, st, rec)
            tot["indexed"] += 1
            tot["docs"] += len(rec["docs"])
        except Exception as ex:                      # one bad transcript must not stop the run
            tot["failed"] += 1
            if log:
                print(f"fail {sid[:8]}: {type(ex).__name__}: {ex}", file=log)
    if tot["indexed"]:
        c.execute("INSERT INTO fts(fts) VALUES('optimize')")
        c.commit()
    c.close()
    tot["seconds"] = round(time.time() - t0, 1)
    return tot
