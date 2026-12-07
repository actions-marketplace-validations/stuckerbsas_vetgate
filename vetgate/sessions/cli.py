"""`vetgate sessions index|search|show|stats`."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys

from .api import DEFAULT_DB
from .db import connect, index_dir
from .search import search
from .show import show
from .summarize import NOTICE, Config, pick_backend, summarize_db


def build() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vetgate sessions", description="On-demand index over past Claude Code session transcripts.")
    p.add_argument("--db", default=DEFAULT_DB, help=f"index file (default {DEFAULT_DB})")
    sp = p.add_subparsers(dest="cmd", required=True)
    i = sp.add_parser("index", help="incremental index of <dir>/*.jsonl (non-recursive)")
    i.add_argument("dir")
    i.add_argument("--db", dest="db2")
    i.add_argument("--before", help="ISO ts: skip sessions starting at/after it (evaluation)")
    i.add_argument("--graph", help="project dir holding .vetgate/graph.db: edited lines get the enclosing symbol")
    i.add_argument("--no-summaries", action="store_true", help="skip the automatic summary step after indexing")
    z = sp.add_parser("summarize", help="LLM summaries of interactive sessions from a redacted digest (cached by digest hash)")
    z.add_argument("--db", dest="db2")
    z.add_argument("--backend", help="claude (default if on PATH) | api | module:fn")
    z.add_argument("--limit", type=int, default=20)
    z.add_argument("--max-cost", type=float, default=0.5, help="stop after this many USD (default 0.5)")
    z.add_argument("--dry-run", action="store_true", help="print estimated tokens/cost; sends nothing")
    g = sp.add_parser("config", help="show or set options (stored next to the db)")
    g.add_argument("--db", dest="db2")
    g.add_argument("--summaries", choices=["on", "off"])
    s = sp.add_parser("search", help="ranked answer under a token budget")
    s.add_argument("query", nargs="?", default="")
    s.add_argument("--db", dest="db2")
    s.add_argument("--file")
    s.add_argument("--error")
    s.add_argument("--since")
    s.add_argument("--max-tokens", type=int, default=800)
    s.add_argument("--no-auto", action="store_true", help="hide automated runner sessions")
    w = sp.add_parser("show", help="drill in around a message index")
    w.add_argument("sid")
    w.add_argument("--db", dest="db2")
    w.add_argument("--around", type=int, default=0)
    w.add_argument("--max-tokens", type=int, default=800)
    t = sp.add_parser("stats")
    t.add_argument("--db", dest="db2")
    return p


def main(argv=None) -> int:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    a = build().parse_args(argv)
    db = a.db2 or a.db
    try:
        if a.cmd == "index":
            g = None
            if a.graph:
                from ..memory.anchors import GraphLink
                g = GraphLink(a.graph)
            print(json.dumps(index_dir(a.dir, db, a.before, g, log=sys.stderr)))
            if not a.no_summaries and not a.before and Config(db).on:     # off by default; only after `config --summaries on`
                r = summarize_db(db, limit=20, max_cost=0.5, log=sys.stderr)
                if r["backend"] and r["enabled"]:
                    print(json.dumps({"summaries": r}))
        elif a.cmd == "summarize":
            r = summarize_db(db, a.backend, a.limit, a.max_cost, a.dry_run, log=sys.stderr)
            if not r["enabled"]:
                print("summaries are OFF (default); nothing was sent. To opt in: vetgate sessions config --summaries on", file=sys.stderr)
            print(json.dumps(r))
        elif a.cmd == "config":
            cfg = Config(db)
            if a.summaries:
                cfg.set(summaries=a.summaries)
                if a.summaries == "on":
                    print(NOTICE.format(backend=pick_backend()[0] or "none available"), file=sys.stderr)
            print(json.dumps({"summaries": "on" if cfg.on else "off", "backend": pick_backend()[0], "file": str(cfg.path)}))
        elif a.cmd == "search":
            r = search(db, a.query, file=a.file, error=a.error, since=a.since, max_tokens=a.max_tokens, include_auto=not a.no_auto)
            print(r["text"])
        elif a.cmd == "show":
            print(show(db, a.sid, a.around, a.max_tokens))
        elif a.cmd == "stats":
            c = connect(db, create=False)
            print(json.dumps({"sessions": c.execute("SELECT kind,COUNT(*) FROM sessions GROUP BY kind").fetchall(),
                              "docs": c.execute("SELECT kind,COUNT(*) FROM docs GROUP BY kind").fetchall()}))
    except (FileNotFoundError, ValueError, sqlite3.Error) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    return 0
