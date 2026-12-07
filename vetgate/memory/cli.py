"""`vetgate memory distill|show|confirm|reject|check|import|digest|stats`."""
from __future__ import annotations

import argparse
import importlib
import json
import re
import sys
from pathlib import Path

from .anchors import Anchorer
from .check import run_check
from .distill import distill_file
from .show import select
from .store import Item, Store
from .transcript import read_events
from .util import iso, now_utc, parse_ts, posix, read_text, tok, words

DEFAULT_DIR = ".vetgate/memory"


def _load_refiner(spec):
    if not spec:
        return None
    mod, _, fn = spec.partition(":")
    return getattr(importlib.import_module(mod), fn or "refine")


def cmd_distill(a) -> int:
    st = Store(a.dir)
    ref = _load_refiner(a.refiner)
    known = [t for t in (read_text(Path(k)) for k in a.known) if t]
    tot = {"sessions": 0, "new": 0, "merged": 0, "variant": 0, "skipped": 0, "dup_of_known": 0}
    for f in a.transcripts:
        sid = Path(f).stem
        if sid in st.sessions and not a.force and not a.before:
            tot["skipped"] += 1
            continue
        meta, items, stats = distill_file(f, before=a.before, roots=a.root, graph=a.graph, known=known, refiner=ref)
        k = list(known)
        if meta["cwd"]:
            ct = read_text(Path(posix(meta["cwd"])) / "CLAUDE.md")   # read-only: only used to avoid duplicating it
            if ct:
                from .distill import corpus_lines, known_hit
                corp = corpus_lines([ct])
                n0 = len(items)
                items = [i for i in items if not known_hit(i, corp)]
                stats["dup_of_known"] += n0 - len(items)
        for it in items:
            tot[st.add(it)] += 1
        tot["sessions"] += 1
        tot["dup_of_known"] += stats["dup_of_known"]
        if not a.before:
            st.sessions[sid] = {"session": sid, "first": stats["first"], "last": stats["last"], "items": len(items), "raw_chars": stats["raw_chars"]}
        print(f"{sid[:8]} candidates={stats['candidates']} kept={len(items)} dup_of_known={stats['dup_of_known']}", file=sys.stderr)
    tot["check"] = run_check(st, now_utc())      # verify anchors/literals right away: unverified model claims stay hidden
    if not a.dry_run:
        st.save()
    print(json.dumps(tot))
    return 0


def cmd_show(a) -> int:
    st = Store(a.dir)
    hdr, body, total, _, _ = select(st, now_utc() if not a.now else parse_ts(a.now), a.for_, a.max_tokens, a.proposed,
                                    set(a.type) if a.type else None)
    print("\n".join([hdr, *body]))
    return 0


def _set(a, status) -> int:
    st = Store(a.dir)
    it = st.get(a.id)
    it.status = status
    if status == "confirmed":
        it.ev = "user"
        it.origin = {**it.origin, "confirmed_by": "user", "confirmed_at": iso(now_utc())}
    st.save()
    print(f"{it.id} -> {status}")
    return 0


def cmd_check(a) -> int:
    st = Store(a.dir)
    res = run_check(st, now_utc() if not a.now else parse_ts(a.now), a.root)
    st.save()
    print(json.dumps(res))
    return 0


def quote_confirms(quote: str, text: str, humans: list[str]) -> bool:
    """A quote confirms an item only if it is substantial (>=8 words and >=40 chars), appears on word boundaries inside ONE
    human turn, and overlaps the item text (>=0.6 of the item's words are in the quote). Loose matches never confirm."""
    q = " ".join(quote.lower().split())
    if len(q) < 40 or len(q.split()) < 8:
        return False
    if not any(re.search(r"(?<!\w)" + re.escape(q) + r"(?!\w)", h) for h in humans):
        return False
    w = words(text)
    return bool(w) and len(w & words(q)) / len(w) >= 0.6


def cmd_import(a) -> int:
    """Load items written by an LLM (JSONL: type, text, files?, quote?, session?, ts?). They enter as model-origin `proposed`;
    a `quote` found verbatim in a human turn of --transcript upgrades them to user-confirmed. Files become anchors."""
    st = Store(a.dir)
    humans = []
    for f in a.transcript:
        _, ev = read_events(f)
        humans += [" ".join(e["x"].lower().split()) for e in ev if e["k"] == "human"]
    an = Anchorer(a.root or [str(Path.cwd())])
    n = 0
    for ln in Path(a.file).read_text(encoding="utf-8-sig").splitlines():
        if not ln.strip():
            continue
        d = json.loads(ln)
        anchors = []
        for f in d.get("files", []):
            p, _, rng = f.partition(":")
            lo, _, hi = rng.partition("-")
            x = an.make(p, int(lo) if lo.isdigit() else None, int(hi or lo) if lo.isdigit() else None)
            if x:
                anchors.append(x)
        user = quote_confirms(d.get("quote", ""), d["text"], humans) and d["type"] != "rule"
        it = Item(type=d["type"], text=d["text"], why=d.get("why", ""), anchors=anchors, via="llm", root=posix(str(Path(a.root[0] if a.root else Path.cwd()))),
                  status="confirmed" if user else "proposed", ev="user" if user else "", ttl=int(d.get("ttl", 0)),
                  origin={"s": d.get("session", "llm"), "t": d.get("ts", iso(now_utc())), "who": "user" if user else "model", "src": "llm"},
                  first=d.get("ts", iso(now_utc())), last=d.get("ts", iso(now_utc())), lits=d.get("lits", []))
        st.add(it)
        n += 1
    st.save()
    print(json.dumps({"imported": n}))
    return 0


def cmd_digest(a) -> int:
    """Compact digest of one transcript for an LLM refiner: user turns, final assistant text per turn, commands that ran."""
    meta, ev = read_events(a.transcript, a.before)
    out = [f"# session {meta['session'][:8]} cwd={posix(meta['cwd'])}"]
    from .distill import final_texts
    for e in ev:
        if e["k"] == "human":
            out.append(f"USER {e['t'][11:16]}: {e['x'][:400]}")
    for e in final_texts(ev):
        out.append(f"MODEL-FINAL: {e['x'][:600]}")
    print("\n".join(out))
    return 0


def cmd_stats(a) -> int:
    st = Store(a.dir)
    by: dict = {}
    for it in st.items.values():
        k = (it.type, it.status + ("(" + it.ev + ")" if it.ev else ""), it.via)
        by[" ".join(k)] = by.get(" ".join(k), 0) + 1
    print(json.dumps({"items": len(st.items), "by": by, "stale": sum(1 for i in st.items.values() if i.stale),
                      "conflicts": sum(1 for i in st.items.values() if i.conflicts)}, indent=1))
    return 0


def build() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="vetgate memory", description="Session memory for coding agents.")
    p.add_argument("--dir", default=DEFAULT_DIR, help=f"store directory (default {DEFAULT_DIR})")
    sp = p.add_subparsers(dest="cmd", required=True)
    d = sp.add_parser("distill", help="distill transcripts into the store")
    d.add_argument("transcripts", nargs="+")
    d.add_argument("--before", help="ISO timestamp: ignore events at or after it (leave-out evaluation); does not mark sessions done")
    d.add_argument("--known", action="append", default=[], help="file whose content must not be duplicated (e.g. CLAUDE.md); repeatable")
    d.add_argument("--root", action="append", default=[], help="extra project root for resolving anchors; repeatable")
    d.add_argument("--graph", help="project dir holding .vetgate/graph.db (optional)")
    d.add_argument("--refiner", help="module:function(items, digest) -> items; pluggable LLM step")
    d.add_argument("--force", action="store_true")
    d.add_argument("--dry-run", action="store_true")
    s = sp.add_parser("show", help="print the memory, ranked, within a token budget")
    s.add_argument("--for", dest="for_", help="path or topic the next task is about")
    s.add_argument("--max-tokens", type=int, default=1200)
    s.add_argument("--proposed", action="store_true", help="also load unverified model/harness items")
    s.add_argument("--type", action="append", choices=["fact", "decision", "rule", "preference", "task"])
    s.add_argument("--now", help=argparse.SUPPRESS)
    for n in ("confirm", "reject"):
        c = sp.add_parser(n)
        c.add_argument("id")
    k = sp.add_parser("check", help="re-verify anchors and expiry")
    k.add_argument("--root", help="resolve relative anchors against this root instead of the recorded one")
    k.add_argument("--now", help=argparse.SUPPRESS)
    i = sp.add_parser("import", help="load LLM-written items (JSONL)")
    i.add_argument("file")
    i.add_argument("--transcript", action="append", default=[])
    i.add_argument("--root", action="append", default=[])
    g = sp.add_parser("digest", help="compact digest of a transcript for an LLM refiner")
    g.add_argument("transcript")
    g.add_argument("--before")
    sp.add_parser("stats")
    return p


def main(argv=None) -> int:
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    a = build().parse_args(argv)
    try:
        return {"distill": cmd_distill, "show": cmd_show, "confirm": lambda x: _set(x, "confirmed"), "reject": lambda x: _set(x, "rejected"),
                "check": cmd_check, "import": cmd_import, "digest": cmd_digest, "stats": cmd_stats}[a.cmd](a)
    except (KeyError, FileNotFoundError, ValueError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
