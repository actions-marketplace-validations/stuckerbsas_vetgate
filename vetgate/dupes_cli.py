"""`vetgate dupes build [ROOT] | update [ROOT] [FILES...] | check FILE [--min-sim X]`"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import dupes as D


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vetgate dupes", description="Near-duplicate functions: the index behind the pre-edit hook.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="index every function of the repo into <root>/.vetgate/dupes.db; prints JSON stats")
    b.add_argument("root", nargs="?", default=".")
    u = sub.add_parser("update", help="re-index changed files (all tracked files, or only the listed ones)")
    u.add_argument("root", nargs="?", default=".")
    u.add_argument("files", nargs="*")
    st = sub.add_parser("stats", help="what the pre-edit hook stopped and what happened next (from .vetgate/dupes-log.jsonl)")
    st.add_argument("root", nargs="?", default=".")
    st.add_argument("-v", "--verbose", action="store_true", help="one line per stop")
    c = sub.add_parser("check", help="functions of FILE that repeat a function elsewhere in the repo")
    c.add_argument("file")
    c.add_argument("--min-sim", type=float, default=D.MIN_SIM_DEFAULT)
    a = ap.parse_args(argv)
    if a.cmd == "build":
        t0 = time.time()
        s = D.Store(a.root)
        st = s.build()
        s.close()
        print(json.dumps({**st, "seconds": round(time.time() - t0, 1), "db": str(D.db_path(Path(a.root).resolve()))}))
        return 0
    if a.cmd == "stats":
        root = Path(a.root).resolve()
        if not (root / ".vetgate").is_dir():                 # run from a worktree: the log is in the main checkout
            loc = D.locate(root)
            root = loc.main if loc is not None and loc.main is not None else root
        return stats(root, a.verbose)
    if a.cmd == "update":
        s = D.Store(a.root)
        n = s.refresh(a.files or D.repo_files(s.root))
        s.close()
        print(json.dumps({"reindexed": n}))
        return 0
    path = Path(a.file).resolve()
    loc = D.locate(path.parent)
    if loc is None or loc.mode == "none":
        print("vetgate dupes: no index (run `vetgate dupes build <root>`)", file=sys.stderr)
        return 2
    rel = path.relative_to(loc.work).as_posix()
    s = D.Finder(loc, write=False)
    found = 0
    try:
        for f in D.functions(rel, path.read_bytes()):
            for sim, g in s.query(f, a.min_sim, exclude=lambda g, f=f: g["path"] == rel and g["line"] == f.line):
                print(f"{rel}:{f.line} {f.name} ~ {g['path']}:{g['line']} {g['name']} {int(sim * 100)}%")
                found += 1
    finally:
        s.close()
    return 1 if found else 0


def outcome(root: Path, d: dict, repeated: set) -> str:
    """insisted: the same edit was repeated; reused: the copy is gone and the file calls the existing function;
    gone: the copy is not there and nothing calls the match (rewritten some other way); kept: the copy is in the file."""
    if (d["session"], d["file"], d["name"]) in repeated:
        return "insisted"
    p = Path(d.get("wt") or root) / d["file"]
    try:
        src = p.read_bytes()
    except OSError:
        return "gone"
    if any(f.name == d["name"] for f in D.functions(d["file"], src)):
        return "kept"
    import re
    return "reused" if re.search(rb"(?:^|[^A-Za-z0-9_])" + re.escape(d["match_name"].encode()) + rb"\s*\(", src) else "gone"


def stats(root: Path, verbose: bool) -> int:
    from collections import Counter
    log = root / ".vetgate" / "dupes-log.jsonl"
    if not log.is_file():
        print("no brake decisions logged yet: the hook has not run on this repo or its worktrees (or `.vetgate` is missing)")
        return 0
    ev = [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines() if l.strip()]
    denies = [e for e in ev if e.get("event") == "deny"]
    repeated = {(e["session"], e["file"], e["name"]) for e in ev if e.get("event") == "repeat"}
    runs = Counter(e.get("event") for e in ev)
    skips = Counter(e.get("reason", "?") for e in ev if e.get("event") == "skip")
    wt = sum(1 for e in ev if e.get("wt"))
    if any(k in runs for k in ("pass", "skip")):      # logs older than 2.3 only have deny / repeat
        print(f"decisions {len(ev)} ({wt} in worktrees): denied {runs['deny']}, repeated {runs['repeat']}, "
              f"passed {runs['pass']}, skipped {runs['skip']}" +
              (" (" + ", ".join(f"{k} {v}" for k, v in skips.most_common()) + ")" if skips else ""))
    n = len(denies)
    if not n:
        if runs["pass"]:
            print("stops 0: the brake ran and found nothing to brake")
        elif runs["skip"]:
            print("stops 0: the brake checked no new function (see the skips above)")
        else:
            print("stops 0")
        return 0
    out = [(d, outcome(root, d, repeated)) for d in denies]
    c = Counter(o for _, o in out)
    print(f"stops {n} in {len({d['session'] for d in denies})} sessions: " + ", ".join(f"{k} {v} ({v / n:.0%})" for k, v in c.most_common()))
    if verbose:
        for d, o in out:
            print(f"{d['ts']} {o:8} {d['file']}::{d['name']} ~ {d['match_file']}:{d['match_line']} {d['match_name']} {int(d['sim'] * 100)}%"
                  + (f"  [{d['wt']}]" if d.get("wt") else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
