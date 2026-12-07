"""Query-time staleness guard and the `sig` output format. Both work on any rendered result: they only need the file paths a result
points at (looked up in the files table) and, for `sig`, items that carry (path, start) plus optionally `at` = (path, exact line)."""
from __future__ import annotations

import os
import re
import time
from pathlib import Path

TOKEN = re.compile(r"[^\s=:,<>()|@\"'`;]+")
MAX_REFRESH = 25
BUSY_MS = 300


def result_paths(g, text: str) -> list[str]:
    cands = {t.lstrip("~?^") for t in TOKEN.findall(text) if "." in t}
    cands = {c for c in cands if 3 <= len(c) < 300}
    found = []
    c = sorted(cands)
    for i in range(0, len(c), 500):
        chunk = c[i:i + 500]
        found += [r[0] for r in g.db.execute(f"SELECT path FROM files WHERE path IN ({','.join('?' * len(chunk))})", chunk)]
    return found


def stale_paths(g, text: str) -> list[str]:
    paths = result_paths(g, text)
    if not paths:
        return []
    known = {}
    for i in range(0, len(paths), 500):
        chunk = paths[i:i + 500]
        known.update({p: (m, s) for p, m, s in g.db.execute(f"SELECT path,mtime_ns,size FROM files WHERE path IN ({','.join('?' * len(chunk))})", chunk)})
    out = []
    for p, (m, s) in known.items():
        try:
            st = os.stat(g.root / p)
        except OSError:
            out.append(p)
            continue
        if st.st_mtime_ns != m or st.st_size != s:
            out.append(p)
    return out


def refresh(g, paths: list[str]) -> bool:
    """Re-index only these files (budgeted: few files, short lock wait). False when it could not."""
    if len(paths) > MAX_REFRESH:
        return False
    try:
        g.db.execute(f"PRAGMA busy_timeout={BUSY_MS}")
        g.update(paths)
        return True
    except Exception:  # noqa: BLE001
        try:
            g.db.rollback()
        except Exception:  # noqa: BLE001
            pass
        return False


def changed_files(g) -> list[str]:
    """Project files that are new or differ (mtime/size) from the index: one tree scan, no hashing."""
    known = {p: (m, s) for p, m, s in g.db.execute("SELECT path,mtime_ns,size FROM files")}
    return [p for p, ms in g.scan().items() if known.get(p) != ms]


SCAN_COOLDOWN = 2.0   # s: `none` answers in a row (MCP server, batches) reuse the last clean scan instead of walking the tree again
_clean_scan: dict = {}   # root -> time of the last scan that found nothing changed


EMPTY_CMDS = {"where", "callers", "callees", "file", "show", "tests", "route", "table"}


def _empty(text: str) -> bool:
    return text.lstrip().startswith("none")


def guarded(g, a, run) -> str:
    """run(g, a) with freshness: refresh the stale files a result points to and re-run; mark what stays stale.
    An empty answer (`none`) may come from a file edited or created after the last update: then the tree is scanned
    once (cheap: stat only) and the changed files are re-indexed before answering."""
    text = run(g, a)
    if getattr(a, "no_fresh", False):
        return text
    if _empty(text) and getattr(a, "cmd", None) in EMPTY_CMDS:
        key = str(g.root)
        if time.monotonic() - _clean_scan.get(key, -1e9) < SCAN_COOLDOWN:
            return text
        try:
            ch = changed_files(g)
        except Exception:  # noqa: BLE001
            ch = []
        if not ch:
            _clean_scan[key] = time.monotonic()
        if ch and refresh(g, ch):
            return run(g, a)
        if ch:
            return text + f"\n!stale {len(ch)} files changed since the graph was built: run `vetgate graph update` (or read the files)"
        return text
    st = stale_paths(g, text)
    if not st:
        return text
    if refresh(g, st):
        text = run(g, a)
        st = stale_paths(g, text)
        if not st:
            return text
    return text + "\n!stale " + ",".join(st[:5]) + (f",+{len(st) - 5}" if len(st) > 5 else "") + " (graph older than file: verify by reading)"


# ---- sig format -------------------------------------------------------------------------------------------------------
def enricher(root, width=110):
    """fmt.ENRICH hook: head = source text of the definition line, plus one line with the exact line text (call site) when known."""
    cache: dict = {}

    def lines(p):
        if p not in cache:
            try:
                cache[p] = (Path(root) / p).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                cache[p] = []
        return cache[p]

    def line(p, n):
        ls = lines(p)
        return ls[n - 1].strip()[:width] if 0 < n <= len(ls) else None

    def enrich(it):
        p, s = it.get("path"), it.get("s")
        if not p or not s:
            return it
        m = re.match(r"^[~?^]+", it["head"])
        nm = re.match(r"[\w$]+ +([\w$.]+)", it["head"][m.end() if m else 0:])
        name = nm.group(1).rsplit(".", 1)[-1] if nm else ""
        cand = [(n, line(p, n)) for n in range(s, min(it.get("e") or s, s + 8) + 1)]
        cand = [(n, t) for n, t in cand if t and not t.startswith(("[", "@", "#[", "//", "/*", "*", "#"))]
        pick = next((c for c in cand if name and name in c[1]), cand[0] if cand else None)   # skip attribute/decorator/comment lines
        if not pick:
            return it
        sig = pick[1]
        out = dict(it, head=(m.group(0) if m else "") + sig)
        at = it.get("at")
        if at and at[1] and (at[0], at[1]) != (p, pick[0]):
            txt = line(at[0], at[1])
            if txt:
                out["x"] = f"  L{at[1]}" + ("" if at[0] == p else f" {Path(at[0]).name}") + f": {txt}"
        return out
    return enrich
