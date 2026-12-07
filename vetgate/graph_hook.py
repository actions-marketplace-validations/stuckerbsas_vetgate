"""Claude Code PreToolUse hook for `Read` (`vetgate-graph-hook`): show the file outline from the code graph before a big read.

A plain `Read` (no offset/limit) of a large source file that the graph knows is denied ONCE per file per session with the
file outline (`start-end kind name(params)`) as the reason; the model then reads only the range it needs, or repeats the
plain Read, which goes through untouched. Why deny and not `additionalContext`: the context is added next to the tool
result, the full file is still read, so it can only add tokens (see HOOK-REPORT.md).

Silent pass-through (no output, exit 0) for: hook disabled, any other tool, Read with offset/limit, non-source or small
files, no graph DB, file not in the graph, no session_id (once-per-file cannot be kept), outline not much smaller than
the file, a stale graph that cannot be refreshed within the time budget, already denied once, and ANY error.

Env: VETGATE_GRAPH_HOOK=0 disables; VETGATE_GRAPH_HOOK_MIN_LINES (default 300); VETGATE_GRAPH_HOOK_BUDGET_MS (default 300,
time for the incremental refresh of a stale file); VETGATE_GRAPH_DB / VETGATE_GRAPH_ROOT point at a DB outside
`<root>/.vetgate/graph.db`; VETGATE_GRAPH_HOOK_STATE overrides the state directory.
Only light modules are imported on the fast path (json, os, sqlite3); the graph package (tree-sitter) is imported only
to refresh a stale file.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

SOURCE_EXT = {".cs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".php"}
MIN_LINES = 300
MIN_BYTES = 3000          # below this a file cannot reach MIN_LINES at any sane line length: skip without opening the DB
BUDGET_MS = 300
OUTLINE_MAX_TOKENS = 600  # hard cap of the outline text
SIG_MAX = 90
MAX_OUTLINE_SHARE = 0.25  # outline must stay below this share of the file, else the hook gives no gain: pass through
STATE_TTL = 3 * 86400


def tokens(s: str) -> int:
    return -(-len(s) // 4)


def _int_env(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def find_db(start: Path) -> Path | None:
    env = os.environ.get("VETGATE_GRAPH_DB")
    if env:
        return Path(env) if Path(env).is_file() else None
    for d in [start, *start.parents]:
        p = d / ".vetgate" / "graph.db"
        if p.is_file():
            return p
    return None


def project_root(db: Path) -> Path:
    env = os.environ.get("VETGATE_GRAPH_ROOT")
    return Path(env).resolve() if env else db.parent.parent


def state_file(session_id: str) -> Path:
    base = Path(os.environ.get("VETGATE_GRAPH_HOOK_STATE") or (Path(os.environ.get("TEMP") or "/tmp") / "vetgate-graph-hook"))
    return base / (hashlib.sha1(session_id.encode()).hexdigest()[:16] + ".txt")


def already_denied(sf: Path, key: str) -> bool:
    try:
        return key in sf.read_text(encoding="utf-8").split("\n")
    except OSError:
        return False


def mark_denied(sf: Path, key: str) -> None:
    sf.parent.mkdir(parents=True, exist_ok=True)
    with open(sf, "a", encoding="utf-8") as fh:
        fh.write(key + "\n")
    try:   # opportunistic cleanup of old session files
        now = time.time()
        for p in sf.parent.iterdir():
            if now - p.stat().st_mtime > STATE_TTL:
                p.unlink()
    except OSError:
        pass


def refresh(db_path: Path, root: Path, rel: str, deadline: float) -> bool:
    """Incremental update of one file. SQL work is interruptible: past the deadline the transaction is rolled back.
    True when the file was updated in time."""
    if time.perf_counter() > deadline:
        return False
    from .graph.store import Graph   # heavy import (tree-sitter), only for stale files
    if time.perf_counter() > deadline:
        return False
    g = Graph(root, create=False, db=db_path)
    try:
        g.db.set_progress_handler(lambda: 1 if time.perf_counter() > deadline else 0, 2000)
        g.update([rel])
        g.db.set_progress_handler(None, 0)
        g.db.commit()
        return True
    except Exception:
        try:
            g.db.rollback()
        except Exception:
            pass
        return False
    finally:
        try:
            g.db.close()
        except Exception:
            pass


def outline_text(con: sqlite3.Connection, fid: int, rel: str, nlines: int, max_tokens: int = OUTLINE_MAX_TOKENS) -> str | None:
    rows = con.execute(
        "SELECT s.kind,s.name,s.start,s.end,s.sig,s.is_test,p.name,p.kind FROM symbols s LEFT JOIN symbols p ON p.id=s.parent "
        "WHERE s.file_id=? ORDER BY s.start, s.end DESC", (fid,)).fetchall()
    lines = []
    for kind, name, st, en, sig, is_test, pn, pk in rows:
        q = f"{pn}.{name}" if pn and pk in ("class", "iface", "struct", "trait", "enum", "record") else name
        tail = (sig[1:] if sig[:1] == "" else sig) if sig else ""   # same rule as graph.query._sym
        if len(tail) > SIG_MAX:
            tail = tail[:SIG_MAX - 3] + "..."
        k = "test" if is_test and kind == "method" else kind
        lines.append(f"{st}-{en} {k} {q}{tail}")
    if not lines:
        return None
    head = f"outline {rel} {nlines}L. Read offset/limit for the part you need; a second plain Read returns the whole file."
    used = tokens(head) + 1
    keep = []
    for ln in lines:
        c = tokens(ln) + 1
        if used + c + 12 > max_tokens and keep:
            break
        used += c
        keep.append(ln)
    if len(keep) < len(lines):
        keep.append(f"+{len(lines) - len(keep)} more symbols (re-Read for the whole file)")
    return "\n".join([head] + keep)


def decide(payload: dict, t0: float | None = None) -> str | None:
    """Return the deny reason (outline) or None for silent pass-through. Raises on unexpected errors (main swallows them)."""
    t0 = time.perf_counter() if t0 is None else t0
    if os.environ.get("VETGATE_GRAPH_HOOK") == "0":
        return None
    if payload.get("tool_name") != "Read":
        return None
    ti = payload.get("tool_input") or {}
    if ti.get("offset") is not None or ti.get("limit") is not None:
        return None
    fp = ti.get("file_path")
    sid = payload.get("session_id")
    if not fp or not sid or Path(fp).suffix.lower() not in SOURCE_EXT:
        return None
    path = Path(fp)
    st = os.stat(path)
    min_lines = _int_env("VETGATE_GRAPH_HOOK_MIN_LINES", MIN_LINES)
    if st.st_size < min(MIN_BYTES, min_lines * 10):
        return None
    db_path = find_db(path.resolve().parent)
    if db_path is None:
        return None
    root = project_root(db_path)
    try:
        rel = path.resolve().relative_to(root).as_posix()
    except ValueError:
        return None
    sf = state_file(sid)
    if already_denied(sf, rel):
        return None
    con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    try:
        row = con.execute("SELECT id,mtime_ns,size,nlines FROM files WHERE path=?", (rel,)).fetchone()
        if row is None:
            return None
        if (row[1], row[2]) != (st.st_mtime_ns, st.st_size):
            con.close()
            deadline = t0 + _int_env("VETGATE_GRAPH_HOOK_BUDGET_MS", BUDGET_MS) / 1000
            if not refresh(db_path, root, rel, deadline):
                return None
            con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
            row = con.execute("SELECT id,mtime_ns,size,nlines FROM files WHERE path=?", (rel,)).fetchone()
            if row is None or (row[1], row[2]) != (st.st_mtime_ns, st.st_size):
                return None
        fid, _, size, nlines = row
        if nlines < min_lines:
            return None
        text = outline_text(con, fid, rel, nlines)
    finally:
        con.close()
    if text is None or tokens(text) > MAX_OUTLINE_SHARE * (size / 4):
        return None
    mark_denied(sf, rel)
    return text


def main() -> int:
    t0 = time.perf_counter()
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        reason = decide(payload, t0)
    except BaseException:   # never fail the Read because of the hook
        return 0
    if reason:
        sys.stdout.write(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
