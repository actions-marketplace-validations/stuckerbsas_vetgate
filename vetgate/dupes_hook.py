"""Claude Code PreToolUse hook for Write / Edit / MultiEdit (`vetgate-dupes-hook`): stop a copy of an existing helper
BEFORE it lands in the repo.

The edit is applied in memory; every function it adds (a name the file did not have) is looked up in the near-duplicate
index (`.vetgate/dupes.db`, built by `vetgate dupes build`). A match at or above the threshold denies the edit ONCE,
with the existing function's location as the reason: the model reuses it, or repeats the same edit, which then goes
through (an intended copy is never blocked twice).

Silent pass-through (no output, exit 0) for: hook disabled, other tools, unsupported / test / generated files, no index,
no new function, no match, already denied once for that function, and ANY error.

Env: VETGATE_DUPES_HOOK=0 disables; VETGATE_DUPES_MIN_SIM (default 0.9); VETGATE_DUPES_HOOK_STATE overrides the state
directory. Files the model edited are re-indexed on the next call (their size / mtime changed), so later copies of a
helper written in the same session are caught too.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import time
from pathlib import Path

STATE_TTL = 3 * 86400


def _state(session_id: str) -> Path:
    base = Path(os.environ.get("VETGATE_DUPES_HOOK_STATE") or (Path(os.environ.get("TEMP") or "/tmp") / "vetgate-dupes-hook"))
    return base / (hashlib.sha1(session_id.encode()).hexdigest()[:16] + ".txt")


def _lines(sf: Path) -> list[str]:
    try:
        return sf.read_text(encoding="utf-8").split("\n")
    except OSError:
        return []


def _append(sf: Path, line: str):
    sf.parent.mkdir(parents=True, exist_ok=True)
    with open(sf, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
    try:
        now = time.time()
        for p in sf.parent.iterdir():
            if now - p.stat().st_mtime > STATE_TTL:
                p.unlink()
    except OSError:
        pass


def log_event(root: Path, rec: dict):
    """Local usage log (`<root>/.vetgate/dupes-log.jsonl`): what the hook stopped and what the model did next.
    Read by `vetgate dupes stats`. Never leaves the machine."""
    if os.environ.get("VETGATE_DUPES_LOG") == "0":
        return
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **rec}
    d = root / ".vetgate"
    p = d / "dupes-log.jsonl"
    try:
        if d.is_symlink() or p.is_symlink():          # a planted link must not redirect the append elsewhere
            return
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(p, flags, 0o644)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:                                   # logging never changes the hook's decision
        pass


def apply_edit(tool: str, ti: dict, before: str | None) -> str | None:
    """The file content after the edit, or None when it cannot be reproduced exactly."""
    if tool == "Write":
        return ti.get("content")
    if before is None:
        return None
    edits = ti.get("edits") if tool == "MultiEdit" else [ti]
    text = before
    for e in edits or []:
        old, new = e.get("old_string"), e.get("new_string")
        if old is None or new is None or old not in text:
            return None
        text = text.replace(old, new) if e.get("replace_all") else text.replace(old, new, 1)
    return text


def decide(payload: dict) -> str | None:
    if os.environ.get("VETGATE_DUPES_HOOK") == "0":
        return None
    tool = payload.get("tool_name")
    if tool not in ("Write", "Edit", "MultiEdit"):
        return None
    ti = payload.get("tool_input") or {}
    fp, sid = ti.get("file_path"), payload.get("session_id")
    if not fp or not sid:
        return None
    from . import dupes as D
    path = Path(fp).resolve()
    if not D.lang_for(path.name):
        return None
    root = D.find_root(path.parent)
    if root is None:
        return None
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        return None
    if D.is_test(rel):
        return None
    before = path.read_text(encoding="utf-8", errors="replace") if path.is_file() else None
    after = apply_edit(tool, ti, before)
    if after is None:
        return None
    fresh = D.new_functions(rel, before.encode("utf-8") if before is not None else None, after.encode("utf-8"))
    if not fresh:
        return None
    sf = _state(sid)
    seen = _lines(sf)
    store = D.Store(root)
    try:
        touched = [l[2:] for l in seen if l.startswith("e ")]
        if touched:
            store.refresh(sorted(set(touched)))     # helpers written earlier in this session are matched too
        min_sim = float(os.environ.get("VETGATE_DUPES_MIN_SIM") or D.MIN_SIM_DEFAULT)
        msgs = []
        sess = hashlib.sha1(sid.encode()).hexdigest()[:12]
        for f in fresh:
            key = f"d {rel}::{f.name}"
            if key in seen:
                log_event(root, {"event": "repeat", "session": sess, "file": rel, "name": f.name})   # the model insisted
                continue
            hits = store.query(f, min_sim, exclude=lambda g, f=f: g["path"] == rel and g["name"] == f.name)
            if hits:
                s, g = hits[0]
                log_event(root, {"event": "deny", "session": sess, "file": rel, "name": f.name, "match_file": g["path"],
                                 "match_name": g["name"], "match_line": g["line"], "sim": round(s, 3)})
                msgs.append((key, f"`{f.name}` repeats `{g['name']}` in {g['path']}:{g['line']}-{g['end']} "
                                  f"({int(s * 100)}% the same logic)."))
    finally:
        store.close()
    _append(sf, f"e {rel}")
    if not msgs:
        return None
    for key, _ in msgs:
        _append(sf, key)
    return ("vetgate: this edit adds a copy of a function the repo already has.\n" + "\n".join(m for _, m in msgs) +
            "\nReuse it: call it, or move it to a shared helper both can call. If the copy is intended, repeat the same "
            "edit and it goes through.")


def warn_after(path: Path, before: bytes | None, session_id: str) -> str | None:
    """Post-hoc version for files written by a Bash command (bash_hook.py): the write already happened, so it can only
    warn. `before` is the file at HEAD (None when untracked). Shares this hook's per-session state: a copy is reported
    once per session, whichever tool wrote it, and the file is re-indexed on the next call."""
    if os.environ.get("VETGATE_DUPES_HOOK") == "0" or not session_id:
        return None
    from . import dupes as D
    path = path.resolve()
    if not D.lang_for(path.name):
        return None
    root = D.find_root(path.parent)
    if root is None:
        return None
    try:
        rel = path.relative_to(root).as_posix()
        after = path.read_bytes()
    except (ValueError, OSError):
        return None
    if D.is_test(rel):
        return None
    fresh = D.new_functions(rel, before, after)
    if not fresh:
        return None
    sf = _state(session_id)
    seen = _lines(sf)
    sess = hashlib.sha1(session_id.encode()).hexdigest()[:12]
    msgs = []
    store = D.Store(root)
    try:
        touched = [l[2:] for l in seen if l.startswith("e ") and l[2:] != rel]
        if touched:
            store.refresh(sorted(set(touched)))
        min_sim = float(os.environ.get("VETGATE_DUPES_MIN_SIM") or D.MIN_SIM_DEFAULT)
        for f in fresh:
            key = f"d {rel}::{f.name}"
            if key in seen:
                continue
            hits = store.query(f, min_sim, exclude=lambda g, f=f: g["path"] == rel and g["name"] == f.name)
            if hits:
                s, g = hits[0]
                log_event(root, {"event": "warn", "session": sess, "file": rel, "name": f.name, "match_file": g["path"],
                                 "match_name": g["name"], "match_line": g["line"], "sim": round(s, 3)})
                msgs.append((key, f"`{f.name}` repeats `{g['name']}` in {g['path']}:{g['line']}-{g['end']} "
                                  f"({int(s * 100)}% the same logic)."))
    finally:
        store.close()
    _append(sf, f"e {rel}")
    for key, _ in msgs:
        _append(sf, key)
    if not msgs:
        return None
    return (f"vetgate {path.name}: WARN duplicate helper (written by a shell command, not blocked).\n" +
            "\n".join(m for _, m in msgs) + "\nReuse it: call it, or move it to a shared helper both can call.")


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        reason = decide(payload)
    except BaseException:   # never fail an edit because of the hook
        return 0
    if reason:
        sys.stdout.write(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason}}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
