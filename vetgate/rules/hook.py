"""Claude Code PreToolUse hook (Read|Edit|Write|MultiEdit): rules on demand.

Adds to the agent's context only the rule traps that apply to the file it opens or edits (`vetgate rules for`), each
trap once per session. Never blocks: any error means silence. Installed by `vetgate init --rules-on-demand`.

Silent when the rule files are in `.claude/rules/`: Claude Code already loads those whole, a trap would be a copy.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from . import ondemand as O


def _root(p: Path) -> Path | None:
    for d in [p, *p.parents]:
        if (d / O.AGENT_DIR).is_dir() or (d / ".git").exists():
            return d
    return None


def context_for(payload: dict) -> str:
    if payload.get("tool_name") not in ("Read", "Edit", "Write", "MultiEdit"):
        return ""
    fp = (payload.get("tool_input") or {}).get("file_path")
    if not fp:
        return ""
    cwd = Path(payload.get("cwd") or ".")
    f = Path(fp) if Path(fp).is_absolute() else cwd / fp
    root = _root(f.parent.resolve())
    if root is None or not (root / O.AGENT_DIR).is_dir():
        return ""
    try:
        rel = f.resolve().relative_to(root).as_posix()
    except ValueError:
        return ""
    if rel.startswith(O.AGENT_DIR + "/"):
        return ""
    rules = O.load_index(root, O.AGENT_DIR, build_if_stale=False)
    if rules is None:   # building scans the whole repo: done in the background, this call stays silent
        _build_in_background(root)
        return ""
    res = O.for_file(rules, rel, 3)
    if not any(t for _, t, _ in res):
        return ""
    sid = str(payload.get("session_id") or "")
    state = root / ".vetgate" / "rules-seen" / (hashlib.sha1(sid.encode()).hexdigest()[:16] + ".txt") if sid else None
    seen = set(state.read_text(encoding="utf-8").split()) if state and state.is_file() else set()
    new = []
    for r, traps, n in res:
        keep = [(ti, t) for ti, t in traps if f"{r.path}#{ti}" not in seen]
        if keep:
            new.append((r, keep, n))
    if not new:
        return ""
    if state:
        try:
            state.parent.mkdir(parents=True, exist_ok=True)
            with state.open("a", encoding="utf-8") as fh:
                fh.write("".join(f"{r.path}#{ti}\n" for r, keep, _ in new for ti, _ in keep))
        except OSError:
            pass
    return "vetgate rules on demand (only what applies to this file):\n" + O.render(new, rel)


def _build_in_background(root: Path) -> None:
    import os
    import subprocess
    import time
    lock = root / ".vetgate" / "rules-index.building"
    try:
        if lock.is_file() and time.time() - lock.stat().st_mtime < 900:
            return
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_text(str(os.getpid()), encoding="utf-8")
        pkg = str(Path(__file__).resolve().parents[2])
        env = {**os.environ, "PYTHONPATH": pkg + os.pathsep + os.environ.get("PYTHONPATH", "")}
        safe = ["-P"] if sys.version_info >= (3, 11) else []
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
        subprocess.Popen([sys.executable, *safe, "-m", "vetgate", "rules", "index", "--root", str(root), "--rules-dir", O.AGENT_DIR],
                         cwd=pkg, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=flags, start_new_session=os.name != "nt")
    except OSError:
        pass


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        text = context_for(payload)
    except Exception:  # noqa: BLE001 - a hook must never break the agent's tool call
        return 0
    if text:
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
        sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": text}},
                                    ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
