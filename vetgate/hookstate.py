"""Per-session memory of the post-edit hook: which non-blocking findings the agent has already been shown.

One small JSON file per scope under <VETGATE_HOME or ~/.vetgate>/hook-state/, named by a hash (the session id is
untrusted input and never used as a file name):
  - scope = the Claude Code `session_id` from the hook payload; idle files expire after TTL_SECONDS;
  - no session id: scope = the repository root, reset TTL_SECONDS after it was created.
Content: {"created": ts, "files": {<file>: {"seen": [fingerprint, ...], "blocking": n}}}; fingerprints are the
baseline hashes (path, rule, whitespace-free line, occurrence), so they survive line shifts and hold no code.
Independent of VETGATE_NO_LOG (that only switches off the findings log). Every failure is swallowed: an
unreadable or unwritable state just means every low finding counts as new.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path

TTL_SECONDS = 12 * 3600
MAX_SCOPES = 200
MAX_FILES = 300
MAX_SEEN_PER_FILE = 2000


def state_dir() -> Path:
    from .feedback import home
    return home() / "hook-state"


def file_key(path: Path) -> str:
    return os.path.normcase(str(path.resolve()))


def scope_id(session_id: str | None, repo_root: Path) -> str:
    raw = f"session\0{session_id}" if session_id else f"repo\0{os.path.normcase(str(repo_root.resolve()))}"
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:32]


def _path(scope: str) -> Path:
    return state_dir() / f"{scope}.json"


def load(scope: str, *, by_session: bool, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    try:
        p = _path(scope)
        if not p.is_file() or now - p.stat().st_mtime > TTL_SECONDS:
            return {"created": now, "files": {}}
        data = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
            return {"created": now, "files": {}}
        created = data.get("created")
        if not isinstance(created, (int, float)) or (not by_session and now - created > TTL_SECONDS):
            return {"created": now, "files": {}}
        return data
    except Exception:  # noqa: BLE001
        return {"created": now, "files": {}}


def file_entry(state: dict, key: str) -> tuple[set[str], int]:
    """(seen fingerprints, blocking count at the last report) for one file; tolerant of hand-edited state."""
    entry = (state.get("files") or {}).get(key)
    if not isinstance(entry, dict):
        return set(), 0
    seen = entry.get("seen")
    blocking = entry.get("blocking")
    return ({s for s in seen if isinstance(s, str)} if isinstance(seen, list) else set(),
            blocking if isinstance(blocking, int) else 0)


def update(state: dict, key: str, newly_seen: list[str], blocking: int, now: float | None = None) -> dict:
    now = time.time() if now is None else now
    files = state.setdefault("files", {})
    entry = files.get(key)
    old = entry.get("seen") if isinstance(entry, dict) and isinstance(entry.get("seen"), list) else []
    old = [s for s in old if isinstance(s, str)]
    merged = list(dict.fromkeys(old + list(newly_seen)))
    files.pop(key, None)  # re-insert last: dict order doubles as LRU
    files[key] = {"seen": merged[-MAX_SEEN_PER_FILE:], "blocking": int(blocking), "ts": int(now)}
    while len(files) > MAX_FILES:
        files.pop(next(iter(files)))
    return state


def save(scope: str, state: dict, now: float | None = None) -> None:
    """Atomic write plus pruning of expired / excess scopes. Never raises."""
    now = time.time() if now is None else now
    try:
        d = state_dir()
        d.mkdir(parents=True, exist_ok=True)
        tmp = d / f"{scope}.{os.getpid()}.tmp"
        tmp.write_text(json.dumps(state, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, _path(scope))
        _prune(d, now)
    except Exception:  # noqa: BLE001
        pass


def _prune(d: Path, now: float) -> None:
    entries = []
    for p in d.iterdir():
        try:
            if p.suffix not in (".json", ".tmp"):
                continue
            age = now - p.stat().st_mtime
            if age > TTL_SECONDS or (p.suffix == ".tmp" and age > 60):
                p.unlink(missing_ok=True)
            elif p.suffix == ".json":
                entries.append((p.stat().st_mtime, p))
        except OSError:
            continue
    for _, p in sorted(entries)[:-MAX_SCOPES] if len(entries) > MAX_SCOPES else []:
        try:
            p.unlink(missing_ok=True)
        except OSError:
            pass
