"""PostToolUse (Edit|Write|MultiEdit) graph refresh. Zero output, stdlib only, errors swallowed: queues the edited file for the
detached worker (vetgate.graph.bg) and returns; the hook itself never waits for the update (budget ~300 ms is the hook's own latency).
Used by vetgate/hook.py (touch) and standalone as `python -m vetgate.graph.posthook` (reads the hook payload on stdin)."""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

SKIP = {"node_modules", ".git", "bin", "obj", "dist", "build", ".next", ".vetgate", "out", "target", "vendor", "__pycache__"}


def touch(path) -> bool:
    """Queue `path` for a graph refresh if its repo has a graph DB. True when queued."""
    try:
        from . import bg
        p = Path(path)
        from .adapters import BY_EXT   # registry only: grammars load lazily
        if p.suffix.lower() not in BY_EXT:
            return False
        root = bg.find_root(p.parent)
        if root is None:
            return False
        rel = os.path.relpath(os.path.abspath(p), root).replace("\\", "/")
        if rel.startswith("..") or any(x in SKIP for x in rel.split("/")[:-1]):
            return False
        bg.request(root, [rel])
        return True
    except Exception:  # noqa: BLE001
        return False


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        ti = payload.get("tool_input") or {}
        raw = ti.get("file_path") or (payload.get("tool_response") or {}).get("filePath")
        if isinstance(raw, str) and raw:
            touch(raw)
    except Exception:  # noqa: BLE001
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
