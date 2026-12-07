"""Language/tool-neutral data model shared by every adapter and the renderer."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Za-z0-9]")


def tokens(s: str) -> int:
    """Token estimate used everywhere: chars/4 (same convention as vetgate graph)."""
    return math.ceil(len(s) / 4)


@dataclass
class Issue:
    """One failure/error/warning. `msg` lines are kept verbatim (minus noise); `frames` are the relevant stack frames."""
    kind: str = "fail"            # fail | error | warn
    file: str = ""
    line: int = 0
    col: int = 0
    name: str = ""                # test name / rule id
    code: str = ""                # CS0103, TS2304, no-unused-vars ...
    msg: list = field(default_factory=list)
    frames: list = field(default_factory=list)   # "file:line in func"
    project: str = ""

    def loc(self) -> str:
        if not self.file:
            return ""
        return f"{self.file}:{self.line}" if self.line else self.file


@dataclass
class Parsed:
    tool: str
    counts: str = ""              # "3 failed, 1255 passed"
    failures: list = field(default_factory=list)   # list[Issue]
    warnings: list = field(default_factory=list)   # list[Issue]
    notes: list = field(default_factory=list)      # extra verbatim lines worth keeping (e.g. "Build FAILED.")
    ok: bool | None = None        # adapter's own verdict (None = trust exit code)
    confident: bool = True        # False -> caller falls back to generic when there is nothing to show


def clean(text: str) -> str:
    """Strip ANSI, resolve carriage-return progress redraws (last segment wins), normalise newlines, drop BOM."""
    text = ANSI_RE.sub("", text).replace("\ufeff", "")
    out = []
    for raw in text.replace("\r\n", "\n").split("\n"):
        if "\r" in raw:
            segs = [s for s in raw.split("\r") if s.strip()]
            raw = segs[-1] if segs else ""
        out.append(raw.rstrip())
    return "\n".join(out)


def relpath(p: str, cwd: str | None = None) -> str:
    """Forward slashes, relative to cwd when the path is under it (saves tokens on absolute Windows paths)."""
    import os
    p = p.strip().strip('"')
    cwd = (cwd or os.getcwd()).replace("\\", "/").rstrip("/")
    q = p.replace("\\", "/")
    if len(cwd) > 1 and q.lower().startswith(cwd.lower() + "/"):
        q = q[len(cwd) + 1:]
    return q


def is_lib(path: str) -> bool:
    q = path.replace("\\", "/").lower()
    return any(m in q for m in ("site-packages/", "/lib/python", "/python3", "node_modules/", "<frozen", "/usr/lib/", "/lib/node", "node:internal", "/_pytest/", "/pluggy/"))
