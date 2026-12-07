from __future__ import annotations

import hashlib
import math
import re
from datetime import datetime, timezone
from pathlib import Path

STOP = set("""el la los las de del en y o a un una que es por para con se su al lo como mas pero si no ya este esta
the of to in and or a is are for with on at by it be as from that this not""".split())
WORD = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_\-./]{2,}")


def tok(s: str) -> int:
    """Token estimate used everywhere: chars/4, rounded up."""
    return math.ceil(len(s) / 4)


def words(s: str) -> set[str]:
    return {w for w in (m.lower().strip(".-/") for m in WORD.findall(s)) if len(w) > 2 and w not in STOP}


def jacc(a: set, b: set) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def sha(s: str | bytes, n: int = 10) -> str:
    return hashlib.sha1(s.encode("utf-8") if isinstance(s, str) else s).hexdigest()[:n]


def parse_ts(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def posix(p: str) -> str:
    """C:\a\b, /c/a/b and C:/a/b all become C:/a/b; relative paths keep their shape (posix slashes)."""
    p = p.replace("\\\\", "/").replace("\\", "/")
    m = re.match(r"^/([A-Za-z])/(.*)$", p)
    if m:
        p = f"{m.group(1).upper()}:/{m.group(2)}"
    elif re.match(r"^[a-z]:/", p):
        p = p[0].upper() + p[1:]
    return p


def is_abs(p: str) -> bool:
    return bool(re.match(r"^[A-Za-z]:/", p)) or p.startswith("/")


def under(path: str, root: str) -> str | None:
    """Relative posix path if `path` is inside `root` (case-insensitive on drive paths), else None."""
    a, r = posix(path), posix(root).rstrip("/")
    if a.lower().startswith(r.lower() + "/"):
        return a[len(r) + 1:]
    return None


def read_text(p: Path) -> str | None:
    try:
        return p.read_bytes().decode("utf-8-sig", "replace").replace("\r\n", "\n")
    except OSError:
        return None
