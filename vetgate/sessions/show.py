"""Drill into one session around a message index, re-reading the (local) transcript, redacted and budgeted."""
from __future__ import annotations

import sqlite3

from ..memory.transcript import read_events
from ..memory.util import tok
from .db import connect
from .redact import redact


def _one(ev, i, n=500):
    e = ev[i]
    k = e["k"]
    if k in ("human", "harness", "atext"):
        lab = {"human": "USER", "harness": "PROMPT", "atext": "MODEL"}[k]
        return f"#{i} {lab}: " + " ".join(e["x"].split())[:n]
    inp = e["i"] if isinstance(e["i"], dict) else {}
    arg = inp.get("command") or inp.get("file_path") or inp.get("pattern") or inp.get("path") or inp.get("description") or ""
    r = e["r"]
    res = ""
    if r:
        res = (" -> ERROR " if r["err"] else " -> ") + " ".join(r["x"].split())[:220]
    return f"#{i} TOOL {e['n']}: {' '.join(str(arg).split())[:200]}{res}"


def show(db: str, sid_prefix: str, around: int = 0, max_tokens: int = 800, span: int = 6) -> str:
    c = connect(db, create=False)
    c.row_factory = sqlite3.Row
    rows = c.execute("SELECT * FROM sessions WHERE sid LIKE ?", (sid_prefix + "%",)).fetchall()
    c.close()
    if not rows:
        raise ValueError(f"no session {sid_prefix}")
    if len(rows) > 1:
        raise ValueError(f"ambiguous prefix {sid_prefix}: {len(rows)} sessions")
    s = rows[0]
    meta, ev = read_events(s["path"])
    if not ev:
        return f"[session {s['sid'][:6]}: no events]"
    around = max(0, min(around, len(ev) - 1))
    head = f"[session {s['sid'][:6]} {s['first'][:10]} {s['kind']} events={len(ev)} showing #{around} +-{span}; transcript local, redacted]"
    lines = [head]
    for i in sorted(range(max(0, around - span), min(len(ev), around + span + 1)), key=lambda x: (abs(x - around), x)):
        lines.append(_one(ev, i, 700 if i == around else 300))
    body = lines[1:]
    body.sort(key=lambda l: int(l[1:].split()[0]))
    text = redact("\n".join([head, *body]))
    while tok(text) > max_tokens and len(body) > 1:
        far = max(range(len(body)), key=lambda j: abs(int(body[j][1:].split()[0]) - around))
        body.pop(far)
        text = redact("\n".join([head, *body]))
    return text[: max_tokens * 4] if tok(text) > max_tokens else text
