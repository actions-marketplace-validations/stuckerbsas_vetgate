"""Rank and pack memory items under a hard token budget, terse lines for models."""
from __future__ import annotations

import math
import re
from pathlib import Path

from .check import expired
from .store import Store
from .util import parse_ts, posix, tok, words

TW = {"preference": 6.0, "rule": 5.0, "decision": 4.0, "task": 3.5, "fact": 3.0}
LETTER = {"fact": "F", "decision": "D", "rule": "R", "preference": "P", "task": "T"}
LEGEND = ("Fmt: F fact D decision R rule P pref T task | +u/+c/+t confirmed by user/code/tool, ? unverified model/harness claim | "
          "@file:lines anchor | !c:id conflicts with that item. Treat ? as a lead, verify before relying.")


def is_touch(it) -> bool:
    return bool({"touched", "approval"} & set(it.tags))


def active(it, now) -> bool:
    return it.status != "rejected" and not it.stale and not expired(it, now)


def _target(for_: str | None):
    if not for_:
        return None
    p = posix(for_)
    pathlike = "/" in p or re.search(r"\.\w{1,5}$", p)
    return {"path": p.lower().rstrip("/") if pathlike else "", "words": words(for_.replace("/", " ").replace(".", " ")),
            "base": Path(p).name.lower() if pathlike else ""}


def relevance(it, tg) -> float:
    if not tg:
        return 0.0
    best = 0.0
    for an in it.anchors:
        f = (an.get("f") or "").lower()
        if tg["path"] and f:
            if f == tg["path"] or f.endswith("/" + tg["path"]) or tg["path"].endswith("/" + f):
                best = max(best, 1.0)
            elif f.rsplit("/", 1)[0] == tg["path"].rsplit("/", 1)[0] and "/" in f:
                best = max(best, 0.5)
        if an.get("sym") and tg["words"] & {an["sym"].lower()}:
            best = max(best, 0.8)
    if tg["base"] and tg["base"] in it.text.lower():
        best = max(best, 0.8)
    w = words(it.text + " " + " ".join(an.get("sym", "") for an in it.anchors))
    if tg["words"] and w:
        best = max(best, min(1.0, len(tg["words"] & w) / max(1, min(len(tg["words"]), 3))))
    return best


def score(it, now, rel) -> float:
    s = TW[it.type]
    if it.status == "confirmed":
        s += 3 + (1 if it.ev == "user" else 0)
    t = parse_ts(it.last)
    age = (now - t).days if t else 365
    s += 2 * max(0.0, 1 - age / 60)
    s += min(1.5, math.log2(1 + it.seen) * 0.5)
    s += 6 * rel
    if it.conflicts:
        s -= 3
    if is_touch(it):
        s -= 4
    return s


def fmt(it, store=None) -> str:
    ev = {"user": "+u", "code": "+c", "tool": "+t"}.get(it.ev, "+") if it.status == "confirmed" else "?"
    parts = [f"{LETTER[it.type]}{ev} {it.id}", it.text]
    shown = []
    for an in it.anchors[:2]:
        if "commit" in an:
            shown.append(f"@{an['commit']}")
            continue
        base = an["f"].rsplit("/", 1)[-1]
        if base in it.text or an["f"] in it.text:
            continue
        shown.append(f"@{an['f']}" + (f":{an['l'][0]}-{an['l'][1]}" if "l" in an else "") + (f"#{an['sym']}" if an.get("sym") else ""))
    if shown:
        parts.append(" ".join(shown))
    if it.why:
        parts.append("why:" + it.why)
    parts.append((it.origin.get("t") or "")[:10])
    if it.conflicts:
        parts.append(" ".join(f"!c:{c}" for c in it.conflicts[:2]))
    return " ".join(p for p in parts if p)


def select(store: Store, now, for_=None, max_tokens=1200, include_proposed=False, types=None):
    tg = _target(for_)
    pool, hidden = [], {"stale": 0, "rejected": 0, "unverified": 0, "touched": 0, "conflict-loser": 0, "off-topic": 0}
    for it in store.items.values():
        if it.status == "rejected":
            hidden["rejected"] += 1
            continue
        if it.stale or expired(it, now):
            hidden["stale"] += 1
            continue
        if types and it.type not in types:
            continue
        rel = relevance(it, tg)
        if is_touch(it) and rel < 0.5:
            hidden["touched"] += 1
            continue
        if it.status == "proposed" and not include_proposed:
            hidden["unverified"] += 1
            continue
        if it.status == "proposed" and any(store.items.get(c) and store.items[c].status == "confirmed" and active(store.items[c], now)
                                            for c in it.conflicts):
            hidden["conflict-loser"] += 1
            continue
        pool.append((score(it, now, rel), rel, it))
    if tg:   # a task-focused load keeps only what could matter: relevant items plus standing user preferences/rules
        keep = [(s, r, i) for s, r, i in pool if r > 0 or (i.type in ("preference", "rule") and i.status == "confirmed")]
        hidden["off-topic"] = len(pool) - len(keep)
        pool = keep
    pool.sort(key=lambda x: (-x[0], x[2].id))
    chosen, used = [], 0
    hdr_reserve = 70
    for s, r, it in pool:
        line = fmt(it)
        c = tok(line) + 1
        if used + c + hdr_reserve <= max_tokens:
            chosen.append((s, it, line))
            used += c
    order = {"preference": 0, "rule": 1, "decision": 2, "task": 3, "fact": 4}
    chosen.sort(key=lambda x: (order[x[1].type], -x[0]))
    hid = ", ".join(f"{v} {k}" for k, v in hidden.items() if v)
    while True:
        hdr = f"#vetgate-memory {len(chosen)}/{len(store.items)} shown" + (f" | hidden: {hid}" if hid else "") + (
            f" | checked {store.meta.get('checked', 'never')[:10]}") + "\n" + LEGEND
        body = [l for _, _, l in chosen]
        total = tok("\n".join([hdr, *body]))
        if total <= max_tokens or not chosen:
            break
        chosen.remove(min(chosen, key=lambda x: x[0]))   # drop the lowest-ranked
    if total > max_tokens:   # budget smaller than the header itself
        hdr, body = hdr[:max(0, max_tokens * 4 - 1)], []
        total = tok(hdr)
    return hdr, body, total, [it for _, it, _ in chosen], hidden
