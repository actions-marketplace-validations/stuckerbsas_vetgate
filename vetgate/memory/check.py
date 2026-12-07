"""Re-verify anchors and expiry. An item is loadable only while everything it was tied to still holds."""
from __future__ import annotations

import subprocess
from datetime import timedelta

from .anchors import abs_path, block_hash
from .store import Store
from .util import iso, parse_ts, read_text, sha


def expired(it, now) -> bool:
    last = parse_ts(it.last)
    return bool(it.ttl and last and now > last + timedelta(days=it.ttl))


def _commit_ok(root: str, sha_: str):
    try:
        r = subprocess.run(["git", "-C", root or ".", "cat-file", "-t", sha_], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0 and ("not a git repository" in r.stderr or "cannot change" in r.stderr):
        return None
    return r.returncode == 0


def check_anchor(an: dict, root: str, override: str | None):
    """-> (ok: bool|None, reason, text_of_file|None). Mutates `an` when a block moved or only other lines changed."""
    if "commit" in an:
        ok = _commit_ok(override or root, an["commit"])
        return ok, ("" if ok is not False else f"commit-missing:{an['commit']}"), None
    fp = abs_path(an, root, override)
    text = read_text(fp)
    if text is None:
        return False, f"missing:{an['f']}", None
    h = sha(text)
    if "l" not in an:
        return (h == an["h"]), ("" if h == an["h"] else f"changed:{an['f']}"), text
    lines = text.split("\n")
    a, b = an["l"]
    if block_hash(lines[a - 1:b]) == an["lh"]:
        an["h"] = h                      # other parts of the file changed; the anchored block did not
        return True, "", text
    n = b - a + 1
    first = an.get("first", "")
    for i, ln in enumerate(lines):       # relocate: the block may have moved
        if first and ln.strip()[:80] == first and block_hash(lines[i:i + n]) == an["lh"]:
            an["l"], an["h"] = [i + 1, i + n], h
            return True, "", text
    return False, f"changed:{an['f']}:{a}-{b}", text


def verify_lits(it, texts: dict) -> bool:
    """Code evidence: literals the claim names are present in the anchored code (range-wise for per-anchor literals)."""
    tot = hit = 0
    for an in it.anchors:
        lits = an.get("lits")
        if lits and an.get("f") in texts and "l" in an:
            blk = "\n".join(texts[an["f"]].split("\n")[an["l"][0] - 1:an["l"][1]])
            tot += 1
            hit += any(x in blk for x in lits)
    return bool(tot) and hit / tot >= 0.7


def run_check(store: Store, now, root: str | None = None) -> dict:
    res = {"ok": 0, "stale": 0, "newly_stale": 0, "recovered": 0, "expired": 0, "upgraded": 0, "unverifiable_commit": 0}
    for it in store.items.values():
        if it.status == "rejected":
            continue
        reason, texts = "", {}
        for an in it.anchors:
            ok, why, text = check_anchor(an, it.root, root)
            if ok is None:
                res["unverifiable_commit"] += 1
            elif not ok and not reason:
                reason = why
            if text is not None and an.get("f"):
                texts[an["f"]] = text
        if not reason and expired(it, now):
            reason = "expired"
            res["expired"] += 1
        if not reason and it.status == "proposed" and it.via == "det" and it.origin.get("who") == "model" and it.key.startswith("nav:") \
                and verify_lits(it, texts):
            it.status, it.ev = "confirmed", "code"
            res["upgraded"] += 1
        if reason and not it.stale:
            res["newly_stale"] += 1
        if not reason and it.stale:
            res["recovered"] += 1
        it.stale = reason
        res["stale" if reason else "ok"] += 1
    store.meta["checked"] = iso(now)
    return res
