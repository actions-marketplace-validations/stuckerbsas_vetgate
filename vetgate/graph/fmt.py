"""Model-oriented rendering. Items are language-neutral; three layouts (A inline paths, B file legend, C legend + grouping).
One line per item, `F<n>` ids for files (paths printed once), budget in tokens (chars/4), truncation marker with the way to get more."""
from __future__ import annotations

import json
import math
import re

STYLES = ("a", "b", "c")
DEFAULT_STYLE = "c"
# r resolved, i through an interface with one implementation, m through an interface with several, h heuristic (unique name), a ambiguous
MARK = {"h": "~", "a": "?", "r": "", "i": "^", "m": "^?"}
MAX_REFS = 6
USED_F = re.compile(r"^@F(\d+)$|(?<![\w=])F(\d+):", re.M)   # `@F3` group line, or `F3:` in a ref / style-b line
ENRICH = None   # optional per-item rewriter (fresh.enricher: `--fmt sig`); items may carry `at`=(path, exact line) and `x`=extra line


def tokens(s: str) -> int:
    return math.ceil(len(s) / 4)


def head(sym) -> str:
    """kind qname(params) -- the signature without repeating the bare name."""
    sig = sym.get("sig") or sym["name"]
    tail = sig[len(sym["name"]):] if sig.startswith(sym["name"]) else ""
    return f"{sym['kind']} {sym['qname']}{tail}"


def item(sym, tail="", ins=None, outs=None, text=None):
    return {"path": sym["path"], "s": sym["start"], "e": sym["end"], "head": text or head(sym), "tail": tail, "in": ins or [], "out": outs or []}


def raw(label, conf="r"):
    """A reference that is already text (a table, a verb): printed as is, with the evidence mark."""
    return {"path": None, "label": label, "conf": conf, "line": None, "raw": True}


def ref(sym, label=None, conf="r", line=None):
    """A reference to another symbol (or an unresolved name when sym is None)."""
    return {"path": sym["path"] if sym else None, "label": label or (sym["qname"] if sym else "?"), "conf": conf, "line": line}


def marker(left, max_tokens):
    return f"+{left} more (--max-tokens {max(max_tokens * 2, 1600)} or narrow the query)"


def clip(line, max_tokens):
    return line if tokens(line) <= max_tokens else line[:max(0, max_tokens * 4 - 4)] + "..."


def render(items, style=DEFAULT_STYLE, max_tokens=800, header=None, extra_lines=None, footer=None) -> str:
    """Hard budget: the whole answer (legend, header, footer, truncation marker included) stays <= max_tokens."""
    style = style if style in STYLES else DEFAULT_STYLE
    if ENRICH:
        items = [ENRICH(i) for i in items]
    fid: dict[str, int] = {}

    def F(p):
        if p not in fid:
            fid[p] = len(fid) + 1
        return f"F{fid[p]}"

    if style == "c":   # group by file, first appearance order; project-less lines first
        order = []
        for it in items:
            if it["path"] not in order:
                order.append(it["path"])
        items = sorted(items, key=lambda it: (it["path"] is not None, order.index(it["path"])))

    def rr(r, here):
        m = MARK.get(r["conf"], "")
        if r.get("raw"):
            return f"{m}{r['label']}"
        if r["path"] is None:
            return f"?{r['label']}"
        if style == "a":
            return f"{m}{r['path']}:{r['label']}"
        if style == "c" and r["path"] == here:
            return f"{m}{r['label']}"
        return f"{m}{F(r['path'])}:{r['label']}"

    def refs(rs, here, arrow):
        if not rs:
            return ""
        shown = ",".join(rr(r, here) for r in rs[:MAX_REFS])
        more = f",+{len(rs) - MAX_REFS}" if len(rs) > MAX_REFS else ""
        return f" {arrow} {shown}{more}"

    top = ([header] if header else []) + list(extra_lines or [])
    foot = list(footer or [])
    used = sum(tokens(h) + 1 for h in top + foot)
    lines, prev, n = [], None, 0
    for i, it in enumerate(items):
        snap = dict(fid)
        pre = ""
        if not it["path"]:
            line = f"{it['head']}{it['tail']}"
        elif style == "a":
            line = f"{it['path']}:{it['s']}-{it['e']} {it['head']}{it['tail']}"
        elif style == "b":
            line = f"{F(it['path'])}:{it['s']}-{it['e']} {it['head']}{it['tail']}"
        else:
            if it["path"] != prev:
                pre = f"@{F(it['path'])}"
            line = f"{it['s']}-{it['e']} {it['head']}{it['tail']}"
        line = line.strip() + refs(it["in"], it["path"], "<-") + refs(it.get("mid", []), it["path"], "=>") + refs(it["out"], it["path"], "->")
        for arrow, rs in it.get("ups", []):   # cross-layer extras: ` T w:a,b`, ` @ui F3:x`
            line += refs(rs, it["path"], arrow)
        if it.get("x"):
            line += chr(10) + it["x"]
        legend = sum(tokens(f"F{k}={p}") + 1 for p, k in fid.items()) if style != "a" else 0
        reserve = tokens(marker(len(items) - i - 1, max_tokens)) + 1 if i < len(items) - 1 else 0
        cost = tokens(line) + 1 + (tokens(pre) + 1 if pre else 0)
        if used + cost + legend + reserve > max_tokens:
            if n == 0:    # the first item must still answer something: clip it to what is left
                room = max_tokens - used - legend - reserve - (tokens(pre) + 1 if pre else 0) - 1
                if room < 4:
                    fid.clear(); fid.update(snap)
                    break
                line = clip(line, room)
            else:
                fid.clear(); fid.update(snap)
                break
        if pre:
            lines.append(pre)
            prev = it["path"]
        used += cost
        lines.append(line)
        n += 1
    render.last_n = n
    # legend after the budget: only files a printed line still names (a clipped line may have lost its last `F4:` ref)
    seen = {int(x or y) for x, y in USED_F.findall(chr(10).join(lines))}
    legend_lines = [f"F{k}={p}" for p, k in fid.items() if k in seen] if style != "a" else []
    body = top + legend_lines + lines
    if n < len(items):
        body.append(marker(len(items) - n, max_tokens))
    return chr(10).join(body + foot)


def render_json(obj, max_tokens=800, key="items") -> str:
    """JSON: same budget, applied to the list under `key`."""
    lst = obj[key]
    keep = len(lst)
    while keep > 1 and tokens(json.dumps({**obj, key: lst[:keep]}, separators=(",", ":"))) > max_tokens:
        keep = max(1, keep - max(1, keep // 8))
    out = {**obj, key: lst[:keep]}
    if keep < len(lst):
        out["truncated"] = len(lst) - keep
        out["more"] = f"--max-tokens {max(max_tokens * 2, 1600)}"
    return json.dumps(out, separators=(",", ":"), ensure_ascii=False)
