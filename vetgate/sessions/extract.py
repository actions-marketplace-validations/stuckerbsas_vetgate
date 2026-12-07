"""One transcript -> compact, redacted records (docs + file touches) ready to index. Reuses vetgate.memory.transcript."""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..memory.transcript import read_events
from ..memory.util import posix, sha, under
from .redact import cut, redact
from .summarize import build_digest

EDIT_TOOLS = {"Edit": "edit", "MultiEdit": "edit", "Write": "write", "NotebookEdit": "edit"}
SHELL = {"Bash", "PowerShell"}
NO_ERR_DOC = {"Read", "Glob", "Grep", "AskUserQuestion", "ToolSearch", "SendMessage", "TaskStop", "WebSearch", "WebFetch"}
TRIVIAL = {"ls", "cd", "pwd", "echo", "cat", "head", "tail", "sleep", "wc", "true", "which", "type", "dir", "get-content", "get-childitem",
           "test-path", "set-location", "write-output", "write-host", "mkdir", "printf", "date", "whoami", "clear"}
DECISION = re.compile(r"(?i)\b(dale|hacelo|hazlo|mejor|usa[rs]?|us[aá]|decid|quiero|no hagas|nunca|siempre|prefiero|en vez de|instead|always|never|don't|do not|"
                      r"vamos con|andá|proceed|go ahead|approved?|aprobad[oa]|ok,|listo)\b")
SIG_PATH = re.compile(r"[A-Za-z]:[\\/][^\s:\"')]+|(?<!\w)/[\w.\-/]{3,}")
CAP = {"U": 900, "A": 900, "P": 700, "Q": 400, "E": 420, "C": 240}


def sig(text: str) -> str:
    """Normalized error signature: paths, hex/guids and numbers removed; first non-trivial lines only. Redacted first, then cut."""
    t = re.sub(r"^Exit code \d+\s*", "", redact(cut(text.strip())))
    lines = [l.strip() for l in t.split("\n") if l.strip()][:3]
    s = " ".join(lines).lower()
    s = SIG_PATH.sub("P", s)
    s = re.sub(r"\b[0-9a-f]{8}-[0-9a-f-]{27}\b|\b[0-9a-f]{7,}\b", "H", s)
    s = re.sub(r"\d+", "N", s)
    s = re.sub(r"\s+", " ", s)[:160]
    return s if len(re.findall(r"[a-z]{3,}", s)) >= 2 else ""


def _clip(s: str, n: int) -> str:
    s = redact(cut(s.strip()))   # redact the whole string first, slice after
    return s if len(s) <= n else s[: n - 1] + "…"


def _cmd(e) -> str:
    i = e["i"]
    return str(i.get("command") or i.get("cmd") or "")


def _toks(c: str) -> set:
    return set(re.findall(r"[A-Za-z0-9_.\-]{2,}", c.lower()))


def _similar(a: str, b: str) -> bool:
    x, y = _toks(a), _toks(b)
    if not x or not y:
        return False
    return len(x & y) / len(x | y) >= 0.5 or a.split()[:2] == b.split()[:2] and len(a.split()) > 1


_HOME = posix(str(Path.home())).rstrip("/")
_WT = re.compile(r"^(?:wt-[^/]+|[^/]*-wt/[^/]+)/(.+)$")


def _rel(path: str, cwd: str) -> str:
    """Path relative to the session's project when inside it; git worktrees (wt-x/..., foo-wt/x/...) map to the same relative path
    so the same file matches across worktrees; otherwise relative to the home dir, else absolute."""
    p = posix(path)
    if cwd:
        r = under(p, posix(cwd))
        if r is not None:
            return r
    h = under(p, _HOME)
    if h is not None:
        m = _WT.match(h)
        return m.group(1) if m else h
    return p


def _lines(tur) -> tuple[int | None, int | None]:
    try:
        ps = tur.get("structuredPatch") or []
        lo = min(h["newStart"] for h in ps)
        hi = max(h["newStart"] + max(h["newLines"], 1) - 1 for h in ps)
        return lo, hi
    except (AttributeError, KeyError, TypeError, ValueError):
        return None, None


def _exit(text: str) -> str:
    m = re.match(r"Exit code (\d+)", text or "")
    return m.group(1) if m else ""


def extract(path, graph=None) -> dict:
    """-> {meta, docs: [dict], files: [dict]}. Doc: kind U user | Q user answer to a question | A model final answer | P automated prompt |
    E error (+fix) | C command. idx = event index in vetgate.memory.transcript.read_events (used by `show`)."""
    meta, ev = read_events(path)
    cwd = meta["cwd"]
    has_human = any(e["k"] == "human" for e in ev)
    docs: list[dict] = []
    files: list[dict] = []
    turn = 0
    turn_of = []
    for e in ev:
        if e["k"] == "human":
            turn += 1
        turn_of.append(turn)
    # files per turn (for the `files` FTS column)
    edits_by_turn: dict[int, list[str]] = {}
    for i, e in enumerate(ev):
        if e["k"] != "tool":
            continue
        n, inp, r = e["n"], e["i"], e["r"]
        fp = inp.get("file_path") or inp.get("notebook_path") or inp.get("path") if isinstance(inp, dict) else None
        if n in EDIT_TOOLS and fp and not (r and r["err"]):
            rel = _rel(fp, cwd)
            lo, hi = _lines(r["tur"]) if r else (None, None)
            sym = ""
            if graph and lo:
                sym = graph.symbol(posix(fp), lo)
            files.append({"idx": i, "turn": turn_of[i], "path": redact(rel), "op": EDIT_TOOLS[n], "lo": lo, "hi": hi, "sym": sym, "ts": e["t"]})
            edits_by_turn.setdefault(turn_of[i], [])
            if rel not in edits_by_turn[turn_of[i]]:
                edits_by_turn[turn_of[i]].append(rel)
        elif n == "Read" and fp:
            files.append({"idx": i, "turn": turn_of[i], "path": redact(_rel(fp, cwd)), "op": "read", "lo": None, "hi": None, "sym": "", "ts": e["t"]})

    def ftxt(t):
        return " ".join(edits_by_turn.get(t, [])[:10])

    def add(kind, i, text, **kw):
        d = {"kind": kind, "idx": i, "turn": turn_of[i] if i < len(turn_of) else 0, "ts": ev[i]["t"], "text": _clip(text, CAP[kind]),
             "files": "", "fix": "", "ok": None, "sig": "", "meta": {}}
        d.update(kw)
        d["files"] = redact(d["files"])
        docs.append(d)

    first_h = True
    seen_cmd: set = set()
    ncmd = 0
    cmd_cap = 60 if has_human else 15
    last_atext: dict[int, int] = {}
    for i, e in enumerate(ev):
        k = e["k"]
        if k == "human":
            add("U", i, e["x"], files=ftxt(turn_of[i]), meta={"dec": bool(DECISION.search(e["x"][:600]))})
        elif k == "harness" and first_h and not has_human:
            first_h = False
            add("P", i, e["x"], files=ftxt(0))
        elif k == "atext":
            if len(e["x"].strip()) >= 40:
                last_atext[turn_of[i]] = i
        elif k == "tool":
            n, r = e["n"], e["r"]
            if n == "AskUserQuestion" and r and not r["err"]:
                pairs = re.findall(r'"([^"]+)"="([^"]*)"', r["x"])
                add("Q", i, " ; ".join(f"{redact(q)[:160]} => {redact(a)}" for q, a in pairs) or r["x"], files=ftxt(turn_of[i]))
            elif n in SHELL:
                c = _cmd(e)
                key = re.sub(r"\d+", "N", c)[:200]
                if r and r["err"]:
                    ex = _exit(r["x"])
                    if r["x"].startswith("The user doesn't want") or "user rejected" in r["x"][:80].lower() or "hook error" in r["x"][:120]:
                        continue
                    sg = sig(r["x"])
                    fx = _fix(ev, i, turn_of, cwd)
                    add("E", i, redact(cut(c))[:80] + " :: " + re.sub(r"^Exit code \d+\s*", "", r["x"]).strip(), fix=_clip(fx["text"], 260), ok=1 if fx["fixed"] else 0,
                        sig=sg, files=" ".join(e["p"] for e in fx["edits"][:6]),
                        meta={"exit": ex, "fixed": fx["fixed"], "edits": fx["edits"][:6], "rerun": fx["rerun"], "rerun_idx": fx["rerun_idx"], "why": fx["why"]})
                if c and key not in seen_cmd and ncmd < cmd_cap and len(c) >= 8 and c.split()[0].lower().strip('&"\'') not in TRIVIAL:
                    seen_cmd.add(key)
                    ncmd += 1
                    bad = bool(r and r["err"])
                    add("C", i, c, ok=0 if bad else 1, meta={"exit": _exit(r["x"]) if bad and r else ""})
            elif r and r["err"] and n not in NO_ERR_DOC and not r["x"].startswith("The user doesn't want"):
                add("E", i, f"{n}: {r['x']}", sig=sig(r["x"]), ok=0, meta={"tool": n, "fixed": 0, "edits": [], "rerun": ""})
    for t, i in last_atext.items():
        add("A", i, ev[i]["x"], files=ftxt(t))
    for d in docs:
        d["meta"] = json.dumps(_red(d["meta"]), ensure_ascii=False)
    first = next((d["text"] for d in docs if d["kind"] in ("U", "P")), "")
    tmpl = ""
    if not has_human:
        h = next((e["x"] for e in ev if e["k"] == "harness"), "")
        tmpl = re.sub(r"[0-9a-f]{7,}|\d+", "", redact(cut(h))[:60]).strip().lower()[:40]
    smeta = {"session": meta["session"], "cwd": redact(posix(cwd)) if cwd else "", "first": meta["first"], "last": meta["last"],
             "kind": "human" if has_human else "auto", "template": tmpl, "title": first[:120].replace("\n", " "), "events": len(ev),
             "n_human": sum(1 for e in ev if e["k"] == "human")}
    smeta["dhash"] = sha(build_digest(smeta, docs, files)) if has_human else ""
    return {"meta": smeta, "docs": docs, "files": files}


def _red(x):
    """redact every string leaf of a JSON-able structure (meta carries rerun commands, edit paths, explanations)"""
    if isinstance(x, str):
        return redact(x)
    if isinstance(x, list):
        return [_red(i) for i in x]
    if isinstance(x, dict):
        return {k: _red(v) for k, v in x.items()}
    return x


def _fix(ev, i, turn_of, cwd="") -> dict:
    """What followed a failed command: the edits made (file + lines), the next successful run of a similar command (the observed fix),
    and the nearest model message that explains it. Everything cites event indexes."""
    c = _cmd(ev[i])
    edits: list[dict] = []
    t0 = turn_of[i]
    why = None
    for j in range(i + 1, min(i + 30, len(ev))):
        if turn_of[j] != t0:
            break
        e = ev[j]
        if e["k"] == "atext" and len(e["x"].strip()) >= 30:
            why = (j, e["x"])                      # keeps the LAST explanation before the passing rerun
        if e["k"] != "tool":
            continue
        if e["n"] in EDIT_TOOLS and not (e["r"] and e["r"]["err"]):
            fp = e["i"].get("file_path") or e["i"].get("notebook_path")
            if fp:
                lo, hi = _lines(e["r"]["tur"]) if e["r"] else (None, None)
                edits.append({"p": _rel(fp, cwd), "lo": lo, "hi": hi, "idx": j})
        elif e["n"] in SHELL and e["r"] and not e["r"]["err"] and _similar(c, _cmd(e)):
            return {"fixed": True, "edits": edits[:6], "rerun": redact(cut(_cmd(e)))[:140], "rerun_idx": j, "why": _why(why),
                    "text": _fixtext(edits) + f"reran `{redact(cut(_cmd(e)))[:140]}` ok"}
    return {"fixed": False, "edits": edits[:6], "rerun": "", "rerun_idx": None, "why": _why(why),
            "text": ("then " + _fixtext(edits).rstrip("; ") + " (no passing rerun seen)") if edits else ""}


def _fixtext(edits) -> str:
    if not edits:
        return ""
    m: dict = {}
    for e in edits:
        x = m.setdefault(e["p"], [e["lo"], e["hi"]])
        if e["lo"]:
            x[0] = e["lo"] if x[0] is None else min(x[0], e["lo"])
            x[1] = e["hi"] if x[1] is None else max(x[1], e["hi"] or e["lo"])
    return "edited " + ", ".join(p + (f" L{lo}-{hi}" if lo else "") for p, (lo, hi) in list(m.items())[:4]) + "; "


def _why(w):
    return {"idx": w[0], "text": " ".join(redact(cut(w[1])).split())[:240]} if w else None
