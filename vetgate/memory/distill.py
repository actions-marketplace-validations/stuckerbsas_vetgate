"""Deterministic distillation: transcript events -> candidate Items. No LLM involved.

Sources, by trust:
  human turns        -> preference / rule / decision, who=user, confirmed (the user's own words)
  AskUserQuestion    -> decision, who=user, confirmed
  short assent       -> decision "user approved <model's offered action>" (approves the action, not the model's claims)
  harness prompts    -> rules found in wrapper prompts and navigation Q&A; who=harness, never confirmed by themselves
  assistant final    -> rule/fact/task sentences, who=model, proposed (confirmed only by `check` finding the literals in code)
  tool results       -> commands that worked, error->fix and blocked-action gotchas, files edited; who=tool, confirmed(tool)
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .anchors import Anchorer, GraphLink, lits_from
from .store import Item
from .transcript import read_events
from .util import iso, parse_ts, posix, words

PATH_RE = re.compile(r"(?<![\w/\\.:-])((?:[A-Za-z]:[\\/]|/[a-z]/)?(?:[\w.\-]+[\\/])*[\w.\-]+\.(?:cs|ts|tsx|js|jsx|py|ps1|sql|md|json|yml|yaml|sh|csproj|php|html|css))"
                     r"(?::(\d+)(?:-(\d+))?)?")
PREF = re.compile(r"\b(siempre|nunca|no quiero|quiero que|prefiero|prefer|always|never|don'?t|no hagas|sin hacer|evit[aá]|no uses|usa siempre)\b", re.I)
RULE_U = re.compile(r"\b(tiene que|tienen que|debe|deben|se cierra[n]? cuando|solo si|solamente|must|should only|regla)\b", re.I)
DECI_U = re.compile(r"^(ok|okay|entonces|primero|mejor|no,|en vez de|dale,)\b|\b(en vez de|mejor que|hace(?:r)? una idea)\b", re.I)
ASSENT = re.compile(r"^(si|sí|ok|okay|dale|yes|yep|hacelo|hazlo|adelante|listo|va|perfecto)\b[\s,.!:;-]*", re.I)
RULE_M = re.compile(r"\b(se cierra[n]? cuando|solo si|solo cuando|siempre que|nunca |tiene[n]? que|debe[n]? (?:ser|estar|tener|ir)|"
                    r"avanza sola|must|only when|se bloquea)", re.I)
CAUSE_M = re.compile(r"\b(causa|porque|falla|archiv[oó]|no existe|bloquead|motivo|root cause)\b", re.I)
TASK_M = re.compile(r"\b(falta|pendiente|todav[ií]a no|no hice|queda[n]?|pr[oó]xim[oa]|hay que|sin commit)\b", re.I)
VOL = re.compile(r"\b\d+\.\d+\.\d+\b|\b\d{2,}\s+(tickets?|abiertos?|errores|m[aá]quinas|machines)\b|\b(hoy|ayer|en witness|esperando)\b", re.I)
EXEC = {"python", "python3", "py", "powershell", "powershell.exe", "pwsh", "bash", "sh", "ssh", "curl", "dotnet", "npm", "npx", "node",
        "pytest", "vitest", "make", "cargo", "go", "docker", "kubectl", "gh"}
CD = re.compile(r"^\s*cd\s+(?:\"[^\"]*\"|'[^']*'|[^;&|\s]+)\s*(?:&&|;)\s*")


def executes(cmd: str) -> bool:
    """True when the command runs a tool (python/ssh/curl/dotnet/...) rather than just reading files."""
    c = cmd
    while CD.match(c):
        c = CD.sub("", c, 1)
    first = re.split(r"\s+", c.strip(), 1)[0].lower().rsplit("/", 1)[-1]
    if first not in EXEC or re.search(r"\s--help\b|^\s*python3?\s+-c\b|\s-m\s+py_compile", c):
        return False
    return not re.search(r"\|\s*(?:grep|sed)\s", c) or first in ("ssh", "curl")
ERR_RE = re.compile(r"Traceback|(^|\n)\s*(Error|error:|fatal:)|No such file|not found|EPERM|denied|BLOCKED|cannot|failed|Exception", re.I)
BLOCK_RE = re.compile(r"BLOCKED|denied|not allowed|EPERM|bloquead|permission", re.I)
SCRATCH = re.compile(r"[^\s'\"=]*scratchpad[^\s'\"]*")
STRONG = re.compile(r"\b(NEVER|MUST|ALWAYS|DO NOT|Do NOT|NOT)\b")
Q_RE = re.compile(r"(?:^|\n|\s)(x\d{2}):\s*(.+?)(?=\n\s*x\d{2}:|\Z)", re.S)
SHA_RE = re.compile(r"\b[0-9a-f]{7,10}\b")
EXT = {"fact": 45, "decision": 120, "rule": 0, "preference": 0, "task": 14}


def clean(s: str) -> str:
    return " ".join(re.sub(r"\*\*|^#+\s*|^>\s*", "", s, flags=re.M).replace("`", "").split())


def sentences(text: str) -> list[str]:
    out = []
    for blk in re.split(r"\n+|(?<=[.!?:])\s+(?=[A-ZÁÉÍÓÚ¿¡`*\-])", text):
        s = blk.strip(" -•*\t")
        if s:
            out.append(s)
    return out


def short(s: str, n: int) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n - 1].rstrip() + "…"


class Ctx:
    def __init__(self, meta, anchorer):
        self.meta, self.an = meta, anchorer
        self.sid = meta["session"][:8]
        self.root = posix(meta["cwd"]) if meta["cwd"] else ""
        self.out: list[Item] = []

    def add(self, type, text, t, who, status="proposed", ev="", ttl=None, **kw):
        it = Item(type=type, text=text, status=status, ev=ev, root=self.root,
                  origin={"s": self.sid, "t": t, "who": who, "src": "det"}, first=t, last=t,
                  ttl=EXT[type] if ttl is None else ttl, **kw)
        self.out.append(it.finalize())
        return it

    def anchors_in(self, text: str, limit: int = 3) -> list[dict]:
        res, seen = [], set()
        for m in PATH_RE.finditer(text):
            a = self.an.make(m.group(1), int(m.group(2)) if m.group(2) else None, int(m.group(3)) if m.group(3) else None)
            if a and a["f"] not in seen:
                seen.add(a["f"])
                res.append(a)
            if len(res) >= limit:
                break
        return res


# ------------------------------------------------------------------ humans
def from_humans(cx: Ctx, ev):
    prev_a = ""
    for e in ev:
        if e["k"] == "atext":
            prev_a = e["x"]
            continue
        if e["k"] != "human":
            continue
        txt, t = e["x"], e["t"]
        plain = clean(txt)
        m = ASSENT.match(plain)
        if m and len(plain) - m.end() <= 25 and "?" in prev_a[-400:]:   # bare approval of what the model just offered
            sents = sentences(prev_a)
            qi = max((i for i, s in enumerate(sents) if "?" in s), default=None)
            if qi is not None:
                offer = clean(sents[qi])
                ctxs = clean(" ".join(sents[max(0, qi - 2):qi]))
                it = cx.add("decision", f"user approved: {short(offer, 160)}", t, "user", "confirmed", "user", ttl=14,
                            key=f"approved:{offer.lower()}:{ctxs.lower()[:80]}")
                it.tags = ["approval"]
            continue
        if plain.endswith("?") and not PREF.search(plain):
            continue
        body = short(plain, 240)
        if PREF.search(plain):
            cx.add("preference", body, t, "user", "confirmed", "user")
        elif RULE_U.search(plain):
            cx.add("rule", body, t, "user", "confirmed", "user", ttl=0)
        elif DECI_U.search(plain):
            why = ""
            mm = re.search(r"\b(porque|para que|ya que)\b.+", plain, re.I)
            if mm:
                why = short(mm.group(0), 120)
            cx.add("decision", body, t, "user", "confirmed", "user", why=why)


def from_asked(cx: Ctx, ev):
    for e in ev:
        if e["k"] == "tool" and e["n"] == "AskUserQuestion" and e["r"] and e["r"].get("tur"):
            ans = e["r"]["tur"].get("answers") or {}
            for q, a in ans.items():
                cx.add("decision", f"Q: {short(clean(q), 140)} A(user): {short(clean(str(a)), 200)}", e["r"]["t"] or e["t"], "user", "confirmed", "user")


# ------------------------------------------------------------------ harness
def from_harness(cx: Ctx, ev):
    finals = [e for e in ev if e["k"] == "atext"]
    final = finals[-1]["x"] if finals else ""
    for e in ev:
        if e["k"] != "harness":
            continue
        qs = {k: " ".join(v.split()) for k, v in Q_RE.findall(e["x"])}
        if len(qs) >= 3:                          # navigation exam: questions + final JSON answers
            for ln in final.splitlines():
                try:
                    d = json.loads(ln)
                except ValueError:
                    continue
                if not isinstance(d, dict) or d.get("id") not in qs:
                    continue
                parts, anchors = [], []
                for r in d.get("answer", []):
                    mm = re.match(r"(\d+)(?:-(\d+))?", str(r.get("lines", "")))
                    a = int(mm.group(1)) if mm else None
                    b = int(mm.group(2) or mm.group(1)) if mm else None
                    what = r.get("what", "")
                    an = cx.an.make(r.get("file", ""), a, b, lits_from(what))
                    if an:
                        anchors.append(an)
                    parts.append(f"{r.get('file', '')}:{r.get('lines', '')} {short(what, 90)}")
                if anchors:
                    q = short(qs[d["id"]], 100)
                    cx.add("fact", f"where: {q} => " + "; ".join(parts), e["t"], "model", ttl=180, anchors=anchors,
                           key="nav:" + qs[d["id"]].lower()[:200])
            continue
        # wrapper prompt: collapse line wraps, keep strongly worded rules
        flat = clean(e["x"])
        for s in re.split(r"(?<=[.!?])\s+(?=[A-Z])", flat):
            if 50 <= len(s) <= 300 and STRONG.search(s) and not s.endswith("?"):
                cx.add("rule", short(s, 260), e["t"], "harness", "proposed", "", ttl=0)
        mm = re.search(r"PLAN-RESULT:[^\n]+", final)
        idea = re.search(r"ideas/([\w.\-]+?)\.md", e["x"])
        if mm and idea:
            txt = clean(mm.group(0))
            shas = [s for s in SHA_RE.findall(txt) if re.search(r"\d", s) and re.search(r"[a-f]", s)]
            anchors = [{"commit": s} for s in shas[:2]]
            cx.add("fact", f"idea {idea.group(1)}: {short(txt, 200)}", e["t"], "model", ttl=60, anchors=anchors)


# ------------------------------------------------------------------ assistant
def final_texts(ev):
    """Last assistant text of each turn (before the next human/harness message) and of the whole session."""
    res, cur = [], None
    for e in ev:
        if e["k"] in ("human", "harness"):
            if cur:
                res.append(cur)
            cur = None
        elif e["k"] == "atext":
            cur = e
    if cur:
        res.append(cur)
    return res


def from_assistant(cx: Ctx, ev, cap_turn=3, cap_total=14):
    n = 0
    finals = final_texts(ev)
    for idx, e in enumerate(finals):
        got = 0
        for s in sentences(e["x"]):
            p = clean(s)
            if not (20 <= len(p) <= 300) or p.endswith("?") or p.startswith("PLAN-RESULT"):
                continue
            specific = bool(re.search(r"`[^`]+`", s) or PATH_RE.search(s) or re.search(r"\b[A-Za-z]+[A-Z_][A-Za-z_]{3,}\b", p)
                            or re.search(r"\d", p))
            vol = bool(VOL.search(p))
            typ = None
            if idx == len(finals) - 1 and TASK_M.search(p):
                typ = "task"
            elif len(p) < 40:
                continue
            elif RULE_M.search(p) and specific:
                typ = "rule"
            elif CAUSE_M.search(p) and specific:
                typ = "fact"
            if not typ:
                continue
            anchors = cx.anchors_in(s)
            lits = [x for x in re.findall(r"`([^`]{4,60})`", s) if not PATH_RE.fullmatch(x)][:5]
            cx.add(typ, short(p, 240), e["t"], "model", ttl=(2 if vol else (14 if typ == "task" else (21 if typ == "rule" else 90))),
                   anchors=anchors, lits=lits, vol=vol)
            got += 1
            n += 1
            if got >= cap_turn or n >= cap_total:
                break
        if n >= cap_total:
            break


# ------------------------------------------------------------------ tools
def cmd_norm(c: str) -> str:
    c = SCRATCH.sub("$S", c.strip())
    return " ".join(c.split())


def from_tools(cx: Ctx, ev, cap_cmds=25):
    bash = [e for e in ev if e["k"] == "tool" and e["n"] == "Bash" and e["r"] is not None]
    ncmd, touched = 0, {}
    for i, e in enumerate(bash):
        cmd, r = e["i"].get("command", ""), e["r"]
        c1 = cmd_norm(cmd)
        t = e["t"]
        txt = r["x"]
        bad = r["err"] or bool(ERR_RE.search(txt[:300]))
        if r["err"] and BLOCK_RE.search(txt):
            if txt.startswith("The user doesn't") or "EPERM" in txt:     # a user decision / a transient spawn error, not a gotcha
                continue
            msg = short(clean(txt.splitlines()[0] if txt else ""), 170)
            cx.add("fact", f"gotcha: {msg} (cmd: {short(c1, 60)})", t, "tool", "confirmed", "tool", ttl=30,
                   key="gotcha:" + re.sub(r"\W+", " ", msg.lower())[:60])
            continue
        if bad:
            for nxt in bash[i + 1:i + 6]:
                c2 = cmd_norm(nxt["i"].get("command", ""))
                if nxt["r"] and not nxt["r"]["err"] and not ERR_RE.search(nxt["r"]["x"][:300]) and executes(c2) \
                        and "$S" not in c2 and words(c1) and len(words(c1) & words(c2)) / len(words(c1) | words(c2)) >= 0.5 and c1 != c2:
                    err1 = next((x for x in txt.splitlines() if ERR_RE.search(x)), txt[:90])
                    cx.add("fact", f"gotcha: `{short(c1, 70)}` fails ({short(clean(err1), 90)}); works: `{short(c2, 120)}`", t, "tool", "confirmed", "tool", ttl=30)
                    break
            continue
        if "<<" in cmd or "$S" in c1 or not executes(c1) or ncmd >= cap_cmds:
            continue
        if re.match(r"^(ls|cat|head|tail|grep|sed|wc|echo|mkdir)\b", c1):
            continue
        ncmd += 1
        cx.add("fact", f"run: {short(c1, 200)}", t, "tool", "confirmed", "tool", ttl=30)
    for e in ev:
        if e["k"] == "tool" and e["n"] in ("Edit", "Write", "MultiEdit", "NotebookEdit") and e["r"] and not e["r"]["err"]:
            fp = e["i"].get("file_path") or e["i"].get("notebook_path")
            if fp:
                touched.setdefault(posix(fp), e["t"])
    for fp, t in touched.items():
        a = cx.an.make(fp)
        if a:
            it = cx.add("fact", f"edited: {a['f']}", t, "tool", "confirmed", "tool", ttl=30, anchors=[a], key="edited:" + a["f"].lower())
            it.tags = ["touched"]


def extra_roots(ev) -> list[str]:
    res = []
    for e in ev:
        if e["k"] == "tool" and e["n"] == "Bash":
            for m in re.finditer(r"\bcd\s+[\"']?([^\"';&|\n]+)", e["i"].get("command", "")):
                p = posix(m.group(1).strip())
                if re.match(r"^[A-Za-z]:/", p) and Path(p).is_dir() and p not in res:
                    res.append(p)
    return res


# ------------------------------------------------------------------ driver
def corpus_lines(texts: list[str]) -> list[set]:
    out = []
    for t in texts:
        for ln in re.split(r"\n+", t):
            w = words(clean(ln))
            if len(w) >= 3:
                out.append(w)
    return out


def known_hit(item: Item, corpus: list[set], thr: float = 0.7) -> bool:
    w = words(item.text)
    return bool(w) and len(w) >= 4 and any(len(w & c) / len(w) >= thr for c in corpus)


def distill_file(path, *, before=None, roots=None, graph=None, known: list[str] | None = None, refiner=None):
    """-> (meta, items, stats). `known`: texts (CLAUDE.md, loaded instruction files) the memory must not duplicate."""
    meta, ev = read_events(path, before)
    cwd = posix(meta["cwd"]) if meta["cwd"] else ""
    rts = [r for r in ([cwd] + extra_roots(ev) + [posix(r) for r in (roots or [])]) if r]
    an = Anchorer(rts, GraphLink(graph if graph else (cwd if cwd and Path(cwd).is_dir() else None)))
    cx = Ctx(meta, an)
    from_humans(cx, ev)
    from_asked(cx, ev)
    from_harness(cx, ev)
    from_assistant(cx, ev)
    from_tools(cx, ev)
    items = cx.out
    if refiner:
        items = refiner(items, {"meta": meta, "events": ev}) or items
    corp = corpus_lines(list(known or []) + meta["instructions"])
    kept = [i for i in items if not known_hit(i, corp)]
    stats = {"session": meta["session"], "raw_chars": meta["raw_chars"], "candidates": len(items), "dup_of_known": len(items) - len(kept),
             "conv_chars": sum(len(e.get("x", "")) for e in ev if e["k"] in ("human", "harness", "atext")) +
                           sum(len(json.dumps(e["i"])) + len((e["r"] or {}).get("x", "")) for e in ev if e["k"] == "tool"),
             "first": meta["first"], "last": meta["last"]}
    return meta, kept, stats
