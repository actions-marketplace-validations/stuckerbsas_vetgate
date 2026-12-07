"""Query the index: ranked sessions, compact model-oriented lines, hard token budget."""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime

from ..memory.util import STOP, parse_ts, posix, tok
from .db import connect
from .extract import sig as err_sig
from .redact import cut, redact

KIND_W = {"U": 2.0, "Q": 1.4, "A": 1.0, "E": 1.3, "C": 0.6, "P": 0.7, "S": 3.0}
AUTO_W = 0.7
SIGNIF = re.compile(r"(?i)\b(test|pytest|build|commit|push|migrat|deploy|install|publish|dotnet|npm|pnpm|cargo|make|tsc|lint|pester|msbuild|git merge|git rebase)")
TOKEN = re.compile(r"[^\W_]{3,}", re.UNICODE)


def fts_query(text: str, cap: int = 24) -> str:
    seen, out = set(), []
    for w in TOKEN.findall(text.lower()):
        if w in STOP or len(w) > 40 or w in seen or w.isdigit():
            continue
        seen.add(w)
        out.append(w)
    out = sorted(out, key=lambda w: -len(w))[:cap]       # long tokens are the discriminating ones
    parts = []
    for w in out:
        parts.append(f'"{w}"')
        if len(w) >= 8:
            parts.append(f'"{w[: len(w) - 3]}"*')          # crude stem (Spanish/English inflections)
    return " OR ".join(parts)


_SAME: dict = {}


def _keyset(text: str) -> set:
    ls = [l for l in text.splitlines() if l.strip()]
    line = next((l for l in ls if ERRLINE.search(l)), ls[0] if ls else "")
    return set(re.findall(r"[a-z]{3,}", line.lower()))


def _day(ts: str) -> str:
    return (ts or "")[:10]


def _q(s: str, n: int) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


ERRLINE = re.compile(r"(?i)error|fail|exception|cannot|can't|denied|not found|invalid|refused|timed? ?out|unexpected|does not exist|no such")


def _tail(p: str, n: int = 60) -> str:
    return p if len(p) <= n else "…" + p[-(n - 1):]


def _errline(t: str) -> str:
    ls = [l.strip() for l in t.splitlines() if l.strip()]
    return next((l for l in ls if ERRLINE.search(l)), ls[0] if ls else t)


def _spans(rows):
    """merge (path, lo, hi, op) rows -> {path: (lo, hi, ops)}"""
    d: dict = {}
    for p, lo, hi, op in rows:
        x = d.setdefault(p, [lo, hi, set()])
        x[2].add(op)
        if lo:
            x[0] = lo if x[0] is None else min(x[0], lo)
            x[1] = hi if x[1] is None else max(x[1], hi or lo)
    return d


def search(db: str, query: str = "", *, file: str | None = None, error: str | None = None, since: str | None = None,
           before: str | None = None, max_tokens: int = 800, limit_sessions: int = 8, include_auto: bool = True, sig_boost: bool = True,
           min_score: float | None = None, min_cov: float | None = None) -> dict:
    """-> {'text': str (<= max_tokens), 'hits': [{sid, score, idx, ...}], 'tokens': int}. `before`: only sessions whose last event < before."""
    c = connect(db, create=False)
    c.row_factory = sqlite3.Row
    where, args = [], []
    if since:
        where.append("d.ts >= ?")
        args.append(since)
    if before:
        where.append("s.last < ?")
        args.append(before)
    if not include_auto:
        where.append("s.kind='human'")
    sess_filter = None
    if file:
        lf = posix(file).lower().rstrip("/")
        rows = c.execute("SELECT DISTINCT sid FROM files WHERE lpath = ? OR lpath LIKE ? ESCAPE '\\'", (lf, "%/" + lf.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_"))).fetchall()
        sess_filter = {r[0] for r in rows}
        if not sess_filter:
            return _fin(c, [], f"no session touched {file}", max_tokens, 0)
    mode = "error" if error else "query"
    qtext = redact(cut(error)) if error else cut(query)
    _SAME.clear()
    hits: list = []
    if qtext.strip():
        fq = fts_query(qtext)
        if not fq:
            return _fin(c, [], "query has no searchable words", max_tokens, 0)
        if error:
            where.append("d.kind='E'")
        sql = ("SELECT d.id, d.sid, d.idx, d.turn, d.ts, d.kind, d.ok, d.sig, d.meta, s.kind AS skind, bm25(fts, 1.0, 0.6, 0.4) AS b "
               "FROM fts JOIN docs d ON d.id=fts.rowid JOIN sessions s ON s.sid=d.sid WHERE fts MATCH ? "
               + ("".join(" AND " + w for w in where)) + " ORDER BY b LIMIT 400")
        hits = c.execute(sql, [fq, *args]).fetchall()
        if not error:
            sw, sa = [], []
            if since:
                sw.append("s.first >= ?")
                sa.append(since)
            if before:
                sw.append("s.last < ?")
                sa.append(before)
            if not include_auto:
                sw.append("s.kind='human'")
            sq = ("SELECT m.rowid AS id, m.sid, s.first AS ts, s.kind AS skind, bm25(sfts, 1.0, 0.5) AS b FROM sfts JOIN summaries m ON m.rowid=sfts.rowid "
                  "JOIN sessions s ON s.sid=m.sid WHERE sfts MATCH ?" + "".join(" AND " + w for w in sw) + " ORDER BY b LIMIT 100")
            for r in c.execute(sq, [fq, *sa]).fetchall():
                hits.append({"id": -r["id"], "sid": r["sid"], "idx": 0, "turn": -1, "ts": r["ts"], "kind": "S", "ok": 0, "sig": "", "meta": "{}",
                             "skind": r["skind"], "b": r["b"]})
    elif sess_filter is None:
        return _fin(c, [], "give a query, --file or --error", max_tokens, 0)
    qsig = err_sig(error) if error and sig_boost else ""
    qkey = _keyset(qtext) if error else set()
    if error and qkey:
        for h in hits[:80]:                              # same error = same signature OR near-identical key error line
            if h["kind"] == "E":
                t = c.execute("SELECT text FROM fts WHERE rowid=?", (h["id"],)).fetchone()[0].split(" :: ", 1)[-1]
                k = _keyset(t)
                h = h if isinstance(h, dict) else h
                h_same = len(qkey & k) / len(qkey | k) >= 0.75 if k else False
                _SAME[h["id"]] = h_same
    agg: dict = {}
    for h in hits:
        if sess_filter is not None and h["sid"] not in sess_filter:
            continue
        w = KIND_W.get(h["kind"], 1.0) * (AUTO_W if h["skind"] == "auto" else 1.0)
        if h["kind"] == "E" and h["ok"]:
            w *= 1.25
        same = bool(qsig and h["sig"] == qsig) or _SAME.get(h["id"], False)
        if same:
            w *= 2.0
        sc = -h["b"] * w
        a = agg.setdefault(h["sid"], {"sid": h["sid"], "docs": [], "skind": h["skind"]})
        a["docs"].append((sc, h))
        if same:
            a["exact"] = True
    if sess_filter is not None and not qtext.strip():
        for sid in sess_filter:
            r = c.execute("SELECT kind FROM sessions WHERE sid=? " + ("AND last < ?" if before else ""), [sid] + ([before] if before else [])).fetchone()
            if r and (include_auto or r[0] == "human"):
                agg[sid] = {"sid": sid, "docs": [], "skind": r[0]}
    out = []
    for a in agg.values():
        a["docs"].sort(key=lambda x: -x[0])
        a.setdefault("exact", not (qsig or qkey))
        s = [x[0] for x in a["docs"]]
        a["score"] = (s[0] + 0.35 * sum(s[1:3])) if s else 0.0
        if sess_filter is not None and file:
            n_edit = c.execute("SELECT COUNT(*) FROM files WHERE sid=? AND op!='read' AND (lpath=? OR lpath LIKE ?)", (a["sid"], posix(file).lower(), "%/" + posix(file).lower())).fetchone()[0]
            a["score"] += 3.0 * min(n_edit, 3) + (1.0 if n_edit else 0)
        out.append(a)
    out.sort(key=lambda a: -a["score"])
    # collapse automated runs of the same template (hundreds of near-identical sessions)
    keep, per_t = [], {}
    for a in out:
        if a["skind"] == "auto":
            t = c.execute("SELECT template FROM sessions WHERE sid=?", (a["sid"],)).fetchone()[0]
            per_t[t] = per_t.get(t, 0) + 1
            if per_t[t] > 2:
                continue
        keep.append(a)
    if mode == "query" and not file and qtext.strip():       # "nothing relevant" gate (topic queries only)
        _features(c, keep, qtext)
        big = c.execute("SELECT COUNT(*) FROM docs").fetchone()[0] >= GATE_MIN_DOCS
        ms = (MIN_SCORE if big else 0.0) if min_score is None else min_score
        mc = (MIN_COV if big else 0.0) if min_cov is None else min_cov
        strong = [a for a in keep if a["fileov"] or (a["score"] >= ms and a["cov"] >= mc)]
        if ms > 0 or mc > 0:
            if not strong:
                res = _fin(c, [], "none: no earlier session looks relevant (best match too weak; query again with other words, or --file/--error)", max_tokens, len(out))
                res["weak"] = [{"sid": a["sid"], "score": round(a["score"], 3), "cov": round(a["cov"], 3)} for a in keep[:8]]
                return res
            keep = strong
    note = f"{len(out)} sessions matched" if out else "no matching session"
    if error and (qsig or qkey) and out and not any(a["exact"] for a in out):
        note = "no earlier occurrence of this error found; showing nearest DIFFERENT errors (do not assume their fix applies)"
    return _fin(c, keep[:limit_sessions], note, max_tokens, len(out), file=file, mode=mode)


# calibrated on held-out folds of the author's corpus (see SESSIONS-REPORT.md); 0 disables the gate
MIN_SCORE = 34.65
MIN_COV = 0.3
GATE_MIN_DOCS = 500      # BM25 magnitudes depend on corpus size: below this the default gate is off (explicit min_score still works)
PATHISH = re.compile(r"[\w\-./\\]*[\w\-]+\.[A-Za-z]{1,5}\b|[\w\-]+[/\\][\w\-./\\]+")


def _features(c, sessions, qtext):
    """cov = share of the query's words found in the session's matched docs; fileov = the query names a file the session touched."""
    terms = [w for w in TOKEN.findall(qtext.lower()) if w not in STOP and not w.isdigit()]
    terms = sorted(set(terms), key=lambda w: -len(w))[:12]
    names = {posix(m).lower().rstrip("/").rsplit("/", 1)[-1] for m in PATHISH.findall(qtext) if "." in m.rsplit("/", 1)[-1] or "/" in m}
    names = {n for n in names if len(n) >= 5}
    for a in sessions:
        ids = [h["id"] for _, h in a["docs"][:8] if h["id"] > 0]
        txt = ""
        if ids:
            txt = " ".join((r[0] or "") + " " + (r[1] or "") for r in c.execute(
                "SELECT text, files FROM fts WHERE rowid IN (%s)" % ",".join("?" * len(ids)), ids)).lower()
        sm = c.execute("SELECT m.text FROM summaries m WHERE m.sid=?", (a["sid"],)).fetchone()
        txt += " " + (sm[0].lower() if sm else "")
        hit = sum(1 for w in terms if (w[: max(5, len(w) - 3)] if len(w) >= 8 else w) in txt)
        a["cov"] = hit / len(terms) if terms else 0.0
        a["fileov"] = any(c.execute("SELECT 1 FROM files WHERE sid=? AND (lpath=? OR lpath LIKE ?) LIMIT 1", (a["sid"], n, "%/" + n)).fetchone() for n in names)


def _turn_docs(c, sid, turns, kinds):
    q = "SELECT d.id,d.idx,d.kind,d.ok,d.meta,d.ts,d.turn,f.text,f.fix FROM docs d JOIN fts f ON f.rowid=d.id WHERE d.sid=? AND d.turn IN (%s) AND d.kind IN (%s) ORDER BY d.idx" % (
        ",".join("?" * len(turns)), ",".join("?" * len(kinds)))
    return c.execute(q, [sid, *turns, *kinds]).fetchall()


def _line(c, a, n, detail: int, file=None, mode="query") -> tuple[str, dict]:
    sid = a["sid"]
    s = c.execute("SELECT * FROM sessions WHERE sid=?", (sid,)).fetchone()
    ns = [x for x in a["docs"] if x[1]["kind"] != "S"]
    best = ns[0][1] if ns else None
    turns = sorted({h["turn"] for _, h in ns[:3]}) if ns else []
    if not turns and not a["docs"]:
        turns = [r[0] for r in c.execute("SELECT DISTINCT turn FROM files WHERE sid=? AND (lpath=? OR lpath LIKE ?) ORDER BY turn DESC LIMIT 2", (sid, posix(file or "").lower(), "%/" + posix(file or "").lower()))] or [0]
    if not turns:
        turns = [-1]
    uq = 160 if detail >= 2 else 90
    when = _day(best["ts"] if best else s["first"])
    ridx = best["idx"] if best else 0
    if not best and file:
        r0 = c.execute("SELECT idx FROM files WHERE sid=? AND (lpath=? OR lpath LIKE ?) ORDER BY (op!='read') DESC, idx DESC LIMIT 1",
                       (sid, posix(file).lower(), "%/" + posix(file).lower())).fetchone()
        ridx = r0[0] if r0 else 0
    ref = f"{sid[:6]}@{ridx}"
    tag = "auto" if s["kind"] == "auto" else ""
    parts = [f"S{n} {when} {ref}" + (f" [{tag}:{_q(s['template'], 24)}]" if tag else "")]
    # who said it
    ud = _turn_docs(c, sid, turns, ["U", "Q", "P"])
    bk = best["kind"] if best else ""
    if mode == "error" or bk == "E":
        e = next((h for _, h in a["docs"] if h["kind"] == "E"), None)
        if e:
            m = json.loads(e["meta"] or "{}")
            row = c.execute("SELECT text, fix FROM fts WHERE rowid=?", (e["id"],)).fetchone()
            et = _errline(row["text"].split(" :: ", 1)[-1])
            exact = a.get("exact", True)
            parts.append(f'{"err" if exact else "DIFFERENT err (not the same error)"}: "{_q(et, 110 if detail >= 2 else 70)}"')
            if m.get("fixed"):
                parts.append(("fix(observed): " if exact else "its fix: ") + _q(row["fix"], 170 if detail >= 2 else 90)
                             + (f" @{m['rerun_idx']}" if m.get("rerun_idx") else ""))
                if m.get("why") and detail >= 2:
                    parts.append(f'why[model@{m["why"]["idx"]}]: "{_q(m["why"]["text"], 130)}"')
            else:
                parts.append("no passing rerun seen" + (": " + _q(row["fix"], 80) if row["fix"] else ""))
            u = next((r for r in ud if r["kind"] == "U"), None)
            if u and detail >= 2:
                parts.append(f'asked: "{_q(u["text"], 80)}"')
            return " | ".join(parts), {}
    us = [r for r in ud if r["kind"] in ("U", "P")]
    u = next((r for r in us if len(r["text"]) >= 25), us[0] if us else None)
    if (u is None or len(u["text"]) < 25) and best:      # "si"/"dale": show the request it answered
        prev = c.execute("SELECT f.text FROM docs d JOIN fts f ON f.rowid=d.id WHERE d.sid=? AND d.kind IN ('U','P') AND d.idx<=? AND length(f.text)>=25 "
                         "ORDER BY d.idx DESC LIMIT 1", (sid, best["idx"])).fetchone()
        if prev:
            u = {"text": prev[0], "kind": "U"}
    qd = next((r for r in ud if r["kind"] == "Q"), None)
    if bk == "Q" and best:
        row = c.execute("SELECT text FROM fts WHERE rowid=?", (best["id"],)).fetchone()
        q, _, ans = row["text"].partition(" => ")
        parts.append(f'user chose: "{_q(ans.split(" ; ")[0], 90)}" (asked: "{_q(q, 70 if detail >= 2 else 40)}")')
    elif bk in ("U", "P") and best:
        row = c.execute("SELECT text FROM fts WHERE rowid=?", (best["id"],)).fetchone()
        lab = {"U": "user", "P": "prompt"}[bk]
        if len(row["text"]) < 25 and u:
            parts.append(f'user: "{_q(u["text"], uq)}" -> "{row["text"]}"')
        else:
            parts.append(f'{lab}: "{_q(row["text"], uq)}"')
    elif u:
        parts.append(f'user: "{_q(u["text"], uq if bk != "A" else 100)}"')
    else:
        parts.append(f'title: "{_q(s["title"], uq)}"')
    if bk == "A" and best:
        row = c.execute("SELECT text FROM fts WHERE rowid=?", (best["id"],)).fetchone()
        parts.append(f'[model-only] said: "{_q(row["text"], 150 if detail >= 2 else 80)}"')
    if qd and bk != "Q" and detail >= 2:
        parts.append(f'answered: "{_q(qd["text"].partition(" => ")[2].split(" ; ")[0], 80)}"')
    # what was done in those turns
    fr = c.execute("SELECT path,lo,hi,op FROM files WHERE sid=? AND turn IN (%s) ORDER BY idx" % ",".join("?" * len(turns)), [sid, *turns]).fetchall()
    sp = _spans([tuple(r) for r in fr if r[3] != "read"])
    legend = {}
    did = []
    for p, (lo, hi, ops) in list(sp.items())[:3]:
        k = f"F{len(legend) + 1}"
        legend[k] = p
        did.append(f"{'write' if ops == {'write'} else 'edit'} {k}" + (f" L{lo}-{hi}" if lo and detail >= 2 else ""))
    if not sp:
        rd = list(dict.fromkeys(r[0] for r in fr if r[3] == "read"))[:2]
        for p in rd:
            k = f"F{len(legend) + 1}"
            legend[k] = p
            did.append(f"read {k}")
    sm = c.execute("SELECT m.text, m.dhash != s.dhash AS stale FROM summaries m JOIN sessions s ON s.sid=m.sid WHERE m.sid=?", (sid,)).fetchone() if mode != "error" else None
    if sm:
        parts.append(f'summary[model{", stale" if sm["stale"] else ""}]: "{_q(sm["text"], 260 if detail >= 2 else 130)}"')
    cm = [r for r in _turn_docs(c, sid, turns, ["C"]) if SIGNIF.search(r["text"])]
    for r in cm[:2 if detail >= 2 else 1]:
        did.append(f"ran `{_q(r['text'], 45)}` " + ("ok" if r["ok"] else "FAILED"))
    ed = [r for r in _turn_docs(c, sid, turns, ["E"])]
    fixed = sum(1 for r in ed if r["ok"])
    if ed:
        did.append(f"{len(ed)} err, {fixed} fixed")
    if did:
        parts.append("did: " + "; ".join(did))
    if legend:
        parts.append(" ".join(f"{k}={_tail(v)}" for k, v in legend.items()))
    return " | ".join(parts), legend


def _fin(c, sessions, note, max_tokens, total, file=None, mode="query") -> dict:
    hdr = f"[sessions: {note}; ids are <sid6>@<msg idx>; use `vetgate sessions show <sid6> --around <idx>`; [model-only]=unverified assistant claim]"
    for detail in (2, 1):
        lines = [_line(c, a, i + 1, 2 if mode == "error" and i < 2 else detail, file, mode)[0] for i, a in enumerate(sessions)]
        text = redact("\n".join([hdr, *lines]))
        if tok(text) <= max_tokens:
            break
    while tok(text) > max_tokens and len(lines) > 1:
        lines.pop()
        text = redact("\n".join([hdr, *lines]) + f"\n[+{total - len(lines)} more, raise --max-tokens]")
    if tok(text) > max_tokens:
        text = text[: max_tokens * 4 - 1] + "…"
    hits = [{"sid": a["sid"], "score": round(a["score"], 3), "idx": a["docs"][0][1]["idx"] if a["docs"] else 0,
             "kind": a["docs"][0][1]["kind"] if a["docs"] else "", "sig": a["docs"][0][1]["sig"] if a["docs"] else "",
             "fixed": bool(a["docs"][0][1]["ok"]) if a["docs"] else False, "exact": bool(a.get("exact")), "cov": round(a.get("cov", 0), 3), "fileov": bool(a.get("fileov"))} for a in sessions]
    c.close()
    return {"text": text, "hits": hits, "tokens": tok(text), "total": total}
