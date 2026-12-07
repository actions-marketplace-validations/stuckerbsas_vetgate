"""Honest retrieval eval for `vetgate sessions` on a real transcript dir (local only; prints counts, writes real examples to a *.private.md).

usage: python tools/sessions_eval.py <transcript dir> <workdir> <private-out.md>
Leakage control: for each target session T the index is built ONLY from sessions whose LAST event is before T's FIRST event
(completed earlier; concurrent sessions excluded) and T itself is never in it.
"""
from __future__ import annotations

import math
import os
import json
import random
import re
import sqlite3
import statistics
import sys
import time
from collections import namedtuple
from pathlib import Path

from vetgate.sessions.db import _store, connect, index_dir
from vetgate.sessions.extract import extract
from vetgate.sessions.search import search
from vetgate.sessions.show import show

FakeStat = namedtuple("FakeStat", "st_size st_mtime_ns")
SCRATCH = re.compile(r"(?i)appdata|/temp/|\.claude/|memory\.md$|claude\.md$|\.gitignore$")


def load(src, work):
    cache = Path(work) / "extracts.json"
    if cache.exists():
        return json.loads(cache.read_text(encoding="utf-8"))
    recs = []
    for e in sorted(os.scandir(src), key=lambda e: e.name):
        if e.is_file() and e.name.endswith(".jsonl"):
            r = extract(e.path)
            r["path"] = e.path
            recs.append(r)
    cache.write_text(json.dumps(recs), encoding="utf-8")
    return recs


def load_summaries(db):
    if not db or not os.path.exists(db):
        return {}
    c = sqlite3.connect(db)
    out = {r[0]: (r[1], r[2]) for r in c.execute("SELECT sid, text, tags FROM summaries")}
    c.close()
    return out


def build_prior(recs, cutoff, path, summ=None):
    """Index of sessions that ENDED before `cutoff`; `summ` (sid -> (text, tags)) adds the LLM summaries of exactly those sessions."""
    if os.path.exists(path):
        os.remove(path)
    c = connect(path)
    with c:
        for r in recs:
            if r["meta"]["last"] and r["meta"]["last"] < cutoff:
                _store(c, r["path"], FakeStat(1, 1), r)
                sid = r["meta"]["session"]
                if summ and sid in summ:
                    cur = c.execute("INSERT INTO summaries(sid,dhash,model,backend,cost,tin,tout,tags,text) VALUES(?,?,?,?,?,?,?,?,?)",
                                    (sid, "", "", "eval", 0, 0, 0, summ[sid][1], summ[sid][0]))
                    c.execute("INSERT INTO sfts(rowid,text,tags) VALUES(?,?,?)", (cur.lastrowid, summ[sid][0], summ[sid][1]))
    c.close()


def edited(r):
    return {f["path"] for f in r["files"] if f["op"] != "read" and not SCRATCH.search(f["path"])}


def touched(r):
    return {f["path"] for f in r["files"] if not SCRATCH.search(f["path"])}


def main(src, work, private, sumdb=None):
    summ = load_summaries(sumdb)
    Path(work).mkdir(parents=True, exist_ok=True)
    out = []

    def P(s=""):
        print(s)
        out.append(s)

    t0 = time.time()
    recs = load(src, work)
    P(f"sessions={len(recs)} extract_s={time.time() - t0:.1f}")
    hum = [r for r in recs if r["meta"]["kind"] == "human"]
    P(f"human={len(hum)} auto={len(recs) - len(hum)}")
    dbp = str(Path(work) / "prior.db")
    # ---------- file/feature retrieval
    elig = []
    for r in hum:
        us = [d for d in r["docs"] if d["kind"] == "U"]
        if us and len(us[0]["text"]) >= 30 and edited(r):
            n_prior = sum(1 for x in recs if x["meta"]["last"] and x["meta"]["last"] < r["meta"]["first"])
            if n_prior >= 20:
                elig.append(r)
    P(f"eligible targets (first request>=30 chars, edited >=1 real file, >=20 earlier sessions): {len(elig)}")
    rnd = random.Random(7)
    targets = sorted(rnd.sample(elig, min(30, len(elig))), key=lambda x: x["meta"]["first"])
    rows = []
    priv = ["# SESSIONS eval, real examples (PRIVATE, untracked)\n"]
    for r in targets:
        build_prior(recs, r["meta"]["first"], dbp)
        q = next(d["text"] for d in r["docs"] if d["kind"] == "U")[:400]
        te = edited(r)
        prior = [x for x in recs if x["meta"]["last"] and x["meta"]["last"] < r["meta"]["first"]]
        rel_edit = {x["meta"]["session"] for x in prior if edited(x) & te}
        rel_touch = {x["meta"]["session"] for x in prior if touched(x) & (te | {f["path"] for f in r["files"] if f["op"] == "read"})}
        res = search(dbp, q, max_tokens=800)
        build_prior(recs, r["meta"]["first"], dbp + ".s", summ)
        res_s = search(dbp + ".s", q, max_tokens=800)
        top_s = [h["sid"] for h in res_s["hits"][:5]]
        allh = [h["sid"] for h in res["hits"]]
        top = allh[:5]
        N = len(prior)
        rand5 = 1 - (math.comb(N - len(rel_edit), 5) / math.comb(N, 5)) if rel_edit else 0.0
        last5 = [x["meta"]["session"] for x in sorted(prior, key=lambda x: x["meta"]["last"])[-5:]]
        rows.append({"hit_edit_s": bool(set(top_s) & rel_edit), "hit_touch_s": bool(set(top_s) & rel_touch), "tokens_s": res_s["tokens"],
                     "n_sum_prior": sum(1 for x in prior if x["meta"]["session"] in summ),
                     "answerable": bool(rel_edit), "hit_edit": bool(set(top) & rel_edit), "hit_touch": bool(set(top) & rel_touch),
                     "tokens": res["tokens"], "rand5": rand5, "last5": bool(set(last5) & rel_edit), "returned": len(allh),
                     "first_rank": next((i + 1 for i, s in enumerate(allh) if s in rel_edit), None)})
        priv.append(f"## target {r['meta']['session'][:6]} {r['meta']['first'][:10]}\nquery: {q[:200]!r}\nedited: {sorted(te)[:6]}\n{res['text']}\n"
                    f"relevant prior(edit): {[s[:6] for s in rel_edit]}\n")
    n = len(rows)
    ans = [x for x in rows if x["answerable"]]
    P("\n## file/feature retrieval (30 later sessions; query = first user request)")
    P(f"targets={n} answerable(an earlier session edited >=1 same file)={len(ans)}")
    P(f"recall@5 (edit overlap): all={sum(x['hit_edit'] for x in rows)}/{n}  answerable={sum(x['hit_edit'] for x in ans)}/{len(ans)}")
    P(f"recall@5 (read-or-edit overlap): all={sum(x['hit_touch'] for x in rows)}/{n}")
    P(f"baselines on answerable: random-5 expected hits={sum(x['rand5'] for x in ans):.1f}/{len(ans)}; last-5-sessions={sum(x['last5'] for x in ans)}/{len(ans)}")
    P(f"WITH LLM summaries in the index ({len(summ)} summarized sessions available): recall@5 edit overlap all={sum(x['hit_edit_s'] for x in rows)}/{n} "
      f"answerable={sum(x['hit_edit_s'] for x in ans)}/{len(ans)}; read-or-edit all={sum(x['hit_touch_s'] for x in rows)}/{n}; "
      f"mean tokens={statistics.mean(x['tokens_s'] for x in rows):.0f}; mean prior sessions with a summary={statistics.mean(x['n_sum_prior'] for x in rows):.1f}")
    rk = [x["first_rank"] for x in ans if x["first_rank"]]
    P(f"first relevant rank among returned (answerable): median={statistics.median(rk) if rk else None} found={len(rk)}/{len(ans)}")
    tk = [x["tokens"] for x in rows]
    P(f"result tokens: mean={statistics.mean(tk):.0f} median={statistics.median(tk):.0f} max={max(tk)} (budget 800)")
    P(f"no hits returned: {sum(1 for x in rows if x['returned'] == 0)}/{n}; non-answerable targets that still got hits: "
      f"{sum(1 for x in rows if not x['answerable'] and x['returned'])}/{n - len(ans)}")
    # ---------- error retrieval
    P("\n## error retrieval")
    errs = []
    for r in hum:
        for d in r["docs"]:
            if d["kind"] == "E" and d["sig"] and len(d["text"].split(" :: ", 1)[-1]) >= 25:
                errs.append((r, d))

    def prior_same(r, d):
        return [(x, e) for x in recs if x["meta"]["last"] and x["meta"]["last"] < r["meta"]["first"] for e in x["docs"]
                if e["kind"] == "E" and e["sig"] == d["sig"]]

    pools = {"ans": [], "fixed": [], "none": []}
    for r, d in errs:
        ps = prior_same(r, d)
        if not ps:
            pools["none"].append((r, d, ps))
        else:
            pools["ans"].append((r, d, ps))
            if any(e["ok"] for _, e in ps):
                pools["fixed"].append((r, d, ps))
    P(f"error docs with usable signature in human sessions={len(errs)}; with an earlier same-signature error={len(pools['ans'])}; "
      f"of those with an observed fix={len(pools['fixed'])}")
    rnd = random.Random(11)
    pick, seen = [], set()
    for r, d, ps in rnd.sample(pools["ans"], len(pools["ans"])):
        if d["sig"] not in seen and len([1 for p in pick if p[0] is r]) < 2:
            seen.add(d["sig"])
            pick.append((r, d, ps))
        if len(pick) == 10:
            break
    neg = rnd.sample(pools["none"], min(5, len(pools["none"])))
    erows = []
    for kind, lst in (("answerable", pick), ("unanswerable", neg)):
        for r, d, ps in lst:
            build_prior(recs, r["meta"]["first"], dbp)
            qtxt = d["text"].split(" :: ", 1)[-1][:300]
            ids = {x["meta"]["session"] for x, _ in ps}
            fixed_ids = {x["meta"]["session"] for x, e in ps if e["ok"]}
            row = {"kind": kind}
            for variant, boost in (("bm25+sig", True), ("bm25", False)):
                res = search(dbp, error=qtxt, max_tokens=500, sig_boost=boost)
                hs = res["hits"]
                row[variant] = {"top1": bool(hs and hs[0]["sid"] in ids), "top5": bool({h["sid"] for h in hs[:5]} & ids),
                                "top1_fix": bool(hs and hs[0]["sid"] in fixed_ids and hs[0]["fixed"] and hs[0]["sig"] == d["sig"]),
                                "top1_claims_fix": bool(hs and hs[0]["fixed"] and hs[0]["exact"]), "n": len(hs), "tok": res["tokens"]}
            erows.append(row)
            priv.append(f"## error[{kind}] {r['meta']['session'][:6]}\nquery: {qtxt[:200]!r}\n{search(dbp, error=qtxt, max_tokens=300)['text']}\n")
    a = [x for x in erows if x["kind"] == "answerable"]
    u = [x for x in erows if x["kind"] == "unanswerable"]
    for v in ("bm25+sig", "bm25"):
        P(f"[{v}] answerable n={len(a)}: top1 same-error={sum(x[v]['top1'] for x in a)} top5={sum(x[v]['top5'] for x in a)} "
          f"top1 shows an observed fix for the same error={sum(x[v]['top1_fix'] for x in a)}; unanswerable n={len(u)}: "
          f"top1 still claims an observed fix={sum(x[v]['top1_claims_fix'] for x in u)}; mean tokens={statistics.mean(x[v]['tok'] for x in erows):.0f}")
    # ---------- citations
    P("\n## citation check (top-5 hits of the first 10 file queries: does `show --around idx` contain the indexed text?)")
    ok = tot = 0
    for r in targets[:10]:
        build_prior(recs, r["meta"]["first"], dbp)
        q = next(d["text"] for d in r["docs"] if d["kind"] == "U")[:400]
        res = search(dbp, q, max_tokens=800)
        c = sqlite3.connect(dbp)
        for h in res["hits"][:5]:
            row = c.execute("SELECT f.text FROM docs d JOIN fts f ON f.rowid=d.id WHERE d.sid=? AND d.idx=? AND d.kind IN ('U','A','P')",
                            (h["sid"], h["idx"])).fetchone()
            if not row:
                continue
            tot += 1
            snippet = " ".join(row[0].split())[:40]
            shown = " ".join(show(dbp, h["sid"][:8], h["idx"], 2000).split())
            ok += snippet in shown
        c.close()
    P(f"cited message found at the cited index: {ok}/{tot}")
    Path(private).write_text("\n".join(priv), encoding="utf-8")
    # ---------- timings
    P("\n## timings")
    db = str(Path(work) / "full.db")
    if os.path.exists(db):
        os.remove(db)
    t = time.time()
    res = index_dir(src, db)
    raw = sum(e.stat().st_size for e in os.scandir(src) if e.is_file() and e.name.endswith(".jsonl"))
    P(f"full index: {time.time() - t:.1f}s sessions={res['indexed']} docs={res['docs']} failed={res['failed']} db_bytes={os.path.getsize(db)} raw_bytes={raw}")
    t = time.time()
    res = index_dir(src, db)
    P(f"re-index, nothing changed: {time.time() - t:.2f}s indexed={res['indexed']}")
    c = sqlite3.connect(db)
    for label in ("largest", "median-size"):
        rs = c.execute("SELECT sid,size FROM sessions ORDER BY size").fetchall()
        sid, size = rs[-1] if label == "largest" else rs[len(rs) // 2]
        c.execute("UPDATE sessions SET size=0 WHERE sid=?", (sid,))
        c.commit()
        t = time.time()
        res = index_dir(src, db)
        P(f"re-index one changed transcript ({label}, {size / 1e6:.1f} MB): {time.time() - t:.2f}s indexed={res['indexed']}")
    qs = ["database migration", "dark mode", "failing test", "deploy", "ticket classifier", "signature check", "retry policy", "dns lookup"]
    t = time.time()
    for q in qs * 5:
        search(db, q, max_tokens=800)
    P(f"search latency: {(time.time() - t) / (len(qs) * 5) * 1000:.0f} ms/query (full corpus)")
    # ---------- redaction audit
    c = sqlite3.connect(db)
    blob = "\n".join(r[0] or "" for r in c.execute("SELECT text FROM fts"))
    pats = {"ghp_": r"gh[pousr]_[A-Za-z0-9]{30,}", "sk-": r"\bsk-[A-Za-z0-9_\-]{16,}", "jwt": r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.",
            "AKIA": r"\bAKIA[0-9A-Z]{16}", "password=value": r"(?i)password\s*[:=]\s*[\"']?(?!\[REDACTED\])[^\s\"';,&]{4,}",
            "privkey": r"BEGIN [A-Z ]*PRIVATE KEY"}
    P(f"\n## redaction audit on stored text ([REDACTED] markers={blob.count('[REDACTED]')}); leaks found by independent regexes")
    P(", ".join(f"{k}: {len(re.findall(v, blob))}" for k, v in pats.items()))
    Path(private.replace(".private.md", ".summary.private.md")).write_text("\n".join(out), encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:5])
