"""Second eval: (1) error -> observed fix with a ground truth independent of the ranker's signature, (2) calibration of the "nothing relevant" gate
with 2-fold cross validation. Local only; counts go to stdout, real examples to a *.private.md.

usage: python tools/sessions_eval2.py <transcript dir> <workdir> <private-out.md>
"""
from __future__ import annotations

import itertools
import json
import random
import re
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from sessions_eval import build_prior, edited, load  # noqa: E402

from vetgate.sessions.search import search  # noqa: E402


def letters(text: str) -> str:
    """Ground-truth key, deliberately different from the ranker's `sig`: letters of the most error-looking line only."""
    ls = [l for l in text.splitlines() if l.strip()]
    line = next((l for l in ls if re.search(r"(?i)error|exception|fail|cannot|denied|not found|invalid|refused|timeout|unexpected", l)), ls[0] if ls else "")
    return re.sub(r"[^a-z]", "", line.lower())[:80]


def main(src, work, private):
    out = []

    def P(s=""):
        print(s)
        out.append(s)

    recs = load(src, work)
    hum = [r for r in recs if r["meta"]["kind"] == "human"]
    dbp = str(Path(work) / "prior2.db")
    priv = ["# SESSIONS eval2 real examples (PRIVATE)\n"]
    # ---------------- (1) error -> fix
    cands = []
    for r in hum:
        for d in r["docs"]:
            body = d["text"].split(" :: ", 1)[-1]
            if d["kind"] == "E" and len(letters(body)) >= 25:
                prior = [(x, e) for x in recs if x["meta"]["last"] and x["meta"]["last"] < r["meta"]["first"] for e in x["docs"]
                         if e["kind"] == "E" and letters(e["text"].split(" :: ", 1)[-1]) == letters(body)]
                if prior:
                    cands.append((r, d, prior))
    P(f"error docs with an earlier error having the same letters-only key line: {len(cands)}; with an observed fix among them: "
      f"{sum(1 for _, _, p in cands if any(e['ok'] for _, e in p))}")
    rnd = random.Random(21)
    rnd.shuffle(cands)
    pick, seen = [], set()
    for r, d, p in cands:
        k = letters(d["text"].split(" :: ", 1)[-1])
        if k not in seen:
            seen.add(k)
            pick.append((r, d, p))
        if len(pick) == 10:
            break
    rows = []
    for r, d, p in pick:
        build_prior(recs, r["meta"]["first"], dbp)
        q = d["text"].split(" :: ", 1)[-1][:300]
        ids = {x["meta"]["session"] for x, _ in p}
        fixed_ids = {x["meta"]["session"] for x, e in p if e["ok"]}
        res = search(dbp, error=q, max_tokens=500)
        h = res["hits"][0] if res["hits"] else None
        rows.append({"top1": bool(h and h["sid"] in ids), "top5": bool({x["sid"] for x in res["hits"][:5]} & ids),
                     "gt_has_fix": bool(fixed_ids), "shown_fix": bool(h and h["fixed"] and h["exact"]), "tok": res["tokens"],
                     "has_edit_lines": "edited " in res["text"] and " L" in res["text"], "has_why": "why[model@" in res["text"], "has_rerun_idx": bool(re.search(r" @\d+", res["text"]))})
        priv.append(f"## error pick {r['meta']['session'][:6]}\nquery: {q[:200]!r}\nGT earlier same-key sessions with fix: {[s[:6] for s in fixed_ids]}\n{res['text']}\n")
    n = len(rows)
    P(f"[10 answerable error queries, GT = same letters-only key line in an earlier session] top1 same error={sum(x['top1'] for x in rows)}/{n} top5={sum(x['top5'] for x in rows)}/{n}")
    P(f"earlier occurrence had an observed fix (GT side): {sum(x['gt_has_fix'] for x in rows)}/{n}; fix shown in our top-1: {sum(x['shown_fix'] for x in rows)}/{n}; "
      f"shown fix has file+lines: {sum(x['has_edit_lines'] for x in rows)}; has explaining model message: {sum(x['has_why'] for x in rows)}; has rerun citation: {sum(x['has_rerun_idx'] for x in rows)}; "
      f"mean tokens={statistics.mean(x['tok'] for x in rows):.0f}")
    # ---------------- (2) none gate
    elig = []
    for r in hum:
        us = [d for d in r["docs"] if d["kind"] == "U"]
        if us and len(us[0]["text"]) >= 30 and edited(r) and sum(1 for x in recs if x["meta"]["last"] and x["meta"]["last"] < r["meta"]["first"]) >= 20:
            elig.append(r)
    rnd = random.Random(7)
    targets = sorted(rnd.sample(elig, min(30, len(elig))), key=lambda x: x["meta"]["first"])
    data = []
    for r in targets:
        build_prior(recs, r["meta"]["first"], dbp)
        q = next(d["text"] for d in r["docs"] if d["kind"] == "U")[:400]
        te = edited(r)
        prior = [x for x in recs if x["meta"]["last"] and x["meta"]["last"] < r["meta"]["first"]]
        rel = {x["meta"]["session"] for x in prior if edited(x) & te}
        res = search(dbp, q, max_tokens=800, min_score=0, min_cov=0)
        data.append({"answerable": bool(rel), "hits": [{"rel": h["sid"] in rel, "score": h["score"], "cov": h["cov"], "fileov": h["fileov"]} for h in res["hits"]]})
    P(f"\n## none gate: targets={len(data)} answerable={sum(d['answerable'] for d in data)}")

    def simulate(ds, ms, mc):
        none_t = none_ok = kept_hits = ans_hit = 0
        for d in ds:
            strong = [h for h in d["hits"] if h["fileov"] or (h["score"] >= ms and h["cov"] >= mc)]
            if not strong:
                none_t += 1
                none_ok += (not d["answerable"])
            elif d["answerable"] and any(h["rel"] for h in strong[:5]):
                ans_hit += 1
        return none_t, none_ok, ans_hit

    scores = sorted({h["score"] for d in data for h in d["hits"]})
    grid = [(ms, mc) for ms in [0.0] + scores[:: max(1, len(scores) // 25)] for mc in (0.0, 0.2, 0.3)]

    def fit(ds):
        base = simulate(ds, 0, 0)[2]
        best = None
        for ms, mc in grid:
            nt, nok, ah = simulate(ds, ms, mc)
            if ah < base:
                continue                                  # recall@5 on answerable must not drop
            key = (nok - (nt - nok) * 3, -ms, -mc)         # a wrong `none` costs 3 right ones
            if best is None or key > best[0]:
                best = (key, ms, mc)
        return best[1], best[2]

    idx = list(range(len(data)))
    random.Random(3).shuffle(idx)
    folds = [[data[i] for i in idx[0::2]], [data[i] for i in idx[1::2]]]
    tot = [0, 0, 0, 0, 0]
    for a, b in ((0, 1), (1, 0)):
        ms, mc = fit(folds[a])
        nt, nok, ah = simulate(folds[b], ms, mc)
        base = simulate(folds[b], 0, 0)[2]
        na = sum(d["answerable"] for d in folds[b])
        P(f"fold train->test: thresholds score>={ms:.2f} cov>={mc:.1f}; test none={nt} correct={nok}; recall@5 answerable {ah}/{na} (without gate {base}/{na})")
        tot = [tot[0] + nt, tot[1] + nok, tot[2] + ah, tot[3] + base, tot[4] + na]
    P(f"cross-validated total: none returned {tot[0]} times, truly no antecedent in {tot[1]}; non-answerable targets={len(data) - tot[4]}; "
      f"recall@5 on answerable {tot[2]}/{tot[4]} vs {tot[3]}/{tot[4]} without the gate")
    ms, mc = fit(data)
    nt, nok, ah = simulate(data, ms, mc)
    P(f"final thresholds fit on all 30 (in-sample, optimistic): score>={ms:.2f} cov>={mc:.1f}: none={nt} correct={nok}; recall@5 answerable {ah}/{sum(d['answerable'] for d in data)}")
    Path(work, "thresholds.json").write_text(json.dumps({"min_score": ms, "min_cov": mc}))
    Path(private).write_text("\n".join(priv), encoding="utf-8")
    Path(private.replace(".private.md", ".summary.private.md")).write_text("\n".join(out), encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:4])
