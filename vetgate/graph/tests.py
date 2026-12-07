"""Test layer: which tests exercise which functions. Own table (test_links), keyed by path + qualified name so it survives
re-parsing. Provenance: 'coverage' (ingested per-test coverage, timestamped, goes stale when code changes) or 'static'
(derived at query time from the call edges, never stored: hop 1 direct / hop 2 one step further). Only coverage links are stored."""
from __future__ import annotations

import json
import re
import subprocess
import time

CODE = ("fn", "method")
SCHEMA = """
CREATE TABLE IF NOT EXISTS test_links(test_path TEXT, test_name TEXT, target_path TEXT, target_name TEXT, prov TEXT, hop INTEGER, ts INTEGER, stale INTEGER DEFAULT 0, conf TEXT DEFAULT 'r');
CREATE INDEX IF NOT EXISTS i_tl_target ON test_links(target_path, target_name);
CREATE INDEX IF NOT EXISTS i_tl_test ON test_links(test_path, test_name);
"""


def ensure_schema(db):
    db.executescript(SCHEMA)


def _q(db, sid):
    r = db.execute("SELECT s.name,p.name,p.kind,f.path FROM symbols s LEFT JOIN symbols p ON s.parent=p.id JOIN files f ON f.id=s.file_id WHERE s.id=?", (sid,)).fetchone()
    if not r:
        return None
    nm, pn, pk, path = r
    return path, (f"{pn}.{nm}" if pn and pk not in ("fn", "method", "route") else nm)


def on_files_changed(db, paths):
    """Code or test file changed/removed: keep coverage mappings but mark them stale until the next coverage run."""
    for p in paths:
        db.execute("UPDATE test_links SET stale=1 WHERE prov='coverage' AND (target_path=? OR test_path=?)", (p, p))


def _targets(db, sid):
    """Non-test functions/methods called from symbol sid -> {id: conf}. conf r = resolved edge, h = heuristic edge, or an
    interface/base call that reaches several implementations. A call through an interface also reaches its implementations."""
    q = ("SELECT d.id, MAX(r.conf) FROM refs r JOIN symbols d ON d.id=r.dst WHERE r.src IN (SELECT id FROM symbols WHERE id=? OR parent=?) "
         "AND r.kind IN ('call','handler') AND r.conf IN ('r','h') AND d.is_test=0 AND d.kind IN ('fn','method') GROUP BY d.id")
    out = {r[0]: ("r" if r[1] == "r" else "h") for r in db.execute(q, (sid, sid))}
    for d, c in list(out.items()):
        row = db.execute("SELECT parent,name FROM symbols WHERE id=?", (d,)).fetchone()
        if row and row[0]:
            impl = [r[0] for r in db.execute(
                "SELECT m.id FROM refs e JOIN symbols m ON m.parent=e.src AND m.name=? AND m.kind IN ('fn','method') WHERE e.kind='extends' AND e.dst=?", (row[1], row[0]))]
            for i in impl:
                out.setdefault(i, c if len(impl) == 1 else "h")
    return out


def ingest(db, root, fmt, text, test=None):
    """Per-test coverage -> coverage links. fmt: lcov | cobertura | json ({"test": ["path:Qual.name", ...]}). `test` labels the
    whole report (one test or one test class run alone). Replaces earlier coverage links of the same test, clears stale."""
    ts = int(time.time())
    per: dict[str, set] = {}
    if fmt == "json":
        for t, lst in json.loads(text).items():
            per[t] = {tuple(x.split(":", 1)) for x in lst}
    else:
        hits = _parse_lcov(text) if fmt == "lcov" else _parse_cobertura(text)
        got = set()
        for path, lines in hits.items():
            path = path.replace("\\", "/")
            cand = db.execute("SELECT id,path FROM files WHERE ? LIKE '%'||path OR path LIKE '%'||?", (path, path.lstrip("./"))).fetchall()
            for fid, fp in cand:
                for ln in lines:
                    r = db.execute("SELECT id FROM symbols WHERE file_id=? AND is_test=0 AND kind IN ('fn','method') AND start<=? AND end>=? ORDER BY (end-start) LIMIT 1", (fid, ln, ln)).fetchone()
                    if r:
                        got.add(_q(db, r[0]))
        per[test or "?"] = got
    n = 0
    for t, targets in per.items():
        tp = None
        row = db.execute("SELECT f.path FROM symbols s JOIN files f ON f.id=s.file_id LEFT JOIN symbols p ON s.parent=p.id WHERE s.is_test=1 AND (s.name=? OR p.name||'.'||s.name=? OR p.name=?) LIMIT 1", (t, t, t)).fetchone()
        tp = row[0] if row else ""
        db.execute("DELETE FROM test_links WHERE prov='coverage' AND test_name=?", (t,))
        db.executemany("INSERT INTO test_links VALUES(?,?,?,?,?,?,?,0,'r')", [(tp, t, p, nm, "coverage", 0, ts) for p, nm in targets if p])
        n += len(targets)
    db.commit()
    return {"tests": len(per), "links": n}


def _parse_lcov(text):
    out, cur = {}, None
    for ln in text.splitlines():
        if ln.startswith("SF:"):
            cur = ln[3:].strip()
            out[cur] = set()
        elif ln.startswith("DA:") and cur:
            a, _, b = ln[3:].partition(",")
            if b.split(",")[0].strip() not in ("0", ""):
                out[cur].add(int(a))
    return out


def _parse_cobertura(text):
    out = {}
    for m in re.finditer(r'<class [^>]*filename="([^"]+)"[^>]*>(.*?)</class>', text, re.S):
        s = out.setdefault(m.group(1), set())
        for n, h in re.findall(r'<line number="(\d+)" hits="(\d+)"', m.group(2)):
            if int(h) > 0:
                s.add(int(n))
    return out


def diff_targets(db, root, rng):
    """git diff -U0 <range> -> (changed code symbol ids, changed test file paths)."""
    out = subprocess.run(["git", "diff", "-U0", "--no-color", rng], cwd=str(root), capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    cur, ranges = None, {}
    for ln in out.splitlines():
        if ln.startswith("+++ b/"):
            cur = ln[6:]
            ranges[cur] = []
        elif ln.startswith("@@") and cur:
            m = re.search(r"\+(\d+)(?:,(\d+))?", ln)
            a, n = int(m.group(1)), int(m.group(2) or 1)
            ranges[cur].append((a, a + max(n, 1) - 1))
    return ranges


def tests_for(db, symbol_ids=(), file_path=None, ranges=None, include_stale=True, limit=500, static=None):
    """-> list of dicts {test_path,test_name,prov,hop,stale,conf,score,targets}. Direct/coverage first.
    static(ids) -> {test symbol id: (hop, conf)} supplies the static layer (computed from the call edges by the query layer)."""
    ids = list(symbol_ids)
    if file_path:
        ids += [sid for sid, in db.execute("SELECT s.id FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.path=? AND s.kind IN ('fn','method') AND s.is_test=0", (file_path,))]
    direct_tests = []
    for path, rs in (ranges or {}).items():
        for a, b in rs:
            ids += [sid for sid, in db.execute("SELECT s.id FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.path=? AND s.kind IN ('fn','method') AND s.is_test=0 AND s.start<=? AND s.end>=?", (path, b, a))]
            for sid, in db.execute("SELECT s.id FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.path=? AND s.is_test=1 AND s.start<=? AND s.end>=?", (path, b, a)):
                direct_tests.append(_q(db, sid))
    ids = list(dict.fromkeys(ids))
    res: dict = {}
    for sid in ids:
        p, n = _q(db, sid)
        for tp, tn, prov, hop, ts, stale, cf in db.execute("SELECT test_path,test_name,prov,hop,ts,stale,conf FROM test_links WHERE target_path=? AND target_name=?", (p, n)):
            if stale and not include_stale:
                continue
            k = (tp, tn)
            r = res.setdefault(k, {"test_path": tp, "test_name": tn, "prov": prov, "hop": hop, "stale": stale, "ts": ts, "targets": set(), "conf": cf})
            r["targets"].add(n)
            if (prov == "coverage") and r["prov"] != "coverage":
                r.update(prov=prov, hop=hop, stale=stale, ts=ts)
    if static is not None and ids:
        for tid, (hop, cf) in static(ids).items():
            k = _q(db, tid)
            if k is None:
                continue
            r = res.setdefault(k, {"test_path": k[0], "test_name": k[1], "prov": "static", "hop": hop, "stale": 0, "ts": 0, "targets": set(), "conf": cf})
            r["targets"].add(str(tid))
            if r["prov"] == "static":
                r["hop"] = min(r["hop"], hop)
                if cf == "r":
                    r["conf"] = "r"
    for tp, tn in direct_tests:
        res.setdefault((tp, tn), {"test_path": tp, "test_name": tn, "prov": "changed", "hop": 0, "stale": 0, "ts": 0, "targets": set(), "conf": "r"})
    order = sorted(res.values(), key=lambda r: (r["prov"] != "changed", r["prov"] != "coverage", r["hop"], -len(r["targets"]), r["test_path"], r["test_name"]))
    return order[:limit]


def _forward(db, tp, tn):
    """Static targets of a test, computed from the call edges: (hop-1 set, all set) of (path, name)."""
    h1, allt = set(), set()
    rows = db.execute("SELECT s.id FROM symbols s JOIN files f ON f.id=s.file_id LEFT JOIN symbols p ON s.parent=p.id WHERE f.path=? AND s.is_test=1 AND (s.name=? OR p.name||'.'||s.name=?)", (tp, tn.split(".")[-1], tn)).fetchall()
    for (tid,) in rows:
        direct = _targets(db, tid)
        h1.update(_q(db, d) for d in direct)
        allt.update(h1)
        for d in direct:
            allt.update(_q(db, h) for h in _targets(db, d))
    return h1, allt


def agreement(db):
    """Static vs coverage on tests that have both. precision = static targets that coverage confirms; recall = covered
    functions that static found (coverage is deep: it also sees everything below the tests' direct calls)."""
    tot = {"tests": 0, "cov": 0, "static": 0, "both": 0, "hop1_static": 0, "hop1_both": 0}
    for tp, tn in db.execute("SELECT DISTINCT test_path,test_name FROM test_links WHERE prov='coverage'").fetchall():
        cov = set(db.execute("SELECT target_path,target_name FROM test_links WHERE prov='coverage' AND test_name=?", (tn,)).fetchall())
        h1, st = _forward(db, tp, tn)
        if not st:
            continue
        tot["tests"] += 1
        tot["cov"] += len(cov)
        tot["static"] += len(st)
        tot["both"] += len(cov & st)
        tot["hop1_static"] += len(h1)
        tot["hop1_both"] += len(h1 & cov)
    tot["precision"] = round(tot["both"] / tot["static"], 2) if tot["static"] else None
    tot["precision_hop1"] = round(tot["hop1_both"] / tot["hop1_static"], 2) if tot["hop1_static"] else None
    tot["recall"] = round(tot["both"] / tot["cov"], 2) if tot["cov"] else None
    return tot


def filter_string(rows):
    """rows: [(lang, test dict)] -> ready-to-run commands, one per language, from the adapter's test_run/test_name templates."""
    from .adapters import REGISTRY
    by: dict = {}
    for lang, t in rows:
        by.setdefault(lang, []).append(t)
    cmds = []
    for lang, ts in by.items():
        ad = REGISTRY.get(lang)
        if ad is None or not ad.test_run:
            cmds.append("# " + " ".join(sorted({t["test_path"] for t in ts})))
            continue
        esc = (lambda n: re.escape(n)) if "{files}" in ad.test_run else (lambda n: n)
        names = sorted({esc(t["test_name"] if "{files}" not in ad.test_run else t["test_name"].split(".")[-1]) for t in ts})
        cmds.append(ad.test_run.format(names=ad.test_sep.join(ad.test_name.format(n=n) for n in names), files=" ".join(sorted({t["test_path"] for t in ts}))))
    return cmds
