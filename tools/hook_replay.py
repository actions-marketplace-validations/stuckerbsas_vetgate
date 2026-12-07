"""Offline replay for the graph Read hook. `python tools/hook_replay.py replay|latency <db> <root>`.
Tokens = chars/4 (Read output also carries a line-number prefix, modeled as 7 chars per line on every read)."""
import json, os, random, re, sqlite3, statistics as st, subprocess, sys, tempfile, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vetgate import graph_hook as H

NAMES = ["ComputeAsync", "SendHeartbeatAsync", "ApplyCriticalFailCap", "CountCriticalFails", "TryValidate", "GetGrade", "RedeemCodeAsync",
         "EvaluateAsync", "CalculateScore", "BuildSignature", "SignRequest", "HandleEnroll", "Enroll", "Collect", "GetFleet"]
BAD = ("tests", "_to_delete", "/test", "node_modules")


def tk(chars, lines=0):
    return (chars + 7 * lines) / 4


def read_cost(root, rel, a=None, b=None):
    lines = (root / rel).read_text(encoding="utf-8", errors="replace").split("\n")
    seg = lines if a is None else lines[max(0, a - 1 - 5):b + 5]   # +-5 lines of margin around a range
    return tk(sum(len(x) + 1 for x in seg), len(seg)), len(lines)


def pick(con, root):
    out = []
    for n in NAMES:
        rows = [r for r in con.execute("SELECT f.path,s.name,s.start,s.end,f.nlines,s.kind FROM symbols s JOIN files f ON f.id=s.file_id WHERE s.name=? AND s.kind IN ('method','fn') ORDER BY f.nlines DESC", (n,)) if not any(b in r[0].lower() for b in BAD)]
        if rows:
            out.append(("q", *rows[0]))
    rnd = random.Random(7)
    for lo, hi in [(0, 60), (60, 150), (150, 300), (300, 600), (600, 1500), (1500, 99999)]:
        cand = [r for r in con.execute("SELECT f.path,s.name,s.start,s.end,f.nlines,s.kind FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.nlines>=? AND f.nlines<? AND s.kind IN ('method','fn') AND s.end-s.start>=2", (lo, hi)) if not any(b in r[0].lower() for b in BAD)]
        for r in rnd.sample(cand, min(5, len(cand))):
            out.append(("r", *r))
    return out


def replay(db, root, thresholds=(100, 150, 200, 300, 400, 600)):
    root = Path(root)
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    rows = []
    for src, rel, name, a, b, nl, kind in pick(con, root):
        fid = con.execute("SELECT id,size FROM files WHERE path=?", (rel,)).fetchone()
        full, _ = read_cost(root, rel)
        rng, _ = read_cost(root, rel, a, b)
        txt = H.outline_text(con, fid[0], rel, nl)
        ol = H.tokens(txt) if txt else 0
        gate = bool(txt) and ol <= H.MAX_OUTLINE_SHARE * full   # outline share rule of the hook
        rows.append(dict(src=src, path=rel, sym=name, lines=nl, full=round(full), range=round(rng), outline=ol, gate=gate))
    OH = 40   # extra tool-call round trip (denied call + retry), tokens
    res = {}
    for T in thresholds:
        tot_b = tot_h = 0; sav = []; worse = []; whole_loss = []
        for r in rows:
            use = r["lines"] >= T and r["gate"]
            h = r["outline"] + OH + r["range"] if use else r["full"]
            tot_b += r["full"]; tot_h += h; sav.append(r["full"] - h)
            if h > r["full"]: worse.append((r["path"].split("/")[-1], r["lines"], r["full"], h))
            if use: whole_loss.append(r["outline"] + OH)
        res[T] = dict(total_base=tot_b, total_hook=tot_h, saved=tot_b - tot_h, pct=round(100 * (tot_b - tot_h) / tot_b, 1),
                      median_saving=st.median(sav), median_saving_pct=round(st.median([100 * s / r["full"] for s, r in zip(sav, rows)]), 1),
                      worse=len(worse), fired=sum(1 for r in rows if r["lines"] >= T and r["gate"]),
                      median_whole_file_loss=st.median(whole_loss) if whole_loss else 0, worse_cases=worse[:6])
    return rows, res


def latency(db, root, n=40):
    root = Path(root)
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    big = [r[0] for r in con.execute("SELECT path FROM files WHERE nlines>=400 AND lang='csharp' ORDER BY random() LIMIT ?", (n,))]
    small = [r[0] for r in con.execute("SELECT path FROM files WHERE nlines<100 AND lang='csharp' ORDER BY random() LIMIT ?", (n,))]
    env = dict(os.environ, VETGATE_GRAPH_DB=str(db), VETGATE_GRAPH_ROOT=str(root), VETGATE_GRAPH_HOOK_STATE=tempfile.mkdtemp())
    py = sys.executable
    script = str(Path(__file__).resolve().parents[1] / "hooks" / "graph_read_gate.py")

    def run(rel, sid):
        p = json.dumps({"session_id": sid, "tool_name": "Read", "tool_input": {"file_path": str(root / rel)}})
        t = time.perf_counter()
        o = subprocess.run([py, script], input=p, capture_output=True, text=True, env=env).stdout
        return (time.perf_counter() - t) * 1000, bool(o)
    def pct(x):
        x = sorted(x); return round(x[len(x) // 2]), round(x[min(len(x) - 1, int(len(x) * .95))])
    deny = [run(r, "L1") for r in big]
    again = [run(r, "L1") for r in big]
    sm = [run(r, "L2") for r in small]
    nop = []
    for _ in range(n):
        t = time.perf_counter(); subprocess.run([py, "-c", "pass"], capture_output=True); nop.append((time.perf_counter() - t) * 1000)
    return dict(deny_p50_p95_ms=pct([x[0] for x in deny]), denied=sum(x[1] for x in deny), n_big=len(big),
                second_read_p50_p95_ms=pct([x[0] for x in again]), second_denied=sum(x[1] for x in again),
                small_p50_p95_ms=pct([x[0] for x in sm]), small_denied=sum(x[1] for x in sm), python_startup_p50_p95_ms=pct(nop))

def buckets(rows, OH=40):
    out = []
    for lo, hi in [(0, 100), (100, 300), (300, 600), (600, 1500), (1500, 99999)]:
        rs = [r for r in rows if lo <= r["lines"] < hi and r["gate"]]
        if not rs: continue
        S = [r["full"] - (r["outline"] + OH + r["range"]) for r in rs]
        L = [r["outline"] + OH for r in rs]
        ms, ml = st.median(S), st.median(L)
        out.append(dict(lines=f"{lo}-{hi}", n=len(rs), median_full=st.median([r["full"] for r in rs]), median_saving_single_symbol=ms,
                        median_loss_if_whole_file_needed=ml, breakeven_p_whole=round(ms / (ms + ml), 2) if ms > 0 else None,
                        cases_hook_costs_more=sum(1 for s in S if s < 0)))
    return out



if __name__ == "__main__":
    cmd, db, root = sys.argv[1:4]
    if cmd == "replay":
        rows, res = replay(db, root)
        for r in rows: print(r)
        print(json.dumps(res, indent=1)); print(json.dumps(buckets(rows), indent=1))
    else:
        print(json.dumps(latency(db, root), indent=1))
