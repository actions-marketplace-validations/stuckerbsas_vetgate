"""6.5 measurement (free, local): fixed-context tokens per init profile, and rules on demand vs today's rules on a repo.

Tokens = characters / 4 (no tokenizer offline). Read-only on the measured repo: the rules index is cached under --cache.
    python tools/measure_65.py --repo <path-to-repo> --cache <scratch>/rules-index.json --days 30
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vetgate import init as I  # noqa: E402
from vetgate.graph.mcp import tool_list  # noqa: E402
from vetgate.rules import ondemand as O  # noqa: E402


def tok(s: str) -> int:
    return round(len(s) / 4)


def profile_context(profile: str | None) -> dict:
    with tempfile.TemporaryDirectory() as d:
        it = I.Init(Path(d), Path(d) / "user.json", profile=profile)
        it.skill()
        skill = (Path(d) / ".claude" / "skills" / "vetgate" / "SKILL.md").read_text(encoding="utf-8")
    tools = json.dumps({"tools": tool_list("simple" if profile == "small" else False)}, ensure_ascii=False)
    desc = skill.split("---", 2)[1]
    return {"tools_list": tok(tools), "skill_description": tok(desc), "skill_body": tok(skill), "fixed": tok(tools) + tok(skill)}


def git(repo: Path, *a) -> str:
    return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, check=True).stdout.decode("utf-8", "replace")


def sessions(repo: Path, days: int) -> list:
    out = git(repo, "log", f"--since={days}.days", "--no-merges", "--format=format:@@%h", "--name-only")
    res = []
    for c in out.split("@@")[1:]:
        ls = [l.strip() for l in c.splitlines() if l.strip()]
        if len(ls) > 1:
            res.append((ls[0], ls[1:]))
    return res


def rules_measure(repo: Path, cache: Path, days: int, rdir: str = ".claude/rules", max_traps: int = 3) -> dict:
    claude = (repo / "CLAUDE.md").read_text(encoding="utf-8")
    rules = O.load_index(repo, rdir, cache=cache, db=repo / ".vetgate" / "graph.db")
    bodies = {r.path: O.frontmatter((repo / r.path).read_text(encoding="utf-8"))[1] for r in rules}
    pre = git(repo, "show", "167b326^:CLAUDE.md")
    rows = []
    for sha, files in sessions(repo, days):
        today = {r.path for r in rules for f in files if O.matches(r.globs, f)}
        seen, od = set(), 0
        for f in files:
            res = O.for_file(rules, f, max_traps)
            new = []
            for r, traps, n in res:
                keep = [(ti, t) for ti, t in traps if (r.path, ti) not in seen]
                seen |= {(r.path, ti) for ti, _ in keep}
                if keep:
                    new.append((r, keep, n))
            if new:
                od += tok("vetgate rules on demand (only what applies to this file):\n" + O.render(new, f))
        rows.append({"sha": sha, "files": len(files), "today": tok(claude) + sum(tok(bodies[p]) for p in today),
                     "ondemand": tok(claude) + od, "loads_rule": bool(today), "traps": len(seen)})
    n = len(rows)
    mean = lambda k, rs: sum(r[k] for r in rs) / len(rs) if rs else 0  # noqa: E731
    hit = [r for r in rows if r["loads_rule"]]
    return {"sessions": n, "sessions_loading_a_rule": len(hit), "claude_md": tok(claude), "claude_md_pre_split": tok(pre),
            "rule_files": {p: tok(b) for p, b in bodies.items()}, "traps": {r.path: len(r.traps) for r in rules},
            "mean_today": round(mean("today", rows)), "mean_ondemand": round(mean("ondemand", rows)),
            "hit_mean_today": round(mean("today", hit)), "hit_mean_ondemand": round(mean("ondemand", hit)),
            "hit_mean_traps": round(mean("traps", hit), 1), "max_ondemand": max((r["ondemand"] for r in rows), default=0),
            "rows": rows}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", required=True)
    ap.add_argument("--cache", required=True)
    ap.add_argument("--days", type=int, default=30)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    res = {"profiles": {"full (default)": profile_context(None), "full": profile_context("full"), "small": profile_context("small")},
           "rules": rules_measure(Path(a.repo), Path(a.cache), a.days)}
    Path(a.out).write_text(json.dumps(res, indent=1, ensure_ascii=False), encoding="utf-8")
    r = res["rules"]
    p = res["profiles"]
    print("profiles fixed tokens:", {k: v["fixed"] for k, v in p.items()}, f"small/full = {p['small']['fixed'] / p['full']['fixed']:.2f}")
    print(f"rules: {r['sessions']} sessions ({r['sessions_loading_a_rule']} load a rule); mean today {r['mean_today']} -> "
          f"on demand {r['mean_ondemand']} ({r['mean_ondemand'] / r['mean_today']:.2f}); only rule sessions "
          f"{r['hit_mean_today']} -> {r['hit_mean_ondemand']}; pre-split CLAUDE.md {r['claude_md_pre_split']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
