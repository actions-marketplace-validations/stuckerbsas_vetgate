"""Measurements for MEMORY-REPORT.md. Usage: python tools/memory_eval.py <workdir> <transcript.jsonl>...
Reads transcripts by exact path, writes stores under <workdir>, prints JSON. Local only."""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vetgate.memory.cli import main as mem  # noqa: E402
from vetgate.memory.check import expired  # noqa: E402
from vetgate.memory.distill import executes, cmd_norm  # noqa: E402
from vetgate.memory.show import select  # noqa: E402
from vetgate.memory.store import Store  # noqa: E402
from vetgate.memory.transcript import read_events  # noqa: E402
from vetgate.memory.util import now_utc, posix, tok, under  # noqa: E402


def quiet(argv):
    import contextlib
    import io
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return mem(argv)


def explored_files(ev, root, until=None):
    """Distinct files Read, or Grep'd by file path, before the first final answer / `until` event index."""
    out = []
    for e in ev:
        if e["k"] != "tool":
            continue
        i = e["i"]
        p = i.get("file_path") if e["n"] == "Read" else (i.get("path") if e["n"] == "Grep" else None)
        if p and re.search(r"\.\w{1,5}$", p):
            rel = under(p, root) or posix(p)
            if rel not in out:
                out.append(rel)
    return out


def covered(store, rel, now):
    live = [it for it in store.items.values() if not it.stale and not expired(it, now) and it.status != "rejected"]
    hits = [it for it in live if any(a.get("f", "").lower() == rel.lower() for a in it.anchors) or rel.lower() in it.text.lower()]
    return hits


def main():
    wd, files = Path(sys.argv[1]), sys.argv[2:]
    out = {}
    now = now_utc()
    meta = {}
    for f in files:
        m, ev = read_events(f)
        meta[Path(f).stem] = (m, ev)
    raw = sum(m["raw_chars"] for m, _ in meta.values())
    conv = 0
    for m, ev in meta.values():
        conv += sum(len(e.get("x", "")) for e in ev if e["k"] in ("human", "harness", "atext"))
        conv += sum(len(json.dumps(e["i"])) + len((e["r"] or {}).get("x", "")) for e in ev if e["k"] == "tool")
    # ---- full distill of all sessions
    full = wd / "full"
    quiet(["--dir", str(full), "distill", *files])
    st = Store(str(full))
    out["raw_tokens"], out["conv_tokens"] = raw // 4, conv // 4
    by = {}
    for it in st.items.values():
        k = f"{it.type}|{it.status}{'(' + it.ev + ')' if it.ev else ''}|{it.via}"
        by[k] = by.get(k, 0) + 1
    out["items"], out["by"] = len(st.items), dict(sorted(by.items()))
    out["stale"], out["conflicts"] = sum(1 for i in st.items.values() if i.stale), sum(1 for i in st.items.values() if i.conflicts)
    for n in (600, 1200, 3000):
        hdr, body, total, shown, hid = select(st, now, max_tokens=n)
        out[f"show_default_{n}"] = {"tokens": total, "items": len(shown), "hidden": hid}
    hdr, body, total, shown, hid = select(st, now, max_tokens=100000, include_proposed=True)
    out["show_everything"] = {"tokens": total, "items": len(shown)}
    out["items_file_tokens"] = tok((full / "items.jsonl").read_text(encoding="utf-8"))
    # ---- hold-out on the LAST listed session, twin excluded or not
    last = files[-1]
    lm, lev = meta[Path(last).stem]
    root = posix(lm["cwd"])
    exp = explored_files(lev, root)
    twin_before = lm["first"]
    out["holdout"] = {"session": Path(last).stem[:8], "explored_files": len(exp), "questions_to_user": 0}
    for label, cond in (("without_twin", lambda p: Path(p).stem not in (Path(last).stem, files[-2] and Path(files[-2]).stem)),
                        ("with_twin", lambda p: Path(p).stem != Path(last).stem)):
        d = wd / ("ho_" + label)
        quiet(["--dir", str(d), "distill", *[f for f in files if cond(f)]])
        s2 = Store(str(d))
        hit = {r: covered(s2, r, now) for r in exp}
        _, body, tot, shown, _ = select(s2, now, max_tokens=1200)
        shown_ids = {i.id for i in shown}
        out["holdout"][label] = {"items": len(s2.items), "files_with_any_item": sum(1 for v in hit.values() if v),
                                 "files_covered_by_default_show": sum(1 for v in hit.values() if any(i.id in shown_ids for i in v)),
                                 "files_covered_by_show_for_file": sum(1 for r in exp if any(
                                     any(a.get("f", "").lower() == r.lower() for a in i.anchors) for i in select(s2, now, for_=r, max_tokens=1200)[3])),
                                 "show_tokens": tot}
    # ---- second hold-out: the only interactive session (13 human turns), the other five as memory
    inter = [f for f in files if any(e["k"] == "human" for e in meta[Path(f).stem][1])]
    if inter:
        t = inter[0]
        m, ev = meta[Path(t).stem]
        others = [f for f in files if f != t]
        d = wd / "ho_interactive"
        quiet(["--dir", str(d), "distill", *others])
        s3 = Store(str(d))
        exp2 = explored_files(ev, posix(m["cwd"]))
        cmds = []
        for e in ev:
            if e["k"] == "tool" and e["n"] == "Bash":
                c = cmd_norm(e["i"].get("command", ""))
                if executes(c) and "<<" not in c and "$S" not in c:
                    cmds.append(c)
        mem_cmds = [i.text for i in s3.items.values() if i.text.startswith("run:")]
        _, _, tot, shown, _ = select(s3, now, max_tokens=1200)
        out["holdout_interactive"] = {
            "session": Path(t).stem[:8], "explored_files": len(exp2),
            "files_with_any_item": sum(1 for r in exp2 if covered(s3, r, now)),
            "commands_run": len(cmds), "commands_in_memory": sum(1 for c in cmds if any(c[:80] in m_ for m_ in mem_cmds)),
            "human_turns": sum(1 for e in ev if e["k"] == "human"), "memory_items": len(s3.items), "show_tokens": tot}
    print(json.dumps(out, indent=1))


main()
