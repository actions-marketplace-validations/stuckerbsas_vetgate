"""Measure `vetgate run` condensation on saved outputs: tokens raw vs condensed (chars/4) + a fact-survival check.

  python tools/condense_measure.py [--dir tests/condense_fixtures] [--scenarios FILE] [--max-tokens N] [-v]

scenarios.json: {name: {cmd, rc, facts: [substrings that must survive]}}; <dir>/<name>.txt is the raw output.
Exit code 1 when any listed fact was lost.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vetgate.condense.core import DEFAULT_MAX_TOKENS, condense_output  # noqa: E402
from vetgate.condense.model import tokens  # noqa: E402


def measure(directory: Path, scenarios: dict, max_tokens: int, verbose: bool = False):
    rows = []
    for name, sc in scenarios.items():
        f = directory / f"{name}.txt"
        if not f.exists():
            continue
        raw = f.read_text(encoding="utf-8", errors="replace")
        out = condense_output(sc["cmd"].split(), raw, sc["rc"], "<log>", max_tokens)
        lost = [x for x in sc.get("facts", []) if x not in out]
        rows.append((name, tokens(raw), tokens(out), len(sc.get("facts", [])), lost, out))
        if verbose:
            print(f"--- {name}\n{out}\n")
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(Path(__file__).resolve().parents[1] / "tests" / "condense_fixtures"))
    ap.add_argument("--scenarios", default=None)
    ap.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS)
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args(argv)
    d = Path(a.dir)
    sc = json.loads(Path(a.scenarios or d / "scenarios.json").read_text(encoding="utf-8"))
    rows = measure(d, sc, a.max_tokens, a.v)
    print(f"{'scenario':28} {'raw':>9} {'cond':>6} {'ratio':>8} {'facts':>7}  lost")
    for name, r, c, nf, lost, _ in rows:
        print(f"{name:28} {r:9d} {c:6d} {r / max(c, 1):7.1f}x {nf - len(lost):3d}/{nf:<3d}  {'; '.join(lost) or '-'}")
    return 1 if any(x[4] for x in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
