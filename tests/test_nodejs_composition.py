"""Composition probes: source x carrier x carrier x sink for regex-from-input and path traversal. Safe twins (a correct control inserted at a
random point of the chain) must not be reported at medium+; vulnerable twins (no control, or a wrong control) must be."""
import random
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import nodejs_composition_gen as gen  # noqa: E402
from vetgate.languages import nodejs  # noqa: E402


def _run(kind, seed, n):
    rng = random.Random(seed)
    bad = []
    with tempfile.TemporaryDirectory() as d:
        for i in range(n):
            name, code, meta = gen.build(kind, rng, i)
            p = Path(d) / name
            p.write_text(code, encoding="utf-8")
            findings, _ = nodejs.analyze(p, p.read_bytes(), ["security"], {})
            hit = any(f["rule"] == meta["rule"] and f["severity"] in {"medium", "high"} for f in findings)
            if (meta["mode"] == "safe" and hit) or (meta["mode"] != "safe" and not hit):
                bad.append((meta["name"], meta["mode"], meta["ctrl"], meta["c1"], meta["c2"]))
    return bad


def test_regex_compositions():
    assert _run("regex", 101, 120) == []


def test_path_compositions():
    assert _run("path", 102, 120) == []
