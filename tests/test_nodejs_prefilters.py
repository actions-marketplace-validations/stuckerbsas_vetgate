"""The pre-filters that skip a rule when a file cannot contain its sink must be supersets of the rule's triggers:
findings with the filters disabled are identical."""
import os
from pathlib import Path

from vetgate.languages import nodejs

FIXTURES = sorted((Path(__file__).resolve().parent.parent / "fixtures" / "nodejs").glob("*.[jt]s*"))


def _keys(path):
    findings, _ = nodejs.analyze(path, path.read_bytes(), ["security"], {})
    return sorted((f["rule"], f["line"], f["severity"]) for f in findings)


def test_prefilters_do_not_change_findings():
    assert FIXTURES
    for f in FIXTURES:
        os.environ.pop("VETGATE_NO_PREFILTER", None)
        with_filters = _keys(f)
        os.environ["VETGATE_NO_PREFILTER"] = "1"
        try:
            without = _keys(f)
        finally:
            os.environ.pop("VETGATE_NO_PREFILTER", None)
        assert with_filters == without, f.name
