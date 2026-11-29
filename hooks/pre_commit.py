"""Backward-compatible wrapper: repos that call `python /path/to/vetgate/hooks/pre_commit.py` keep working.

The logic lives in vetgate/pre_commit.py; installed users can call the `vetgate-pre-commit` console script or use
the pre-commit framework hook (`.pre-commit-hooks.yaml`, id `vetgate`).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vetgate.pre_commit import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
