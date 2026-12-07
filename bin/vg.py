"""Repo-checkout launcher for the `vetgate` CLI (installed users run `vetgate`). Named vg.py so it does not shadow the package."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vetgate.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
