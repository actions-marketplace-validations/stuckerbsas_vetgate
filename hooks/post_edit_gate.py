"""Repo-checkout wrapper for the post-edit hook. Installed users can call `vetgate-hook` directly."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vetgate.hook import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
