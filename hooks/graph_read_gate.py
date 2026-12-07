"""Repo-checkout wrapper for the graph Read hook. Installed users can call `vetgate-graph-hook` directly."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vetgate.graph_hook import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
