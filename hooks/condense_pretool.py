"""Repo-checkout wrapper for the condense PreToolUse(Bash) hook prototype (see docs/condense-hook.md)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vetgate.condense.hookrewrite import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
