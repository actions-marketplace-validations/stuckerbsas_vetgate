"""Repo-checkout wrapper for the rules-on-demand pre-tool hook (`vetgate-rules-hook` when installed from PyPI)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vetgate.rules.hook import main  # noqa: E402

sys.exit(main())
