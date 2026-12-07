"""Repo-checkout wrapper for the pre-edit duplicate-helper hook (`vetgate-dupes-hook` when installed from PyPI)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vetgate.dupes_hook import main  # noqa: E402

sys.exit(main())
