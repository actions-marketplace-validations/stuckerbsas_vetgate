"""Repo-checkout wrapper for the Bash hooks (`vetgate-bash-hook pre|post` when installed from PyPI).
os.path, not pathlib: the pre hook runs before every Bash call and must start fast."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from vetgate.bash_hook import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
