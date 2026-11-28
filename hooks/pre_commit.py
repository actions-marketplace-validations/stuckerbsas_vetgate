"""git pre-commit hook: vetgate on the staged files.

Blocks the commit on medium+ findings (any focus); lists low findings as information only.
Install: vetgate install-hook (or copy hooks/pre-commit.sample into .git/hooks/pre-commit).
Skip once: git commit --no-verify.
Findings recorded in .vetgate-baseline.json at the repo top-level are hidden (the CLI auto-uses it).
.vetgate.toml in the repo root applies (exclude, disable, thresholds, severity); focus and min_severity are fixed here.
"""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vetgate.cli import main as vetgate  # noqa: E402


def staged() -> list[str]:
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
                         capture_output=True, text=True, check=True).stdout
    return [f for f in out.splitlines() if f.strip()]


def main() -> int:
    files = staged()
    if not files:
        return 0
    lst = Path(subprocess.run(["git", "rev-parse", "--git-dir"], capture_output=True, text=True).stdout.strip()) / "vetgate-staged.txt"
    lst.write_text("\n".join(files), encoding="utf-8")
    print("vetgate: low findings (not blocking)", file=sys.stderr)
    vetgate(["--files-from", str(lst), "--focus", "all", "--min-severity", "low", "--format", "compact", "--no-fail"])
    code = vetgate(["--files-from", str(lst), "--focus", "all", "--min-severity", "medium", "--format", "text"])
    if code == 1:
        print("vetgate: commit blocked by medium+ findings. Fix them, add `vetgate-ignore: RULE -- reason`, "
              "or skip once with git commit --no-verify.", file=sys.stderr)
    return 1 if code else 0


if __name__ == "__main__":
    sys.exit(main())
