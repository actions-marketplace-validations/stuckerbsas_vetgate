"""git pre-commit gate (`vetgate-pre-commit`): vetgate on the staged files.

Blocks the commit on medium+ findings (any focus); lists low findings as information only.
Use it from the pre-commit framework (`.pre-commit-hooks.yaml`, hook id `vetgate`), or put
`vetgate-pre-commit || exit 1` in `.git/hooks/pre-commit`. Skip once: git commit --no-verify.
Findings recorded in .vetgate-baseline.json at the repo top-level are hidden (the CLI auto-uses it).
.vetgate.toml in the repo root applies (exclude, disable, thresholds, severity); focus and min_severity are fixed here.
The deps focus (the only network check) never runs here: VETGATE_NO_NETWORK=1 is forced.
"""
import os
import subprocess
import sys
from pathlib import Path


def staged() -> list[str]:
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
                         capture_output=True, text=True, check=True).stdout
    return [f for f in out.splitlines() if f.strip()]


def main(argv=None) -> int:
    os.environ["VETGATE_NO_NETWORK"] = "1"  # hard guard: the deps focus (OSV lookups) never runs here
    from .cli import main as vetgate
    try:
        files = staged()
        git_dir = subprocess.run(["git", "rev-parse", "--git-dir"], capture_output=True, text=True,
                                 check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as e:
        print(f"vetgate: not a git repository or git unavailable ({e})", file=sys.stderr)
        return 2
    if not files:
        return 0
    lst = Path(git_dir) / "vetgate-staged.txt"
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
