"""`vetgate run [options] -- <command...>`"""
from __future__ import annotations

import argparse
import sys

from .core import DEFAULT_MAX_TOKENS, condense_output
from .runner import run

USAGE = "vetgate run [--max-tokens N] [--log-dir DIR] [--tool NAME] [--raw] [--timeout S] -- <command...>"


def main(argv: list) -> int:
    if "--" in argv:
        k = argv.index("--")
        opts, cmd = argv[:k], argv[k + 1:]
    else:  # no separator: first non-option token starts the command
        k = 0
        takes = {"--max-tokens", "--log-dir", "--tool", "--timeout"}
        while k < len(argv) and argv[k].startswith("-"):
            k += 2 if argv[k] in takes else 1
        opts, cmd = argv[:k], argv[k:]
    p = argparse.ArgumentParser(prog="vetgate run", usage=USAGE,
                                description="Run a command, save the full output, print a compact summary. Exit code = the command's.")
    p.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS, help=f"Hard cap for the summary (chars/4 estimate, default {DEFAULT_MAX_TOKENS}).")
    p.add_argument("--log-dir", default=None, help="Where the full log goes (default: private per-user dir under the OS temp dir; env VETGATE_CONDENSE_DIR).")
    p.add_argument("--tool", default="auto", help="Force an adapter: pytest, dotnet, jest, tsc, eslint, npm, generic (default: auto-detect).")
    p.add_argument("--raw", action="store_true", help="Do not condense: print the output as is (the log is still saved).")
    p.add_argument("--timeout", type=float, default=None, help="Kill the command after S seconds (exit 124).")
    try:
        a = p.parse_args(opts)
    except SystemExit as e:
        return 2 if e.code else 0
    if not cmd:
        print(f"usage: {USAGE}", file=sys.stderr)
        return 2
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    text, rc, elapsed, path = run(cmd, a.log_dir, a.timeout)
    if a.raw:
        sys.stdout.write(text)
        print(f"\nexit={rc} full={path}")
        return rc
    print(condense_output(cmd, text, rc, str(path), a.max_tokens, elapsed, a.tool))
    return rc
