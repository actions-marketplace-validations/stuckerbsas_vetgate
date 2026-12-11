"""Run read-only git commands on a repository that may be hostile.

A scanned repository controls its own `.git/config`. Some keys make plain read commands execute programs:
`core.fsmonitor` runs on every index read (ls-files, check-ignore, diff), `filter.<driver>.clean/process` runs when
`git diff` compares worktree files, `diff.external` / `diff.<driver>.command` / `diff.<driver>.textconv` run in
`git diff`. Every git call vetgate makes goes through `run()`, which turns those off:

- `-c core.fsmonitor=false -c core.untrackedCache=false -c core.hooksPath= -c safe.bareRepository=explicit`,
  and submodules are never entered (their config is just as untrusted): `-c diff.ignoreSubmodules=all
  -c submodule.recurse=false -c status.submoduleSummary=false`;
- for diff commands: `--no-ext-diff --no-textconv --ignore-submodules=all` and an empty `clean` / `smudge` /
  `process` for every filter driver the repository configures (read with `git config -z --get-regexp`, which
  executes nothing; passed through GIT_CONFIG_COUNT so a driver name containing `=` cannot dodge it);
- env: GIT_CONFIG_NOSYSTEM=1, GIT_TERMINAL_PROMPT=0, GIT_OPTIONAL_LOCKS=0, GIT_PAGER=cat. For diff commands the
  line-ending keys of the system config (core.autocrlf / eol / safecrlf / longpaths / symlinks, validated values
  only) are re-applied when the repository and the user do not set them (Git for Windows ships autocrlf=true there:
  without it every CRLF checkout looks modified). The user's global config is kept (it is the user's own), and
  inherited GIT_DIR / GIT_INDEX_FILE are kept (pre-commit needs them).

This module has no vetgate imports so every other module can use it.
"""
import os
import re
import subprocess
from functools import lru_cache
from pathlib import Path

HARDEN = ("-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "-c", "core.hooksPath=",
          "-c", "safe.bareRepository=explicit", "-c", "diff.ignoreSubmodules=all", "-c", "submodule.recurse=false",
          "-c", "status.submoduleSummary=false")
DIFF_FLAGS = ("--no-ext-diff", "--no-textconv", "--ignore-submodules=all")
FILTER_KEY_RE = re.compile(r"(?is)^filter\.(.+)\.(?:clean|smudge|process|required)$")
# Line-ending / path settings kept from the (trusted, admin-installed) system config that GIT_CONFIG_NOSYSTEM drops:
# without core.autocrlf every CRLF checkout on Windows would look modified to `git diff`.
SYSTEM_KEEP_RE = re.compile(r"(?i)^core\.(?:autocrlf|eol|safecrlf|longpaths|symlinks)$")
SYSTEM_VALUE_RE = re.compile(r"(?i)^(?:true|false|input|warn|lf|crlf|native)$")


def _base_env() -> dict:
    return {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_OPTIONAL_LOCKS": "0",
            "GIT_PAGER": "cat"}


def env(overrides: tuple[tuple[str, str], ...] = ()) -> dict:
    """Environment for every git call. `overrides` become command-scope config through GIT_CONFIG_COUNT /
    GIT_CONFIG_KEY_n / GIT_CONFIG_VALUE_n (no `=` parsing, so any driver name works), after any the user set."""
    out = _base_env()
    pairs = list(overrides)
    if pairs:
        try:
            n = int(out.get("GIT_CONFIG_COUNT", "0") or 0)
        except ValueError:
            n = 0
        for k, v in pairs:
            out[f"GIT_CONFIG_KEY_{n}"], out[f"GIT_CONFIG_VALUE_{n}"] = k, v
            n += 1
        out["GIT_CONFIG_COUNT"] = str(n)
    return out


@lru_cache(maxsize=1)
def _system_keep() -> tuple[tuple[str, str], ...]:
    try:
        res = subprocess.run(["git", "config", "--system", "-z", "--get-regexp", r"^core\."], capture_output=True,
                             text=True, timeout=10, stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                             env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    except (OSError, subprocess.SubprocessError):
        return ()
    out = []
    for entry in (res.stdout.split("\0") if res.returncode == 0 else []):
        key, _, value = entry.partition("\n")
        if SYSTEM_KEEP_RE.match(key) and SYSTEM_VALUE_RE.match(value.strip()):
            out.append((key.lower(), value.strip()))
    return tuple(out)


def _raw(cwd: Path | None, args: list[str], timeout: float,
         overrides: tuple[tuple[str, str], ...] = ()) -> subprocess.CompletedProcess | None:
    cmd = ["git", *(["-C", str(cwd)] if cwd is not None else []), *HARDEN, *args]
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env(overrides),
                              stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None


@lru_cache(maxsize=64)
def _diff_overrides(cwd: str, system: bool = True) -> tuple[tuple[str, str], ...]:
    """Config for diff commands at `cwd`: empty clean / smudge / process (and required=false) for every filter
    driver the repository or the user configures, plus the system line-ending keys that neither the repository nor
    the user set (so the repository's own core.autocrlf still wins). Read with `git config -z --get-regexp`, which
    executes nothing."""
    res = _raw(Path(cwd), ["config", "-z", "--get-regexp", r"^(filter|core)\."], 15)
    names, keys = set(), set()
    for entry in (res.stdout.split("\0") if res is not None and res.returncode == 0 else []):
        key = entry.partition("\n")[0]
        keys.add(key.lower())
        m = FILTER_KEY_RE.match(key)
        if m:
            names.add(m.group(1))
    out: list[tuple[str, str]] = [(k, v) for k, v in _system_keep() if k not in keys] if system else []
    for n in sorted(names):
        out += [(f"filter.{n}.clean", ""), (f"filter.{n}.smudge", ""), (f"filter.{n}.process", ""),
                (f"filter.{n}.required", "false")]
    return tuple(out)


def run(cwd: Path | None, *args: str, timeout: float = 15) -> subprocess.CompletedProcess | None:
    """Hardened `git -C cwd args...`; None when git is missing or timed out. `cwd=None` uses the process cwd."""
    args = list(args)
    overrides: tuple[tuple[str, str], ...] = ()
    if args and args[0] == "diff":
        overrides = _diff_overrides(os.path.abspath(cwd if cwd is not None else os.getcwd()))
        args = ["diff", *DIFF_FLAGS, *args[1:]]
    elif args and args[0] == "status":
        # status runs clean filters on racily-clean files: the same drivers are neutralised. The system line-ending
        # keys are skipped (one git spawn less): a CRLF file listed as modified keeps its old mtime, which the Bash hook filters on.
        overrides = _diff_overrides(os.path.abspath(cwd if cwd is not None else os.getcwd()), False)
    return _raw(cwd, args, timeout, overrides)


def toplevel(start: Path) -> Path | None:
    """Git top-level of a file or directory, or None."""
    d = start if start.is_dir() else start.parent
    res = run(d, "rev-parse", "--show-toplevel", timeout=5)
    if res is not None and res.returncode == 0 and res.stdout.strip():
        return Path(res.stdout.strip())
    return None
