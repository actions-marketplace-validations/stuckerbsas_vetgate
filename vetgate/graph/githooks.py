"""`vetgate graph hooks install|uninstall|status`: post-merge / post-checkout / post-rewrite / post-commit hooks that refresh the graph
(and the duplicate-helper index, when present) in the
background (detached, low priority, single worker via the bg lock). Existing hooks are kept: our block is inserted after the shebang
of an sh/bash hook; a hook in another interpreter is moved to `<name>.vetgate-orig` and chained."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

NAMES = ("post-merge", "post-checkout", "post-rewrite", "post-commit")
BEGIN, END = "# >>> vetgate-graph >>>", "# <<< vetgate-graph <<<"
WRAP = "# vetgate-graph-wrapper"


def hooks_dir(repo) -> Path:
    p = subprocess.run(["git", "-C", str(repo), "rev-parse", "--path-format=absolute", "--git-path", "hooks"], capture_output=True, text=True, timeout=15)
    if p.returncode != 0 or not p.stdout.strip():
        raise RuntimeError(f"not a git repository: {repo}")
    return Path(p.stdout.strip())


def _pythonpath() -> str:
    """The folder holding the `vetgate` package when it runs from a checkout (not installed): hooks need it on PYTHONPATH."""
    pkg = Path(__file__).resolve().parents[2]
    return "" if "site-packages" in pkg.parts or "dist-packages" in pkg.parts else pkg.as_posix()


def block() -> str:
    py = Path(sys.executable).as_posix()
    pp = _pythonpath()
    env = f'PYTHONPATH="{pp}" ' if pp else ""
    return (f'{BEGIN}\n'
            '_vg=$(git rev-parse --show-toplevel 2>/dev/null)\n'
            # linked worktrees (agent runners) are short-lived: a background refresh there only holds files the runner deletes
            '[ "$(git rev-parse --git-dir 2>/dev/null)" != "$(git rev-parse --git-common-dir 2>/dev/null)" ] && _vg=\n'
            'if [ -n "$_vg" ] && [ -f "$_vg/.vetgate/graph.db" ]; then\n'
            f'  ( {env}"{py}" -m vetgate.graph.bg "$_vg" --full || vetgate graph bg "$_vg" --full ) </dev/null >/dev/null 2>&1 &\n'
            'fi\n'
            'if [ -n "$_vg" ] && [ -f "$_vg/.vetgate/dupes.db" ]; then\n'   # the duplicate-helper index of the pre-edit hook
            f'  ( {env}"{py}" -m vetgate dupes update "$_vg" || vetgate dupes update "$_vg" ) </dev/null >/dev/null 2>&1 &\n'
            'fi\n'
            f'{END}\n')


def _strip(text: str) -> str:
    out, skip = [], False
    for l in text.splitlines(keepends=True):
        if l.startswith(BEGIN):
            skip = True
        if not skip:
            out.append(l)
        if l.startswith(END):
            skip = False
    return "".join(out)


def _is_sh(first: str) -> bool:
    return not first.startswith("#!") or any(s in first for s in ("/sh", "bash", "env sh", "env bash", "zsh"))


def install(repo) -> list[str]:
    d = hooks_dir(repo)
    d.mkdir(parents=True, exist_ok=True)
    done = []
    for n in NAMES:
        f = d / n
        old = f.read_text(encoding="utf-8", errors="replace") if f.exists() else ""
        old = _strip(old)
        if not old.strip():
            new = "#!/bin/sh\n" + block()
        else:
            first = old.splitlines()[0]
            if _is_sh(first):
                if first.startswith("#!"):
                    lines = old.splitlines(keepends=True)
                    new = lines[0] + block() + "".join(lines[1:])
                else:
                    new = block() + old
            elif WRAP in old:
                new = old
            else:   # other interpreter: chain it
                orig = d / (n + ".vetgate-orig")
                if orig.exists():
                    raise RuntimeError(f"{orig} already exists: resolve by hand")
                os.replace(f, orig)
                new = f'#!/bin/sh\n{WRAP}\n{block()}exec "$(dirname "$0")/{n}.vetgate-orig" "$@"\n'
        f.write_text(new, encoding="utf-8", newline="\n")
        try:
            f.chmod(f.stat().st_mode | 0o111)
        except OSError:
            pass
        done.append(n)
    return done


def uninstall(repo) -> list[str]:
    d = hooks_dir(repo)
    done = []
    for n in NAMES:
        f = d / n
        if not f.exists():
            continue
        txt = f.read_text(encoding="utf-8", errors="replace")
        if BEGIN not in txt:
            continue
        orig = d / (n + ".vetgate-orig")
        if WRAP in txt and orig.exists():
            f.unlink()
            os.replace(orig, f)
        else:
            rest = _strip(txt)
            if all(not l.strip() or l.startswith("#!") for l in rest.splitlines()):
                f.unlink()
            else:
                f.write_text(rest, encoding="utf-8", newline="\n")
        done.append(n)
    return done


def status(repo) -> list[str]:
    d = hooks_dir(repo)
    return [n for n in NAMES if (d / n).exists() and BEGIN in (d / n).read_text(encoding="utf-8", errors="replace")]
