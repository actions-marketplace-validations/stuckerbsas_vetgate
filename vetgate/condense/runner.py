"""Run a command, capture merged stdout+stderr, save the full log, hand back text + exit code."""
from __future__ import annotations

import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def _user_tag() -> str:
    try:
        return str(os.getuid())
    except AttributeError:
        return re.sub(r"[^A-Za-z0-9_.-]", "_", os.environ.get("USERNAME") or os.environ.get("USER") or "user")


def _private_dir(p: Path) -> bool:
    """True when p is a real directory (not a symlink) owned by us; creates it 0o700 when missing."""
    try:
        if not p.exists() and not p.is_symlink():
            p.mkdir(parents=True, mode=0o700)
        st = p.lstat()
        if p.is_symlink() or not stat.S_ISDIR(st.st_mode):
            return False
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return False
        if os.name != "nt":
            os.chmod(p, 0o700)
        return True
    except OSError:
        return False


def log_dir(explicit: str | None = None) -> Path:
    """Explicit/env dir is the user's choice (created if missing). The default is per-user, private, never a symlink."""
    d = explicit or os.environ.get("VETGATE_CONDENSE_DIR")
    if d:
        p = Path(d)
        p.mkdir(parents=True, exist_ok=True)
        return p
    p = Path(tempfile.gettempdir()) / f"vetgate-runs-{_user_tag()}"
    if _private_dir(p):
        return p
    return Path(tempfile.mkdtemp(prefix="vetgate-runs-"))   # 0o700, unique; used when the shared name is not trustworthy


def _write_log(path: Path, raw: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)


_CMD_SPECIAL = re.compile(r"[\s&|<>^()!,;=]")


def _cmd_string(cmd: list) -> str:
    """Command line for cmd.exe (needed for .cmd/.bat shims such as npm). Args with cmd metacharacters are double-quoted
    (literal inside quotes); `%` and `"` cannot be made safe there, so they are refused instead of risking injection."""
    out = []
    for k, a in enumerate(cmd):
        if "%" in a or '"' in a or "\n" in a or "\r" in a:
            raise ValueError(f"refusing argument with %, quote or newline for a .cmd/.bat command: {a!r}")
        out.append(f'"{a}"' if (k == 0 or a == "" or _CMD_SPECIAL.search(a)) else a)
    return " ".join(out)


def _inside(path: str, root: str) -> bool:
    try:
        a_, r_ = os.path.normcase(os.path.realpath(path)), os.path.normcase(os.path.realpath(root))
        return os.path.commonpath([a_, r_]) == r_
    except ValueError:                      # different drives
        return False


def _resolve(name: str) -> str | None:
    """Absolute executable for a bare command name: PATH only, skipping relative PATH entries and any entry inside the current
    directory tree (a planted dotnet.exe/npm.cmd, node_modules/.bin, bin/ in the repo must not run). A name with a path
    separator is the user's explicit choice and is used as given."""
    if "/" in name or chr(92) in name:
        found = shutil.which(name) or (name if os.path.isfile(name) else None)
        return os.path.abspath(found) if found else None
    cwd = os.getcwd()
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        entry = entry.strip().strip(chr(34))
        if not entry or not os.path.isabs(entry) or _inside(entry, cwd):
            continue
        found = shutil.which(name, path=entry)
        if found and not _inside(os.path.dirname(os.path.abspath(found)), cwd):
            return os.path.abspath(found)
    return None


def _not_found(d: Path, cmd: list) -> tuple:
    msg = f"vetgate run: command not found on PATH: {cmd[0]} (the current directory is not searched)" + chr(10)
    path = d / f"run-{time.strftime('%Y%m%d-%H%M%S')}-notfound-{os.getpid()}-{secrets.token_hex(3)}.log"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags, 0o600), "wb") as f:
        f.write(msg.encode())
    return msg, 127, 0.0, path


def prune(d: Path, keep: int = 30) -> None:
    try:
        logs = sorted(d.glob("run-*.log"), key=lambda f: f.stat().st_mtime, reverse=True)
        for f in logs[keep:]:
            f.unlink()
    except OSError:
        pass


def run(cmd: list, log_to: str | None = None, timeout: float | None = None):
    """Returns (raw_bytes_decoded, exit_code, elapsed, log_path)."""
    d = log_dir(log_to)
    exe = _resolve(cmd[0])
    if exe is None:
        return _not_found(d, cmd)
    use_shell = bool(exe and exe.lower().endswith((".cmd", ".bat")))
    cmd = [exe, *cmd[1:]]                      # always the resolved absolute path, also for .cmd/.bat (cmd.exe would search the cwd first)
    env = {**os.environ, "NoDefaultCurrentDirectoryInExePath": "1"}
    stamp = time.strftime("%Y%m%d-%H%M%S")
    name = re.sub(r"[^A-Za-z0-9]+", "-", Path(cmd[0]).stem)[:20] or "cmd"
    path = d / f"run-{stamp}-{name}-{os.getpid()}-{secrets.token_hex(3)}.log"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    # The log is opened first and is the child's stdout: if the caller's timeout kills us mid-run, what was printed so far is on disk.
    print(f"vetgate run: full log -> {path}", file=sys.stderr, flush=True)
    t0 = time.time()
    with os.fdopen(os.open(path, flags, 0o600), "wb") as log:
        try:
            arg = _cmd_string(cmd) if use_shell else cmd
            proc = subprocess.run(arg, stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, timeout=timeout, shell=use_shell, env=env)
            rc = proc.returncode
        except FileNotFoundError:
            log.write(f"vetgate run: command not found: {cmd[0]}\n".encode())
            rc = 127
        except ValueError as e:
            log.write(f"vetgate run: {e}\n".encode())
            rc = 2
        except subprocess.TimeoutExpired:
            log.write(b"\nvetgate run: timeout\n")
            rc = 124
    elapsed = time.time() - t0
    raw = path.read_bytes()
    prune(d)
    return raw.decode("utf-8", errors="replace"), rc, elapsed, path
