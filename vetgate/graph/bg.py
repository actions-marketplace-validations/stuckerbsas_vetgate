"""Background graph refresh: edit queue + single-holder lock + detached worker. Stdlib only at import time (the hook path must stay light).
Queue: <root>/.vetgate/graph.pending (one repo-relative file per line, `*` = full incremental scan).
Lock: <root>/.vetgate/graph.lock (O_EXCL; older than STALE_S = crashed holder). Whoever holds it drains the queue until empty."""
from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

STALE_S = 600


def _paths(root):
    d = Path(root) / ".vetgate"
    return d / "graph.db", d / "graph.pending", d / "graph.lock"


def find_root(start):
    """Nearest ancestor with .vetgate/graph.db (stdlib only)."""
    p = Path(start).resolve()
    for d in [p, *p.parents]:
        if (d / ".vetgate" / "graph.db").is_file():
            return d
    return None


def enqueue(root, rels):
    _, pend, _ = _paths(root)
    with open(pend, "a", encoding="utf-8") as f:
        f.write("".join(r + "\n" for r in rels))


def running(root) -> bool:
    lock = _paths(root)[2]
    try:
        return time.time() - lock.stat().st_mtime < STALE_S
    except OSError:
        return False


def spawn(root):
    """Detached, silent, low priority worker; returns immediately."""
    kw = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL, "close_fds": True}
    if os.name == "nt":
        kw["creationflags"] = 0x00000008 | 0x00000200 | 0x08000000   # DETACHED_PROCESS | NEW_PROCESS_GROUP | NO_WINDOW
    else:
        kw["start_new_session"] = True
    subprocess.Popen([sys.executable, "-m", "vetgate.graph.bg", str(root)], **kw)


def request(root, rels):
    """Queue files (or ['*']) and make sure a worker will drain them. Never raises."""
    try:
        enqueue(root, rels)
        if not running(root):
            spawn(root)
    except Exception:  # noqa: BLE001
        pass


def _lower_priority():
    try:
        if os.name == "nt":
            import ctypes
            ctypes.windll.kernel32.SetPriorityClass(ctypes.windll.kernel32.GetCurrentProcess(), 0x00004000)   # BELOW_NORMAL
        else:
            os.nice(19)
    except Exception:  # noqa: BLE001
        pass


def _acquire(lock) -> bool:
    try:
        fd = os.open(str(lock), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        return True
    except FileExistsError:
        try:
            if time.time() - lock.stat().st_mtime >= STALE_S:
                lock.unlink()
                return _acquire(lock)
        except OSError:
            pass
        return False
    except OSError:
        return False


def _take(pend):
    work = pend.with_suffix(".work")
    try:
        if pend.exists():
            if work.exists():   # leftover of a crashed run: merge
                with open(work, "a", encoding="utf-8") as w:
                    w.write(pend.read_text(encoding="utf-8"))
                pend.unlink()
            else:
                os.replace(pend, work)
        if not work.exists():
            return set()
        names = {x.strip() for x in work.read_text(encoding="utf-8").splitlines() if x.strip()}
        work.unlink()
        return names
    except OSError:
        return set()


def drain(root) -> dict | None:
    """Process the queue until empty. Returns the last update stats; None when another worker holds the lock or nothing to do."""
    db, pend, lock = _paths(root)
    if not db.is_file():
        return None
    last = None
    for _ in range(3):   # re-check after release: an enqueue may have raced the unlock
        if not _acquire(lock):
            return last
        try:
            while True:
                batch = _take(pend)
                if not batch:
                    break
                from .store import Graph
                g = Graph(root, create=False)
                try:
                    last = g.update(None if "*" in batch else sorted(batch))
                finally:
                    g.close()
                os.utime(lock, None)
        except Exception:  # noqa: BLE001  (never leave a half state: the next trigger retries)
            pass
        finally:
            try:
                lock.unlink()
            except OSError:
                pass
        if not pend.exists() or pend.stat().st_size == 0:
            break
    return last


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        return 0
    root = find_root(argv[0]) or None
    if root is None:
        return 0
    _lower_priority()
    if "--full" in argv:
        enqueue(root, ["*"])
    drain(root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
