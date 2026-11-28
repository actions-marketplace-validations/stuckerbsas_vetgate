"""Baseline mode: record current findings once, then report only new ones.

A fingerprint is sha256(relative path, rule, finding line with all whitespace removed, occurrence index), so it
survives line shifts. The baseline file stores only hashes, never code text.
"""
import hashlib
import json
import subprocess
from pathlib import Path

DEFAULT_NAME = ".vetgate-baseline.json"


def find_root(start: Path) -> Path:
    """Git top-level of `start` (a file or directory), else the directory itself."""
    d = start if start.is_dir() else start.parent
    try:
        out = subprocess.run(["git", "-C", str(d), "rev-parse", "--show-toplevel"],
                             capture_output=True, text=True, timeout=5)
        if out.returncode == 0 and out.stdout.strip():
            return Path(out.stdout.strip()).resolve()
    except (OSError, subprocess.SubprocessError):
        pass
    return d.resolve()


def _rel(path: Path, root: Path) -> str:
    p = path.resolve()
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return p.as_posix()


def fingerprints(findings: list[dict], root: Path) -> list[str]:
    """One fingerprint per finding, in the same order as `findings`."""
    cache: dict[str, list[str]] = {}
    seen: dict[tuple, int] = {}
    order = sorted(range(len(findings)), key=lambda i: (findings[i]["file"], findings[i]["line"], findings[i]["rule"]))
    out = [""] * len(findings)
    for i in order:
        f = findings[i]
        if f["file"] not in cache:
            try:
                cache[f["file"]] = Path(f["file"]).read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                cache[f["file"]] = []
        lines = cache[f["file"]]
        text = "".join(lines[f["line"] - 1].split()) if 0 < f["line"] <= len(lines) else ""
        key = (_rel(Path(f["file"]), root), f["rule"], text)
        idx = seen.get(key, 0)
        seen[key] = idx + 1
        out[i] = hashlib.sha256("\0".join((*key, str(idx))).encode("utf-8")).hexdigest()
    return out


def write(path: Path, findings: list[dict], root: Path) -> int:
    fps = sorted(set(fingerprints(findings, root)))
    path.write_text(json.dumps({"version": 1, "fingerprints": fps}, indent=2) + "\n", encoding="utf-8")
    return len(fps)


def load(path: Path) -> set[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return set(data.get("fingerprints", []))


def filter_new(findings: list[dict], known: set[str], root: Path) -> tuple[list[dict], int]:
    """Drop findings whose fingerprint is in the baseline; returns (new findings, hidden count)."""
    fps = fingerprints(findings, root)
    new = [f for f, fp in zip(findings, fps) if fp not in known]
    return new, len(findings) - len(new)
