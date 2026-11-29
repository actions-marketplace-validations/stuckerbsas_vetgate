"""Claude Code PostToolUse hook (`vetgate-hook`): run the gate on the file just edited and feed findings back to the agent.

Reports:
  - medium/high (security) findings anywhere in the file;
  - low findings (debug, quality, practices) only on lines changed vs git HEAD (all lines if untracked / no git),
    so editing a large legacy file does not flood the context with pre-existing noise.
Silent (no output) when the file is clean or not handled by any language pack. Never blocks; never fails the edit.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

MAX_LINES = 12
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@", re.M)


def changed_lines(path: Path) -> set[int] | None:
    """Lines added/modified vs HEAD; None means 'treat every line as changed'."""
    try:
        cwd = str(path.parent)
        tracked = subprocess.run(["git", "-C", cwd, "ls-files", "--error-unmatch", path.name],
                                 capture_output=True, text=True, timeout=5)
        if tracked.returncode != 0:
            return None
        diff = subprocess.run(["git", "-C", cwd, "diff", "-U0", "HEAD", "--", path.name],
                              capture_output=True, text=True, timeout=5)
        if diff.returncode != 0:
            return None
    except (OSError, subprocess.SubprocessError):
        return None
    lines: set[int] = set()
    for m in HUNK_RE.finditer(diff.stdout):
        start, count = int(m.group(1)), int(m.group(2) or 1)
        lines.update(range(start, start + count))
    return lines


def run() -> int:
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return 0
    tool_input = payload.get("tool_input") or {}
    raw = tool_input.get("file_path") or (payload.get("tool_response") or {}).get("filePath")
    if not raw:
        return 0
    path = Path(raw)
    if not path.is_file():
        return 0

    from . import languages
    from .core import IGNORED_DIRS, SEVERITY_RANK, finalize, short

    lang = languages.for_path(path)
    if lang is None or any(part in IGNORED_DIRS for part in path.parts):
        return 0  # unsupported language, build output, or intentionally-vulnerable fixtures

    from .config import apply_severity, discover, is_excluded
    cfg = discover(path)
    if is_excluded(path, cfg):
        return 0
    focus = [x for x in (cfg.get("focus") or ["all"]) if x != "deps"]  # deps (network) never runs in hooks
    active = list(lang.FOCUSES) if "all" in focus else [x for x in lang.FOCUSES if x in focus]
    source = path.read_bytes()
    findings, _ = lang.analyze(path, source, active, {"thresholds": cfg.get("thresholds", {})})
    findings = finalize(path, apply_severity(findings, cfg), "low", source, set(cfg.get("disable", [])))
    try:
        from . import baseline
        root = baseline.find_root(path)
        if (root / baseline.DEFAULT_NAME).is_file():
            findings, _ = baseline.filter_new(findings, baseline.load(root / baseline.DEFAULT_NAME), root)
    except Exception:  # noqa: BLE001  (a broken baseline must not hide the gate)
        pass
    changed = changed_lines(path)
    keep = [f for f in findings
            if SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK["medium"] or changed is None or f["line"] in changed]
    if not keep:
        return 0

    keep.sort(key=lambda f: (-SEVERITY_RANK[f["severity"]], f["line"]))
    blocking = sum(1 for f in keep if SEVERITY_RANK[f["severity"]] >= SEVERITY_RANK["medium"])
    head = (f"vetgate: {path.name}: {blocking} security (medium+), {len(keep) - blocking} low"
            f"{' on changed lines' if changed is not None else ''}. Fix medium+ before finishing.")
    lines = [head]
    for f in keep[:MAX_LINES]:
        why = short(f.get("guard") or "", 70)
        src = f" [{short(f['source'], 40)}]" if f.get("source") else ""
        lines.append(f"  L{f['line']} {f['severity'][0].upper()} {f['rule']}{src} - {why}")
    if len(keep) > MAX_LINES:
        lines.append(f"  +{len(keep) - MAX_LINES} more: vetgate \"{path}\" --focus all --format text")

    # Report first: the case log is best effort and must never suppress the gate's output.
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": "\n".join(lines)}}))
    sys.stdout.flush()
    try:
        from .feedback import log_findings
        log_findings(keep)  # local only; VETGATE_NO_LOG=1 disables
    except Exception:  # noqa: BLE001
        pass
    return 0


def main() -> int:
    """Entry point for the `vetgate-hook` command. Never raises: a broken hook must not break the edit loop."""
    try:
        return run()
    except Exception as e:  # noqa: BLE001
        print(f"vetgate hook error: {e}", file=sys.stderr)
        return 0


if __name__ == "__main__":
    sys.exit(main())
