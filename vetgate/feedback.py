"""Local findings log and user-reviewed reports. Nothing is ever sent automatically.

- Log:    every finding the post-edit hook reports is appended to ~/.vetgate/findings.jsonl (local only;
          set VETGATE_NO_LOG=1 to disable, VETGATE_HOME to move it): rule, severity, file, line, a hash
          of the line, the why-fields and a small code window, so each case can later become training data.
- Resolve: `vetgate feedback` re-checks logged findings and labels them: fixed (finding gone -> likely true
          positive), suppressed (vetgate-ignore added -> likely false positive) or open. These labels are the
          dataset for a future learned second layer.
- Report: `vetgate report FILE:LINE` prepares a GitHub issue (false positive / missed issue) with a short
          snippet the user reviews; it only prints/opens a URL, the user decides whether to submit it.
"""
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
import webbrowser
from pathlib import Path

REPO_ISSUES = "https://github.com/stuckerbsas/vetgate/issues/new"
_TRAILING_COMMENT_RE = re.compile(r"\s*(?://.*|/\*.*?\*/|@\*.*?\*@|<!--.*?-->)\s*$")


def _norm_hash(text: str) -> str:
    """Hash of a source line without its trailing comment, so adding `// vetgate-ignore` keeps the identity."""
    return hashlib.sha256(_TRAILING_COMMENT_RE.sub("", text).strip().encode("utf-8")).hexdigest()[:16]


def home() -> Path:
    return Path(os.environ.get("VETGATE_HOME") or Path.home() / ".vetgate")


def log_path() -> Path:
    return home() / "findings.jsonl"


def _line_hash(path: Path, line: int) -> str | None:
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return None
    if not 1 <= line <= len(lines):
        return None
    return _norm_hash(lines[line - 1])


def log_findings(findings: list[dict]) -> None:
    """Append findings to the local log (best effort, never raises)."""
    if os.environ.get("VETGATE_NO_LOG") or not findings:
        return
    try:
        home().mkdir(parents=True, exist_ok=True)
        now = int(time.time())
        seen = {(r["file"], r["rule"], r.get("line_hash")) for r in _load() if r.get("outcome") == "open"}
        with log_path().open("a", encoding="utf-8") as fh:
            for f in findings:
                p = Path(f["file"])
                key = (str(p.resolve()), f["rule"], _line_hash(p, f["line"]))
                if key in seen:
                    continue  # same open finding reported again on a later edit
                seen.add(key)
                fh.write(json.dumps({
                    "ts": now, "file": str(p.resolve()), "line": f["line"], "rule": f["rule"],
                    "severity": f["severity"], "language": f.get("language"), "line_hash": _line_hash(p, f["line"]),
                    "source": f.get("source"), "guard": f.get("guard"), "outcome": "open",
                    "snippet": _window(p, f["line"], f["rule"]),
                }) + "\n")
        try:
            os.chmod(log_path(), 0o600)  # owner-only where the OS supports it
        except OSError:
            pass
    except Exception:  # noqa: BLE001  best effort: logging must never affect the gate
        pass


def _is_config_file(path: Path) -> bool:
    """Config / env / container files hold secrets by nature: never keep a snippet of them (fail closed)."""
    try:
        from .languages import config
        return config.accepts(path) or path.name.lower().startswith(".env")
    except Exception:  # noqa: BLE001
        return True


def _window(path: Path, line: int, rule: str, context: int = 6) -> str:
    """Code around the finding, kept locally so the case survives later edits of the file.

    Never stored for secret-related rules or config files, and every window is passed through redact()
    so credentials in surrounding lines do not end up in the log or an exported dataset.
    """
    if rule in NO_SNIPPET_RULES or path.suffix.lower() in NO_SNIPPET_SUFFIXES or _is_config_file(path):
        return ""
    try:
        lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return ""
    lo, hi = max(0, line - 1 - context), min(len(lines), line + context)
    # Fail closed: multi-line key blocks are dropped as a whole, then any credential-looking line, then the
    # remaining text is redacted.
    window = redact("\n".join(lines[lo:hi]))
    kept, in_block = [], False
    for t in window.splitlines():
        if _PEM_EDGE_RE.search(t):
            in_block = "BEGIN" in t
            kept.append("<line redacted>")
            continue
        if in_block or _SENSITIVE_LINE_RE.search(t) or _HIGH_ENTROPY_RE.search(t):
            kept.append("<line redacted>")
        else:
            kept.append(t)
    return "\n".join(kept)


NO_SNIPPET_RULES = {"HARDCODED_SECRET", "LOG_SENSITIVE_DATA", "TEST_STUB_LEAK", "CONFIG_HARDCODED_SECRET",
                    "ENV_FILE_NOT_GITIGNORED", "ENV_GITIGNORE_GAP"}
NO_SNIPPET_SUFFIXES = {".json", ".config", ".env", ".yml", ".yaml", ".properties", ".local", ".pem", ".key",
                       ".pfx", ".p12", ""}
_REDACT_PATTERNS = [
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"gh[pousr]_[0-9A-Za-z]{36}"),
    re.compile(r"sk[-_](?:live_|test_|ant-)?[0-9A-Za-z\-_]{16,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"),
    re.compile(r"eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{5,}"),  # JWT
]
_SENSITIVE_LINE_RE = re.compile(
    r"(?i)passw|\bpwd\b|secret|token|api[_ ]?key|credential|connection[_ ]?string|private[_ ]?key|accountkey|"
    r"sharedaccess|bearer|authorization|signing[_ ]?key|client[_ ]?secret|-----(?:BEGIN|END)")
_HIGH_ENTROPY_RE = re.compile(r"[\"'][A-Za-z0-9+/=_\-]{24,}[\"']|[A-Za-z0-9+/=]{40,}")
_PEM_EDGE_RE = re.compile(r"-----(?:BEGIN|END) [A-Z ]*-----")
_REDACT_KV = re.compile(
    r"(?i)((?:password|pwd|secret|api_?key|token|accountkey|sharedaccesskey|client_?secret)\s*[=:]\s*[\"']?)"
    r"([^\"';\s,)]{4,})")


def redact(text: str) -> str:
    for pat in _REDACT_PATTERNS:
        text = pat.sub("<redacted>", text)
    return _REDACT_KV.sub(lambda m: m.group(1) + "<redacted>", text)


def export_dataset(dest: Path) -> int:
    """Write labeled cases (fixed -> label 1, likely true positive; suppressed -> label 0, likely false positive).

    Local JSONL for training a learned second layer; never uploaded.
    """
    n = 0
    with dest.open("w", encoding="utf-8") as fh:
        for r in _load():
            if r.get("outcome") not in {"fixed", "suppressed"}:
                continue
            fh.write(json.dumps({
                "rule": r["rule"], "language": r.get("language"), "severity": r["severity"],
                "label": 1 if r["outcome"] == "fixed" else 0, "outcome": r["outcome"],
                "source": r.get("source"), "guard": r.get("guard"), "code": r.get("snippet", ""),
            }) + "\n")
            n += 1
    return n


def _load() -> list[dict]:
    if not log_path().exists():
        return []
    out = []
    try:
        raw = log_path().read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    for line in raw.splitlines():
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(rec, dict) and {"file", "line", "rule", "severity"} <= rec.keys():
            out.append(rec)
    return out


def resolve() -> dict:
    """Re-check every open finding and update its outcome. Returns counts per outcome."""
    from . import languages
    from .core import finalize, suppressions

    records = _load()
    cache: dict[str, tuple[set, dict]] = {}
    for r in records:
        if r.get("outcome") != "open":
            continue
        p = Path(r["file"])
        if not p.exists():
            r["outcome"] = "file_gone"
            continue
        if r["file"] not in cache:
            lang = languages.for_path(p)
            if lang is None:
                cache[r["file"]] = (set(), {})
            else:
                source = p.read_bytes()
                raw, _ = lang.analyze(p, source, list(lang.FOCUSES), {})
                current = {(f["rule"], _line_hash(p, f["line"])) for f in finalize(p, raw, "low", source)}
                cache[r["file"]] = (current, suppressions(source))
        current, supp = cache[r["file"]]
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        hashes = {i + 1: _norm_hash(t) for i, t in enumerate(lines)}
        moved_to = [ln for ln, h in hashes.items() if h == r.get("line_hash")]
        if (r["rule"], r.get("line_hash")) in current:
            continue  # still reported: open
        if any(ln in supp and (supp[ln] is None or r["rule"] in supp[ln]) for ln in moved_to):
            r["outcome"] = "suppressed"
        else:
            r["outcome"] = "fixed"
        r["resolved_ts"] = int(time.time())
    if records:
        tmp = log_path().with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")
        tmp.replace(log_path())
    counts: dict[str, int] = {}
    for r in records:
        counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
    return counts


def build_report(target: str, kind: str = "false-positive", rule: str | None = None, context: int = 3) -> tuple[str, str]:
    """Return (issue_url, body) for FILE:LINE. The snippet is shown to the user before anything is sent."""
    from . import __version__, languages
    from .core import finalize

    file_part, _, line_part = target.rpartition(":")
    if not file_part or not line_part.isdigit():
        raise ValueError("expected FILE:LINE")
    path, line = Path(file_part), int(line_part)
    text = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    lo, hi = max(0, line - 1 - context), min(len(text), line + context)
    snippet = "\n".join(text[lo:hi])
    finding = None
    lang = languages.for_path(path)
    if lang is not None:
        source = path.read_bytes()
        raw, _ = lang.analyze(path, source, list(lang.FOCUSES), {})
        for f in finalize(path, raw, "low"):
            if f["line"] == line and (rule is None or f["rule"] == rule):
                finding = f
                break
    rule_id = (finding or {}).get("rule") or rule or "UNKNOWN"
    lang_name = getattr(lang, "NAME", "unknown")
    title = f"[{kind}] {rule_id} ({lang_name})"
    why = "\n".join(f"- **{k}**: {finding[k]}" for k in ("source", "guard", "sink") if finding and finding.get(k))
    body = (f"**Kind:** {kind}\n**Rule:** {rule_id}\n**vetgate:** {__version__}\n**Language pack:** {lang_name}\n\n"
            f"{why}\n\n**Minimal snippet** (please remove anything confidential):\n\n```\n{snippet}\n```\n\n"
            "**Why is this wrong?**\n\n")
    url = REPO_ISSUES + "?" + urllib.parse.urlencode({"title": title, "body": body, "labels": kind})
    return url, body


def main_feedback(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="vetgate feedback", description="Label logged findings; optionally export a dataset.")
    ap.add_argument("--export", metavar="FILE", help="Write labeled cases (JSONL) for training a second layer.")
    a = ap.parse_args(argv)
    counts = resolve()
    if a.export:
        n = export_dataset(Path(a.export))
        print(f"Exported {n} labeled cases to {a.export} (local file, nothing uploaded).")
    if not counts:
        print(f"No findings logged yet ({log_path()}).")
        return 0
    total = sum(counts.values())
    print(f"{total} logged findings in {log_path()}")
    for k in ("fixed", "suppressed", "open", "file_gone"):
        if counts.get(k):
            print(f"  {k:<10} {counts[k]}")
    print("fixed ~ true positive, suppressed ~ false positive. Report a false positive: vetgate report FILE:LINE")
    return 0


def main_report(argv: list[str]) -> int:
    import argparse
    p = argparse.ArgumentParser(prog="vetgate report", description="Prepare a GitHub issue for a finding (you review it first).")
    p.add_argument("target", help="FILE:LINE")
    p.add_argument("--kind", choices=["false-positive", "missed-issue"], default="false-positive")
    p.add_argument("--rule", default=None)
    p.add_argument("--open", action="store_true", help="Open the prefilled issue in your browser.")
    a = p.parse_args(argv)
    try:
        url, body = build_report(a.target, a.kind, a.rule)
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2
    print(body)
    print("Review the snippet above. Nothing has been sent.")
    if a.open:
        webbrowser.open(url)
    else:
        print(f"To submit, open:\n{url}")
    return 0
