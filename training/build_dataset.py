#!/usr/bin/env python3
"""Build labeled examples for vetgate's learned layer (see training/README.md for the schema and the rules).

Sub-commands (stdlib + vetgate only; nothing is sent anywhere):

  codeql       labels from CodeQL's own query tests (a checkout given as an argument; no CodeQL code is in this repo)
  calibration  labels from calibration result JSON (deliberately vulnerable apps = weak tp; real repos = unlabeled)
  caselog      labels from the local case log (~/.vetgate/findings.jsonl): explicit `vetgate mark` only by default
  split        train / validation / test split BY REPOSITORY, seeded, with a frozen test set
  stats        markdown counts and the gap to the README targets

Every example carries a `code` window cut with the same helper and redaction as vetgate/feedback.py. Output goes
under --out (default training/data, which is git-ignored): labeled/, unlabeled/, reports/, splits/.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from vetgate import feedback

CONTEXT = 6                  # lines above/below the finding, same as feedback._window
MAX_LINE_LEN = 400           # a longer line in a window means minified / generated code: drop the example
DEFAULT_OUT = Path(__file__).resolve().parent / "data"
DEFAULT_SEED = 20261204
DEFAULT_VULNERABLE = ["juice-shop", "NodeGoat", "dvws-node", "vulnerable-node", "WebGoat.NET", "dvcsharp-api",
                      "DVWA", "xvwa", "WebGoat"]
MAIN_RULES = ["SQL_INJ", "XSS_RAW_HTML", "PATH_TRAVERSAL", "CMD_INJ", "CODE_INJECTION", "XXE", "OPEN_REDIRECT",
              "SSRF", "INSECURE_DESERIALIZATION"]
TARGET_TOTAL, TARGET_PER_RULE, TARGET_FP_SHARE = 3000, 200, 0.25
ORIGINS = {"mark", "caselog-auto", "codeql", "calibration", "blind-cases", "juliet"}
REQUIRED = ("rule", "language", "severity", "code", "line", "label", "label_strength", "origin", "repo")
FIELDS = ("rule", "language", "severity", "code", "line", "source", "guard", "sink", "label", "label_strength",
          "origin", "repo", "ref", "bucket")


# ---- examples: window, validation, dedupe ----------------------------------------------------------------------------

def snippet_is_clean(code: str) -> bool:
    """Fail closed: no line may still look like a credential once redaction has run."""
    if feedback.redact(code) != code:
        return False
    for t in code.splitlines():
        if t == "<line redacted>":
            continue
        if feedback._PEM_EDGE_RE.search(t) or feedback._SENSITIVE_LINE_RE.search(t) or feedback._HIGH_ENTROPY_RE.search(t):
            return False
    return True


def window_for(path: Path, line: int, rule: str, drops: Counter) -> tuple[str, int] | None:
    """(code, line inside code) cut with feedback._window, or None (counted in `drops` with the reason)."""
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        drops["file_missing"] += 1
        return None
    n = len(raw)
    if not 1 <= line <= n:
        drops["line_out_of_range"] += 1
        return None
    lo, hi = max(0, line - 1 - CONTEXT), min(n, line + CONTEXT)
    code = feedback._window(path, line, rule, CONTEXT)
    if not code:
        drops["no_snippet_policy"] += 1      # secret rules, config files: never kept
        return None
    rows = code.splitlines()
    # feedback._window drops trailing blank lines (splitlines): fine, they sit after the finding. Any other
    # difference means redaction collapsed lines and the line index would be wrong.
    if len(rows) != hi - lo and not (len(rows) < hi - lo and not any(t.strip() for t in raw[lo + len(rows):hi])):
        drops["window_mismatch"] += 1        # redaction collapsed lines: the line index would be wrong
        return None
    if max(len(t) for t in rows) > MAX_LINE_LEN:
        drops["long_line"] += 1
        return None
    rel = line - lo
    if rows[rel - 1] == "<line redacted>":
        drops["finding_line_redacted"] += 1
        return None
    if not snippet_is_clean(code):
        drops["unclean_snippet"] += 1
        return None
    return code, rel


def code_hash(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()[:16]


def validate(ex: dict, allow_unlabeled: bool = False) -> list[str]:
    """Problems of one example against the README schema (empty list = valid)."""
    bad = []
    for k in REQUIRED:
        if k not in ex:
            bad.append(f"missing {k}")
    if bad:
        return bad
    if ex["label"] is None:
        if not allow_unlabeled:
            bad.append("label is null")
    elif ex["label"] not in ("tp", "fp"):
        bad.append("label must be tp or fp")
    if ex["label"] is not None and ex["label_strength"] not in ("strong", "weak"):
        bad.append("label_strength must be strong or weak")
    if ex["origin"] not in ORIGINS:
        bad.append("unknown origin")
    if not isinstance(ex["code"], str) or not ex["code"]:
        bad.append("empty code")
    elif not snippet_is_clean(ex["code"]):
        bad.append("code is not clean (secret-looking text)")
    elif not isinstance(ex["line"], int) or not 1 <= ex["line"] <= len(ex["code"].splitlines()):
        bad.append("line outside code")
    if not ex["repo"] or not ex["rule"]:
        bad.append("empty repo/rule")
    return bad


def make_example(rule, language, severity, code, line, label, strength, origin, repo, finding=None, ref=None,
                 bucket=None) -> dict:
    f = finding or {}
    return {"rule": rule, "language": language, "severity": severity, "code": code, "line": line,
            "source": f.get("source"), "guard": f.get("guard"), "sink": f.get("sink"), "label": label,
            "label_strength": strength, "origin": origin, "repo": repo, "ref": ref, "bucket": bucket}


def dedupe(examples: list[dict], drops: Counter | None = None) -> list[dict]:
    """One example per (repo, rule, redacted code hash). The stronger label wins; two different labels of the same
    strength for the same key are contradictory and both are dropped."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for ex in examples:
        groups[(ex["repo"], ex["rule"], code_hash(ex["code"]))].append(ex)
    out = []
    for key, items in groups.items():
        if len(items) > 1 and drops is not None:
            drops["duplicate"] += len(items) - 1
        labeled = [e for e in items if e["label"] is not None]
        if not labeled:
            out.append(items[0])
            continue
        best = [e for e in labeled if e["label_strength"] == "strong"] or labeled
        if len({e["label"] for e in best}) > 1:
            if drops is not None:
                drops["label_conflict"] += 1
            continue
        out.append(best[0])
    return out


def write_jsonl(path: Path, rows: list[dict], allow_unlabeled: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        for ex in rows:
            problems = validate(ex, allow_unlabeled)
            if problems:
                raise ValueError(f"invalid example {ex.get('ref')}: {problems}")
            fh.write(json.dumps({k: ex.get(k) for k in FIELDS}, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(t) for t in path.read_text(encoding="utf-8").splitlines() if t.strip()]


def write_report(out: Path, name: str, report: dict) -> None:
    (out / "reports").mkdir(parents=True, exist_ok=True)
    (out / "reports" / f"{name}.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n",
                                                  encoding="utf-8")


# ---- running vetgate -------------------------------------------------------------------------------------------------

def scan_files(files: list[Path], chunk: int = 400) -> list[dict]:
    """Run the vetgate CLI over files exactly like the CodeQL scorers do. The case log is switched off."""
    env = {**os.environ, "VETGATE_NO_LOG": "1"}
    out: list[dict] = []
    for i in range(0, len(files), chunk):
        part = files[i:i + chunk]
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as tf:
            tf.write("\n".join(str(f) for f in part))
            lst = tf.name
        try:
            p = subprocess.run([sys.executable, "-I", "-m", "vetgate", "--files-from", lst, "--focus", "all",
                                "--min-severity", "low", "--format", "json", "--no-baseline", "--no-config",
                                "--no-fail", "--include-tests"], capture_output=True, text=True, encoding="utf-8",
                               errors="ignore", env=env)
            data = json.loads(p.stdout)
        except (ValueError, OSError):
            continue
        finally:
            os.unlink(lst)
        for r in data.get("results", []):
            out.extend(r.get("findings", []))
    return out


# ---- codeql ----------------------------------------------------------------------------------------------------------
# Query-name -> vetgate rule tables (names only; the same mapping the benchmark scorers use).

def _table(*pairs) -> dict:
    t = {}
    for rule, names in pairs:
        for n in names:
            t[n] = rule
    return t


JS_QUERIES = _table(
    ("SQL_INJ", ["SqlInjection"]),
    ("XSS_RAW_HTML", ["Xss", "ReflectedXss", "StoredXss", "XssThroughDom", "ExceptionXss",
                      "ReflectedXssWithCustomSanitizer", "XssWithAdditionalSources", "UnsafeHtmlConstruction",
                      "UnsafeJQueryPlugin"]),
    ("PATH_TRAVERSAL", ["TaintedPath", "ZipSlip"]),
    ("CMD_INJ", ["CommandInjection", "IndirectCommandInjection", "SecondOrderCommandInjection",
                 "ShellCommandInjectionFromEnvironment", "UnsafeShellCommandConstruction"]),
    ("CODE_INJECTION", ["CodeInjection", "UnsafeCodeConstruction", "ImproperCodeSanitization",
                        "HeuristicSourceCodeInjection"]),
    ("XXE", ["Xxe"]),
    ("OPEN_REDIRECT", ["ServerSideUrlRedirect", "ClientSideUrlRedirect"]),
    ("SSRF", ["RequestForgery"]),
    ("INSECURE_DESERIALIZATION", ["UnsafeDeserialization"]),
    ("INSECURE_RANDOM", ["InsecureRandomness", "BadRandomness"]),
    ("CERT_VALIDATION_DISABLED", ["DisablingCertificateValidation"]),
    ("WEAK_CRYPTO", ["BrokenCryptoAlgorithm", "InsufficientPasswordHash", "InsufficientKeySize"]),
    ("HARDCODED_SECRET", ["HardcodedCredentials", "PasswordInConfigurationFile"]),
    ("JWT_VALIDATION_DISABLED", ["MissingJWTKeyVerification"]),
    ("EXCEPTION_DETAILS_IN_RESPONSE", ["StackTraceExposure"]),
    ("REDOS", ["ReDoS", "PolynomialReDoS", "PolynomialBackTracking"]),
    ("REGEX_INJECTION", ["RegExpInjection"]),
    ("PROTOTYPE_POLLUTION", ["PrototypePollutingAssignment", "PrototypePollutingFunction",
                             "PrototypePollutingMergeCall"]),
    ("INSECURE_COOKIE", ["SameSiteNoneCookie", "ClientExposedCookie"]),
    ("SECURITY_HEADER_DISABLED", ["InsecureHelmet"]),
    ("SECURITY_HEADER_MISSING", ["MissingXFrameOptions"]),
    ("LOG_SENSITIVE_DATA", ["CleartextLogging"]),
    ("CORS_PERMISSIVE", ["CorsMisconfigurationForCredentials"]),
)
CS_QUERIES = _table(
    ("SQL_INJ", ["SqlInjection"]),
    ("XSS_RAW_HTML", ["XSS", "StoredXSS", "AspInline", "test"]),
    ("PATH_TRAVERSAL", ["TaintedPath", "ZipSlip"]),
    ("CMD_INJ", ["CommandInjection"]),
    ("CODE_INJECTION", ["CodeInjection"]),
    ("LDAP_INJ", ["LDAPInjection"]),
    ("XPATH_INJ", ["XPathInjection"]),
    ("XXE", ["InsecureXMLSettings", "UntrustedDataInsecureXml", "UseXmlSecureResolver"]),
    ("OPEN_REDIRECT", ["UrlRedirect"]),
    ("INSECURE_DESERIALIZATION", ["UnsafeDeserialization", "UnsafeDeserializationUntrustedInput",
                                  "DeserializedDelegate"]),
    ("INSECURE_RANDOM", ["InsecureRandomness"]),
    ("WEAK_CRYPTO", ["InsufficientKeySize"]),
    ("HARDCODED_SECRET", ["HardcodedCredentials", "HardcodedConnectionString", "HardcodedSymmetricEncryptionKey"]),
    ("EXCEPTION_DETAILS_IN_RESPONSE", ["ExceptionInformationExposure"]),
    ("REDOS", ["ReDoS", "ExponentialRegex"]),
    ("REGEX_INJECTION", ["RegexInjection"]),
    ("INSECURE_COOKIE", ["CookieWithoutHttpOnly", "CookieWithoutSecure"]),
    ("LOG_SENSITIVE_DATA", ["CleartextStorage", "ExposureOfPrivateInformation"]),
    ("CSRF_MISSING", ["MissingAntiForgeryTokenValidation"]),
    ("SECURITY_HEADER_MISSING", ["MissingXFrameOptions"]),
)
CREDIT = {"SQL_INJ": {"SQL_INJ", "NOSQL_INJ"}}   # a query family may be credited by more than one vetgate rule
JS_EXT = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".vue"}
CS_EXT = {".cs", ".cshtml", ".aspx", ".config", ".razor"}
# Directory names where "no expected alert" says nothing about the code (the test changes the threat model).
_THREAT_DIR_RE = re.compile(r"(?i)threat|additionalsources|customsanitizer")

DEFAULT_TOLERANCE = 3        # same default as the scorers (VG_TOL)
FP_FAR = 10                  # strong fp: no expected alert of the query within this many lines
SAFE_ABOVE_LINES = 2         # a standalone safe-marker comment may sit up to this many lines above the finding
SAFE_BLOCK_LINES = 5         # weak: the closest marker above (within this many lines) is a standalone safe marker

_ROW_RE = re.compile(r"\|\s*([^|:]+):(\d+):")
_COMMENT_RE = re.compile(r"(?<![:\w\"'])//(.*)$")
_SAFE_RE = re.compile(r"^\s*(?:OK|GOOD|SAFE|Safe)\b|NOT VULNERABLE")
_VULN_RE = re.compile(r"^\s*(?:NOT OK|BAD|VULNERABLE|Vulnerable|BUG)\b")
_DOUBT_RE = re.compile(r"(?i)flagged|alert|missing|not detected|false (?:pos|neg)|heuristic|could|but |however|"
                       r"should|exported|exposed|main-module|remote-flow|sink|real|genuine|correct")
_EXPECT_RE = re.compile(r"\$\s*(.*)$")
# A SPURIOUS note that argues the finding is still worth reporting is not evidence of a false alarm.
_SPURIOUS_DOUBT_RE = re.compile(r"(?i)should|real|genuine|correct|fine to flag|true positive|actually|but it")


def parse_expected(exp: Path, exts: set[str]) -> set[tuple[str, int]]:
    """(path relative to the .expected's dir, line) of every expected alert. Rows after a #select / problems header
    count; so do the rows of a header-less file (plain problem queries); edges / nodes / subpaths rows do not."""
    lines = exp.read_text(encoding="utf-8", errors="ignore").splitlines()
    has_header = any(t.startswith(("#select", "problems")) for t in lines)
    out, sel = set(), not has_header
    for t in lines:
        if t.startswith(("#select", "problems")):
            sel = True
            continue
        if t.startswith(("edges", "nodes", "subpaths")):
            sel = False
            continue
        m = _ROW_RE.match(t)
        if sel and m and Path(m.group(1)).suffix in exts:
            out.add((m.group(1).replace("\\", "/"), int(m.group(2))))
    return out


def line_marks(text: str) -> dict[str, dict]:
    """Per 1-based line: inline expectation and safe/vuln comment markers.
    keys: alert (plain `$ Alert`), missing (`$ MISSING: Alert`), spurious (`$ SPURIOUS: Alert`), safe, vuln."""
    marks: dict[int, dict] = {}
    for i, t in enumerate(text.splitlines(), start=1):
        m = _COMMENT_RE.search(t)
        if not m:
            continue
        c = m.group(1)
        d: dict = {}
        e = _EXPECT_RE.search(c)
        if e:
            state = None
            for tok in e.group(1).split():
                if tok in ("SPURIOUS:", "MISSING:"):
                    state = tok[:-1].lower()
                elif tok.startswith("Alert"):
                    d["spurious" if state == "spurious" else "missing" if state == "missing" else "alert"] = True
        if d.get("spurious") and _SPURIOUS_DOUBT_RE.search(c):
            d["spurious_doubt"] = True
        if _VULN_RE.search(c):
            d["vuln"] = True
        elif _SAFE_RE.search(c) and not _DOUBT_RE.search(c):
            d["safe"] = True
        if d:
            d["standalone"] = t.strip().startswith("//")
            marks[i] = d
    return marks


class Unit:
    """A directory holding the .expected of one mapped query (a scorer unit)."""

    def __init__(self, directory: Path, rule: str, alerts: set[tuple[str, int]]):
        self.dir, self.rule = directory, rule
        self.alerts = {((directory / p).resolve(), ln) for p, ln in alerts}


def collect_units(root: Path, queries: dict[str, str], exts: set[str]) -> tuple[list[Unit], Counter]:
    units, stats = [], Counter()
    for exp in sorted(root.rglob("*.expected")):
        rule = queries.get(exp.stem)
        if rule is None:
            continue
        al = parse_expected(exp, exts)
        stats["expected_files"] += 1
        if not al:
            stats["expected_files_empty"] += 1
        units.append(Unit(exp.parent, rule, al))
    return units, stats


def classify_codeql(findings: list[dict], units: list[Unit], root: Path, exts: set[str], tol: int, tag: str,
                    drops: Counter, buckets: Counter) -> list[dict]:
    """Turn vetgate findings on CodeQL test files into labeled examples (see the module docstring of the README)."""
    cache: dict[Path, tuple[str, dict]] = {}
    out = []
    for f in findings:
        path = Path(f["file"]).resolve()
        if path.suffix not in exts:
            continue
        try:
            rel = path.relative_to(root.resolve())
        except ValueError:
            continue
        chain = [u for u in units if u.dir == path.parent or u.dir in path.parents]
        targets = [u for u in chain if f["rule"] in CREDIT.get(u.rule, {u.rule})]
        if not targets:
            buckets["skip_rule_not_mapped_here"] += 1
            continue
        rule_q = targets[0].rule
        if path not in cache:
            text = path.read_text(encoding="utf-8", errors="ignore")
            cache[path] = (text, line_marks(text))
        text, marks = cache[path]
        line = f["line"]
        same_q = [u for u in chain if u.rule == rule_q]
        chain_rules = {u.rule for u in chain}
        exp_lines = {ln for u in same_q for (p, ln) in u.alerts if p == path}
        spur = {ln for ln, d in marks.items() if d.get("spurious")}
        spur_doubt = {ln for ln, d in marks.items() if d.get("spurious_doubt")}
        inline = {ln for ln, d in marks.items() if d.get("alert")} if chain_rules == {rule_q} else set()
        missing = {ln for ln, d in marks.items() if d.get("missing")} if chain_rules == {rule_q} else set()
        real = (exp_lines - spur) | inline
        unit_has_alerts = any(u.alerts for u in same_q) or bool(real | missing | spur)
        here = marks.get(line, {})
        safe_here = bool(here.get("safe"))
        safe_above = False
        k = line - 1
        while not safe_here and k >= max(1, line - SAFE_ABOVE_LINES) and marks.get(k, {}).get("standalone"):
            if marks[k].get("safe"):
                safe_above = True
            k -= 1
        safe_marker = safe_here or safe_above
        safe_block = False
        if not safe_marker and not here:
            for k in range(line - 1, max(0, line - 1 - SAFE_BLOCK_LINES), -1):
                d = marks.get(k)
                if d and (d.get("safe") or d.get("vuln") or d.get("alert") or d.get("missing") or d.get("spurious")):
                    safe_block = bool(d.get("safe")) and bool(d.get("standalone"))
                    break
        near = min((abs(line - m) for m in real | missing), default=None)

        label = strength = bucket = None
        if line in spur_doubt:
            buckets["skip_spurious_note_doubtful"] += 1
            continue
        if line in spur:
            label, strength, bucket = "fp", "strong", "fp_spurious_marker"
        elif any(abs(line - m) <= tol for m in real):
            if safe_marker:
                buckets["skip_safe_marker_near_alert"] += 1
                continue
            exact = line in real
            # Within the tolerance but not on the line: CodeQL reports on the source, vetgate on the sink, or the
            # neighbour is a safe twin of the alert. Review found these unreliable, so they stay weak.
            label, strength, bucket = ("tp", "strong", "tp_expected_exact") if exact else ("tp", "weak", "tp_expected_near")
        elif any(abs(line - m) <= tol for m in missing):
            label, strength, bucket = "tp", "weak", "tp_missing_marker"
        elif _THREAT_DIR_RE.search(str(rel.parent)):
            buckets["skip_threat_model_dir"] += 1
            continue
        elif not unit_has_alerts:
            buckets["skip_unit_without_expectations"] += 1
            continue
        elif here.get("vuln"):
            buckets["skip_vuln_marker_unmatched"] += 1
            continue
        elif safe_marker:
            if near is None or near > FP_FAR:
                label, strength, bucket = "fp", "strong", "fp_safe_marker_far"
            else:
                label, strength, bucket = "fp", "weak", "fp_safe_marker_near"
        elif safe_block:
            label, strength, bucket = "fp", "weak", "fp_safe_block_above"
        elif near is None:
            buckets["skip_file_without_alerts"] += 1   # review: CodeQL not modelling a source is not evidence
            continue
        elif near > FP_FAR:
            label, strength, bucket = "fp", "weak", "fp_weak_far_from_alerts"
        else:
            buckets["skip_unmatched_near_alert"] += 1
            continue
        buckets[bucket] += 1
        res = window_for(path, line, f["rule"], drops)
        if res is None:
            buckets["dropped_no_usable_window"] += 1
            continue
        code, rel_line = res
        dirs = rel.parts[:-1]                      # split group = query family: CWE dir + its first sub-directory
        repo = f"{tag}/{'/'.join(dirs[:2]) if dirs else '_root'}"
        out.append(make_example(f["rule"], f.get("language"), f["severity"], code, rel_line, label, strength,
                                "codeql", repo, f, f"{tag}/{rel.as_posix()}:{line}", bucket))
    return out


def build_codeql(checkout: Path, js_rel: str, cs_rel: str, tol: int, scan=scan_files) -> tuple[list[dict], dict]:
    examples, report = [], {"tolerance": tol, "fp_far": FP_FAR, "roots": {}}
    drops, buckets = Counter(), Counter()
    for tag, rel, queries, exts in (("codeql-js", js_rel, JS_QUERIES, JS_EXT), ("codeql-cs", cs_rel, CS_QUERIES, CS_EXT)):
        root = checkout / rel
        if not root.is_dir():
            report["roots"][tag] = "missing"
            continue
        units, ustats = collect_units(root, queries, exts)
        files = sorted({f for u in units for f in u.dir.rglob("*") if f.is_file() and f.suffix in exts})
        findings = scan(files)
        report["roots"][tag] = {"units": len(units), "files_scanned": len(files), "findings": len(findings),
                                **dict(ustats)}
        examples += classify_codeql(findings, units, root, exts, tol, tag, drops, buckets)
    before = len(examples)
    examples = dedupe(examples, drops)
    report.update({"buckets": dict(sorted(buckets.items())), "drops": dict(sorted(drops.items())),
                   "candidates": before, "examples": len(examples)})
    return examples, report


# ---- calibration -----------------------------------------------------------------------------------------------------

def _repo_rel(file: str, repo: str) -> str | None:
    parts = re.split(r"[\\/]+", file)
    if repo in parts:
        return "/".join(parts[parts.index(repo) + 1:])
    return None


def build_calibration(calib_dir: Path, vulnerable: list[str], repos_root: Path | None = None) -> tuple[list[dict], list[dict], dict]:
    """(labeled, unlabeled, report). Only repos named exactly in `vulnerable` get (weak tp) labels."""
    vuln = set(vulnerable)
    labeled, unlabeled = [], []
    drops, per_repo = Counter(), {}
    for jf in sorted(calib_dir.glob("*.json")):
        repo = jf.stem
        try:
            data = json.loads(jf.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            drops["unreadable_json"] += 1
            continue
        n = 0
        for r in data.get("results", []):
            for f in r.get("findings", []):
                if f.get("severity") not in ("medium", "high"):
                    drops["below_medium"] += 1
                    continue
                n += 1
                rel = _repo_rel(f["file"], repo)
                path = Path(f["file"])
                if repos_root is not None and rel:
                    path = repos_root / repo / rel
                res = window_for(path, f["line"], f["rule"], drops)
                if res is None:
                    continue
                code, rel_line = res
                is_vuln = repo in vuln
                ex = make_example(f["rule"], f.get("language") or r.get("language"), f["severity"], code, rel_line,
                                  "tp" if is_vuln else None, "weak" if is_vuln else None, "calibration", repo, f,
                                  f"{repo}/{rel or path.name}:{f['line']}", "vulnerable_app" if is_vuln else "production_repo")
                (labeled if is_vuln else unlabeled).append(ex)
        per_repo[repo] = {"findings": n, "labeled": repo in vuln}
    missing = sorted(vuln - set(per_repo))
    before = len(labeled) + len(unlabeled)
    labeled, unlabeled = dedupe(labeled, drops), dedupe(unlabeled, drops)
    report = {"vulnerable_apps": sorted(vuln), "vulnerable_apps_not_in_dir": missing, "per_repo": per_repo,
              "candidates": before, "labeled": len(labeled), "unlabeled": len(unlabeled),
              "drops": dict(sorted(drops.items()))}
    return labeled, unlabeled, report


# ---- case log --------------------------------------------------------------------------------------------------------

def build_caselog(include_weak: bool = False) -> tuple[list[dict], dict]:
    """Labeled cases of the local log via feedback.export_dataset (rows joined to _load() records for repo/line).
    Strong labels come from explicit marks only; weak automatic outcomes need include_weak. Read-only: the log is
    never resolved or rewritten."""
    drops = Counter()
    with tempfile.TemporaryDirectory() as td:
        dest = Path(td) / "export.jsonl"
        feedback.export_dataset(dest)
        rows = read_jsonl(dest)
    records = [r for r in feedback._load() if feedback._label_of(r) is not None]
    if len(rows) != len(records):
        raise RuntimeError("case log export and records are out of step")
    out = []
    for row, r in zip(rows, records):
        strong = row["label_strength"] == "strong"
        if not strong and not include_weak:
            drops["weak_label_skipped"] += 1
            continue
        code = row.get("code") or ""
        line = r["line"]
        rel = min(line, CONTEXT + 1)             # the window starts at max(0, line - 1 - CONTEXT)
        if not code:
            drops["no_snippet"] += 1
            continue
        code = feedback.redact(code)
        if not snippet_is_clean(code) or not 1 <= rel <= len(code.splitlines()):
            drops["unclean_or_misaligned_snippet"] += 1
            continue
        repo = r.get("repo") or "local-" + hashlib.sha256(str(Path(r["file"]).parent).encode()).hexdigest()[:12]
        out.append(make_example(row["rule"], row.get("language") or r.get("language"), row["severity"], code, rel,
                                "tp" if row["label"] == 1 else "fp", row["label_strength"],
                                "mark" if strong else "caselog-auto", repo, {"source": row.get("source"),
                                                                              "guard": row.get("guard")},
                                f"{r.get('rel') or Path(r['file']).name}:{line}", row.get("outcome") or "mark"))
    before = len(out)
    out = dedupe(out, drops)
    return out, {"candidates": before, "examples": len(out), "drops": dict(sorted(drops.items())),
                 "log": str(feedback.log_path())}


# ---- split -----------------------------------------------------------------------------------------------------------

def _order_key(seed: int, group: str) -> str:
    return hashlib.sha256(f"{seed}|{group}".encode()).hexdigest()


def assign_groups(sizes: dict[str, int], existing: dict[str, str], seed: int,
                  fractions: dict[str, float], giant_share: float = 0.08) -> dict[str, str]:
    """Assign new repositories to the split furthest below its target share, in seeded-hash order. A group holding
    more than `giant_share` of all examples always goes to train, so one query family can never be the whole test
    set. Groups already in `existing` keep their split."""
    assigned = dict(existing)
    load = Counter()
    for g, sp in existing.items():
        load[sp] += sizes.get(g, 0)
    total = sum(sizes.values()) or 1
    new = [g for g in sizes if g not in existing]
    giants = [g for g in new if sizes[g] > giant_share * total and "train" in fractions]
    for g in sorted(set(new) - set(giants), key=lambda g: _order_key(seed, g)) + sorted(giants, key=lambda g: _order_key(seed, g)):
        if g in giants:
            pick = "train"
        else:
            pick = min(fractions, key=lambda sp: (load[sp] / fractions[sp], _order_key(seed, g + sp)))
        assigned[g] = pick
        load[pick] += sizes[g]
    return assigned


def do_split(out: Path, seed: int) -> dict:
    labeled_dir = out / "labeled"
    drops = Counter()
    rows = []
    for p in sorted(labeled_dir.glob("*.jsonl")):
        rows += [e for e in read_jsonl(p) if e.get("label") in ("tp", "fp")]
    rows = dedupe(rows, drops)
    sdir = out / "splits"
    sdir.mkdir(parents=True, exist_ok=True)
    manifest_path, test_path = sdir / "manifest.json", sdir / "test.jsonl"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.exists() else {}
    existing = manifest.get("groups", {})
    frozen = test_path.exists() and bool(manifest)
    sizes = Counter(e["repo"] for e in rows)
    fractions = {"train": 0.8, "validation": 0.1} if frozen else {"train": 0.8, "validation": 0.1, "test": 0.1}
    groups = assign_groups(dict(sizes), existing, seed, fractions)
    buckets = defaultdict(list)
    for e in rows:
        buckets[groups[e["repo"]]].append(e)
    for name in ("train", "validation"):
        write_jsonl(sdir / f"{name}.jsonl", sorted(buckets[name], key=lambda e: (e["repo"], e["ref"] or "")))
    if not frozen:
        write_jsonl(test_path, sorted(buckets["test"], key=lambda e: (e["repo"], e["ref"] or "")))
    n_test = len(read_jsonl(test_path))
    manifest = {"seed": manifest.get("seed", seed), "groups": groups, "test_frozen": True}
    manifest_path.write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    ignored = sum(1 for e in buckets["test"]) if frozen else 0
    return {"train": len(buckets["train"]), "validation": len(buckets["validation"]), "test": n_test,
            "test_was_frozen": frozen, "new_examples_in_frozen_test_repos_ignored": ignored,
            "repos": len(groups), "drops": dict(drops)}


# ---- stats -----------------------------------------------------------------------------------------------------------

def _table_md(title: str, counter: Counter, head: tuple[str, str] = ("value", "count"), limit: int | None = None) -> str:
    lines = [f"### {title}", "", f"| {head[0]} | {head[1]} |", "|---|---:|"]
    for k, v in counter.most_common(limit):
        lines.append(f"| {k} | {v} |")
    return "\n".join(lines) + "\n"


def make_stats(out: Path, main_rules: list[str]) -> str:
    rows = []
    for p in sorted((out / "labeled").glob("*.jsonl")):
        rows += read_jsonl(p)
    rows = dedupe([e for e in rows if e.get("label") in ("tp", "fp")])
    unl = sum(len(read_jsonl(p)) for p in sorted((out / "unlabeled").glob("*.jsonl")))
    n = len(rows)
    fp = sum(1 for e in rows if e["label"] == "fp")
    strong = sum(1 for e in rows if e["label_strength"] == "strong")
    md = ["# vetgate training data: stats", "",
          f"Labeled examples: **{n}** ({strong} strong, {n - strong} weak). fp: {fp} ({fp / n:.0%}). "
          f"Unlabeled (calibration, production repos): {unl}." if n else "No labeled examples yet.", ""]
    if n:
        md += [_table_md("By origin", Counter(e["origin"] for e in rows), ("origin", "count")),
               _table_md("By language", Counter(e["language"] for e in rows), ("language", "count")),
               _table_md("By label", Counter(e["label"] for e in rows), ("label", "count")),
               _table_md("By strength", Counter(e["label_strength"] for e in rows), ("strength", "count")),
               _table_md("By origin, label and strength",
                         Counter(f"{e['origin']} / {e['label']} / {e['label_strength']}" for e in rows),
                         ("origin / label / strength", "count"))]
        per_rule: dict[str, Counter] = defaultdict(Counter)
        for e in rows:
            per_rule[e["rule"]][e["label"]] += 1
        md += ["### By rule (top 25)", "", "| rule | total | tp | fp |", "|---|---:|---:|---:|"]
        for r, c in sorted(per_rule.items(), key=lambda kv: -sum(kv[1].values()))[:25]:
            md.append(f"| {r} | {sum(c.values())} | {c['tp']} | {c['fp']} |")
        md.append("")
    need_fp = max(0, math.ceil(TARGET_FP_SHARE * max(n, TARGET_TOTAL)) - fp)
    md += ["### Gap to the README targets", "",
           f"- Total labeled: {n} / {TARGET_TOTAL} (missing {max(0, TARGET_TOTAL - n)})",
           f"- fp share: {fp / n:.0%} vs >= {TARGET_FP_SHARE:.0%} (about {need_fp} more fp needed at {max(n, TARGET_TOTAL)} examples)"
           if n else f"- fp share: 0 vs >= {TARGET_FP_SHARE:.0%}",
           f"- Per main rule (target >= {TARGET_PER_RULE}, count of labeled / of fp):"]
    for r in main_rules:
        t = sum(1 for e in rows if e["rule"] == r)
        f = sum(1 for e in rows if e["rule"] == r and e["label"] == "fp")
        md.append(f"  - {r}: {t} (missing {max(0, TARGET_PER_RULE - t)}), fp {f}")
    md.append("")
    reports = sorted((out / "reports").glob("*.json"))
    for rp in reports:
        rep = json.loads(rp.read_text(encoding="utf-8"))
        md += [f"### Report: {rp.stem}", "", "```json", json.dumps(rep, indent=1, sort_keys=True), "```", ""]
    return "\n".join(md)


# ---- CLI -------------------------------------------------------------------------------------------------------------

def _save_labeled(out: Path, name: str, rows: list[dict]) -> None:
    write_jsonl(out / "labeled" / f"{name}.jsonl", rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="build_dataset", description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT, help="Output directory (default: training/data, git-ignored).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("codeql", help="Labels from CodeQL's query tests in a local checkout.")
    c.add_argument("--checkout", type=Path, required=True, help="Path of the CodeQL checkout.")
    c.add_argument("--js-root", default="javascript/ql/test/query-tests/Security")
    c.add_argument("--cs-root", default="csharp/ql/test/query-tests/Security Features")
    c.add_argument("--tolerance", type=int, default=int(os.environ.get("VG_TOL", DEFAULT_TOLERANCE)))
    k = sub.add_parser("calibration", help="Weak tp for deliberately vulnerable apps; the rest stays unlabeled.")
    k.add_argument("--dir", type=Path, required=True, help="Calibration result dir (one JSON per repo).")
    k.add_argument("--vulnerable", default=",".join(DEFAULT_VULNERABLE), help="Comma-separated repo names (exact).")
    k.add_argument("--repos-root", type=Path, default=None, help="Re-root the repos if they moved.")
    g = sub.add_parser("caselog", help="Labels from the local case log (explicit marks are strong).")
    g.add_argument("--home", type=Path, default=None, help="Directory holding findings.jsonl (default ~/.vetgate).")
    g.add_argument("--include-weak", action="store_true", help="Also the automatic fixed / suppressed outcomes.")
    s = sub.add_parser("split", help="Train / validation / test split by repository.")
    s.add_argument("--seed", type=int, default=DEFAULT_SEED)
    t = sub.add_parser("stats", help="Markdown counts and gap to the targets.")
    t.add_argument("--write", type=Path, default=None, help="Also write the markdown to this file.")
    t.add_argument("--main-rules", default=",".join(MAIN_RULES))
    a = ap.parse_args(argv)
    out: Path = a.out

    if a.cmd == "codeql":
        rows, report = build_codeql(a.checkout, a.js_root, a.cs_root, a.tolerance)
        _save_labeled(out, "codeql", rows)
        write_report(out, "codeql", report)
        print(json.dumps({"examples": len(rows), "buckets": report["buckets"], "drops": report["drops"]}, indent=1))
    elif a.cmd == "calibration":
        labeled, unlabeled, report = build_calibration(a.dir, [x for x in a.vulnerable.split(",") if x], a.repos_root)
        _save_labeled(out, "calibration", labeled)
        write_jsonl(out / "unlabeled" / "calibration.jsonl", unlabeled, allow_unlabeled=True)
        write_report(out, "calibration", report)
        print(json.dumps({k2: report[k2] for k2 in ("candidates", "labeled", "unlabeled", "drops")}, indent=1))
    elif a.cmd == "caselog":
        if a.home is not None:
            os.environ["VETGATE_HOME"] = str(a.home)
        rows, report = build_caselog(a.include_weak)
        _save_labeled(out, "caselog", rows)
        write_report(out, "caselog", report)
        print(json.dumps(report, indent=1))
    elif a.cmd == "split":
        rep = do_split(out, a.seed)
        write_report(out, "split", rep)
        print(json.dumps(rep, indent=1))
    elif a.cmd == "stats":
        md = make_stats(out, [x for x in a.main_rules.split(",") if x])
        if a.write:
            a.write.write_text(md, encoding="utf-8")
        print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
