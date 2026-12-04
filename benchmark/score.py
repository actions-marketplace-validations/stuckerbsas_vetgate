#!/usr/bin/env python3
"""Score a security tool against the vetgate benchmark (stdlib only).

Ground truth is tool-neutral: every case has a CWE and a label (vulnerable | safe).
A tool result is matched to a case by the case folder (its id appears as a path
component in the SARIF artifact URI) and by CWE, never by vetgate rule id.

  vulnerable case -> detected when the tool reports the case's CWE (or a mapped
                     rule) anywhere in the case folder at or above --min-level
  safe case       -> false alarm when the tool reports the case's CWE there

Usage:
  python benchmark/score.py --run-vetgate --report out.md --json out.json
  python benchmark/score.py --sarif results.sarif --tool-name codeql --report out.md
  python benchmark/score.py --sarif sarif-dir/ --rule-map my_rules.txt --compare old.json
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import unquote

HERE = Path(__file__).resolve().parent
LEVEL_RANK = {"none": 0, "note": 1, "warning": 2, "error": 3}
LEVEL_ALIAS = {"low": "note", "info": "note", "medium": "warning", "high": "error", "critical": "error"}
CWE_RE = re.compile(r"(?i)(?<![a-z])cwe[-_/:\s]*0*(\d+)")
LINE_TOLERANCE = 3


# ----------------------------------------------------------------------------- loading

def load_manifest(path: Path) -> list[dict]:
    cases = []
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if line:
                try:
                    cases.append(json.loads(line))
                except json.JSONDecodeError as e:
                    raise SystemExit(f"{path}:{n}: invalid JSON: {e}")
    return cases


def load_cwe_map(path: Path) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def norm_cwe(value) -> str | None:
    """'CWE-089', 'cwe-89', 89, 'external/cwe/cwe-089', 'CWE-89: Improper ...' -> 'CWE-89'."""
    m = CWE_RE.search(str(value))
    if m:
        return f"CWE-{int(m.group(1))}"
    m = re.fullmatch(r"\s*0*(\d+)\s*", str(value))
    return f"CWE-{int(m.group(1))}" if m else None


def alias_index(groups: list[list[str]]) -> dict[str, set[str]]:
    idx: dict[str, set[str]] = defaultdict(set)
    for g in groups:
        norm = {norm_cwe(x) for x in g}
        for c in norm:
            idx[c] |= norm
    return idx


def load_rule_map(path: Path) -> dict[str, set[str]]:
    """Lines: `tool_rule=CWE-89` or `tool_rule=CWE-89,CWE-564`. `#` starts a comment."""
    out: dict[str, set[str]] = defaultdict(set)
    with open(path, encoding="utf-8") as f:
        for n, raw in enumerate(f, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if "=" not in line:
                raise SystemExit(f"{path}:{n}: expected tool_rule=CWE-NNN")
            rule, cwes = line.rsplit("=", 1)
            for c in cwes.split(","):
                cwe = norm_cwe(c)
                if not cwe:
                    raise SystemExit(f"{path}:{n}: not a CWE id: {c!r}")
                out[rule.strip()].add(cwe)
    return out


# ----------------------------------------------------------------------------- SARIF

def _strings(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, list):
        return [s for x in obj for s in _strings(x)]
    return []


def _rule_cwes(rule: dict) -> set[str]:
    found = set()
    props = rule.get("properties") or {}
    for s in _strings(props.get("tags")) + _strings(props.get("cwe")) + _strings(props.get("cwes")):
        for m in CWE_RE.finditer(s):
            found.add(f"CWE-{int(m.group(1))}")
    for rel in rule.get("relationships") or []:
        target = rel.get("target") or {}
        comp = (target.get("toolComponent") or {}).get("name", "")
        tid = str(target.get("id", ""))
        if "cwe" in comp.lower() or CWE_RE.search(tid):
            c = norm_cwe(tid)
            if c:
                found.add(c)
    for tag in (rule.get("name"), (rule.get("shortDescription") or {}).get("text")):
        if tag and CWE_RE.search(str(tag)):
            found.add(norm_cwe(tag))
    return found


def parse_sarif(doc: dict, default_tool: str = "") -> list[dict]:
    """Flatten a SARIF document to findings: tool, rule, level, cwes, uri, line."""
    findings = []
    for run in doc.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        tool = driver.get("name") or default_tool or "unknown"
        components = [driver] + [e for e in (run.get("tool") or {}).get("extensions") or []]
        by_id: dict[str, dict] = {}
        for comp in components:
            for r in comp.get("rules") or []:
                by_id.setdefault(r.get("id", ""), r)
        driver_rules = driver.get("rules") or []
        for res in run.get("results") or []:
            if res.get("kind", "fail") not in ("fail", "review", "open"):
                continue
            if res.get("suppressions"):
                continue
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id") or ""
            rule = by_id.get(rid)
            if rule is None and isinstance(res.get("ruleIndex"), int) and 0 <= res["ruleIndex"] < len(driver_rules):
                rule = driver_rules[res["ruleIndex"]]
                rid = rid or rule.get("id", "")
            rule = rule or {}
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            cwes = _rule_cwes(rule)
            for s in _strings((res.get("properties") or {}).get("tags")):
                for m in CWE_RE.finditer(s):
                    cwes.add(f"CWE-{int(m.group(1))}")
            locs = res.get("locations") or [{}]
            for loc in locs[:1]:
                phys = loc.get("physicalLocation") or {}
                uri = (phys.get("artifactLocation") or {}).get("uri", "")
                line = (phys.get("region") or {}).get("startLine")
                findings.append({"tool": tool, "rule": rid, "level": level if level in LEVEL_RANK else "warning",
                                 "cwes": sorted(cwes), "uri": uri, "line": line})
    return findings


def read_sarif_paths(paths: list[str]) -> list[dict]:
    files: list[Path] = []
    for p in paths:
        pp = Path(p)
        if pp.is_dir():
            files += sorted(x for x in pp.rglob("*") if x.is_file() and x.suffix.lower() in (".sarif", ".json"))
        elif pp.is_file():
            files.append(pp)
        else:
            raise SystemExit(f"not found: {p}")
    if not files:
        raise SystemExit("no SARIF files found")
    out = []
    for f in files:
        try:
            doc = json.loads(f.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as e:
            raise SystemExit(f"{f}: cannot read SARIF: {e}")
        if isinstance(doc, dict) and "runs" in doc:
            out += parse_sarif(doc)
    return out


def split_uri(uri: str, ids: set[str]) -> tuple[str | None, str]:
    """Return (case id, path inside the case) when a case id is a component of the URI."""
    path = unquote(uri)
    path = re.sub(r"^file:/*", "", path).replace("\\", "/")
    parts = [p for p in path.split("/") if p]
    for i, part in enumerate(parts):
        if part in ids:
            return part, "/".join(parts[i + 1:])
    return None, path


# ----------------------------------------------------------------------------- running vetgate

VETGATE_ARGS = ["--focus", "all", "--min-severity", "low", "--format", "sarif",
                "--no-baseline", "--no-config", "--include-tests", "--no-fail"]


def run_vetgate(cases: list[dict], cases_dir: Path, jobs: int, vetgate_cmd: list[str]) -> tuple[dict, list[str]]:
    """Scan every case folder as its own root (a private copy outside any git repository)
    and return one merged SARIF document. Isolation matters: some rules (AUTH_NO_RATE_LIMIT,
    CSRF_MISSING, SECURITY_HEADER_MISSING) look for project-wide facts."""
    errors: list[str] = []
    tmp = Path(tempfile.mkdtemp(prefix="vgbench-"))

    def one(case: dict):
        src = cases_dir / case["language"] / case["id"]
        dst = tmp / case["id"]
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns(".git"))
        # vetgate treats a folder holding `.git` as a project root: project-wide rules (missing rate limit,
        # CSRF, security headers, .gitignore checks) only see this case, never its neighbours.
        (dst / ".git").mkdir()
        cmd = vetgate_cmd + [case["id"]] + VETGATE_ARGS
        last = ""
        for _ in range(3):  # spawn can fail transiently on some Windows setups
            try:
                r = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True, encoding="utf-8", errors="replace")
                try:
                    return json.loads(r.stdout), None
                except json.JSONDecodeError:
                    last = f"no SARIF on stdout (exit {r.returncode}): {r.stderr[-200:]}"
            except OSError as e:
                last = str(e)
        return None, f"{case['id']}: {last}"

    runs, version = [], ""
    try:
        with concurrent.futures.ThreadPoolExecutor(jobs) as ex:
            for doc, err in ex.map(one, cases):
                if err:
                    errors.append(err)
                    continue
                for run in doc.get("runs", []):
                    version = version or run["tool"]["driver"].get("version", "")
                    runs.append(run)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    rules, results = {}, []
    for run in runs:
        for r in run["tool"]["driver"].get("rules", []):
            rules.setdefault(r["id"], r)
        results += run.get("results", [])
    merged = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "vetgate", "version": version,
              "rules": [rules[k] for k in sorted(rules)]}}, "results": results}]}
    return merged, errors


# ----------------------------------------------------------------------------- scoring

def score(cases: list[dict], findings: list[dict], cwe_map: dict, rule_map: dict[str, set[str]],
          min_level: str, tool_name: str) -> dict:
    ids = {c["id"] for c in cases}
    aliases = alias_index(cwe_map.get("aliases", []))
    builtin = {r: {norm_cwe(v["cwe"])} for r, v in cwe_map.get("rules", {}).items()}
    min_rank = LEVEL_RANK[min_level]

    by_case: dict[str, list[dict]] = defaultdict(list)
    unmapped: Counter = Counter()
    outside = 0
    for f in findings:
        cid, inner = split_uri(f["uri"], ids)
        cwes = set(f["cwes"])
        cwes |= rule_map.get(f["rule"], set())
        if f["tool"].lower() == "vetgate":
            cwes |= builtin.get(f["rule"], set())
        if not cwes:
            unmapped[f["rule"]] += 1
        if cid is None:
            outside += 1
            continue
        by_case[cid].append({**f, "cwes_all": cwes, "inner": inner})

    out_cases = {}
    for c in cases:
        # cwe_alt is symmetric: an alternative CWE counts for a detection of a vulnerable case and for a
        # false alarm on a safe case (a safe case must not contain that weakness either).
        accept = {norm_cwe(c["cwe"])} | {norm_cwe(x) for x in c.get("cwe_alt", [])}
        for a in list(accept):
            accept |= aliases.get(a, set())
        hits = [f for f in by_case.get(c["id"], []) if f["cwes_all"] & accept]
        best = max((LEVEL_RANK[f["level"]] for f in hits), default=0)
        located = None
        if c["label"] == "vulnerable" and c.get("locations"):
            located = any(f["line"] is not None and any(
                f["inner"].endswith(loc["file"]) and abs(f["line"] - loc["line"]) <= LINE_TOLERANCE
                for loc in c["locations"]) for f in hits if LEVEL_RANK[f["level"]] >= min_rank)
        out_cases[c["id"]] = {
            "language": c["language"], "category": c["category"], "cwe": c["cwe"], "label": c["label"],
            "best_level": next((k for k, v in LEVEL_RANK.items() if v == best), "none"),
            "reported_at_min_level": best >= min_rank,
            "outcome": _outcome(c["label"], best >= min_rank),
            "outcome_any_level": _outcome(c["label"], best >= 1),
            "located": located,
            "matched_rules": sorted({f["rule"] for f in hits if LEVEL_RANK[f["level"]] >= min_rank})[:5],
        }
    return {
        "tool": tool_name, "min_level": min_level,
        "cases": out_cases,
        "summary": summarize(cases, out_cases),
        "unmapped_rules": dict(sorted(unmapped.items(), key=lambda kv: (-kv[1], kv[0]))[:20]),
        "findings_outside_cases": outside,
    }


def _outcome(label: str, reported: bool) -> str:
    if label == "vulnerable":
        return "TP" if reported else "FN"
    return "FP" if reported else "TN"


def _group(rows: list[dict], key: str) -> dict:
    out = {}
    for name in sorted({r[key] for r in rows}):
        out[name] = _rates([r for r in rows if r[key] == name])
    return out


def _rates(rows: list[dict]) -> dict:
    def rate(a, b):
        return round(a / b, 4) if b else None
    res = {}
    for suffix, field in (("", "outcome"), ("_any_level", "outcome_any_level")):
        cnt = Counter(r[field] for r in rows)
        vuln, safe = cnt["TP"] + cnt["FN"], cnt["TN"] + cnt["FP"]
        res.update({f"detected{suffix}": cnt["TP"], f"false_alarms{suffix}": cnt["FP"],
                    f"detection_rate{suffix}": rate(cnt["TP"], vuln), f"false_alarm_rate{suffix}": rate(cnt["FP"], safe)})
        res["vulnerable"], res["safe"] = vuln, safe
    loc = [r["located"] for r in rows if r["outcome"] == "TP" and r["located"] is not None]
    res["located_rate"] = round(sum(loc) / len(loc), 4) if loc else None
    return res


def summarize(cases: list[dict], out_cases: dict) -> dict:
    rows = [out_cases[c["id"]] for c in cases]
    by_cat = _group(rows, "category")
    for cat in by_cat:
        by_cat[cat]["cwe"] = next(r["cwe"] for r in rows if r["category"] == cat)
    return {"total": _rates(rows), "by_language": _group(rows, "language"), "by_category": by_cat}


# ----------------------------------------------------------------------------- output

def pct(v) -> str:
    return "n/a" if v is None else f"{100 * v:.0f}%"


def frac(a, b) -> str:
    return f"{a}/{b}"


def render_markdown(res: dict, version: str, manifest_sha: str, n_cases: int, errors: list[str]) -> str:
    s = res["summary"]
    lines = [f"# Benchmark result: {res['tool']}{' ' + version if version else ''}", "",
             f"- Cases: {n_cases} (manifest sha256 `{manifest_sha[:12]}`)",
             f"- Counted as a detection / false alarm: findings at level `{res['min_level']}` or above "
             f"(SARIF levels: note < warning < error; vetgate low = note, medium = warning, high = error)",
             "- Matching: case folder + CWE (not tool rule ids); see benchmark/README.md", ""]
    t = s["total"]
    lines += [f"**Total:** detection {pct(t['detection_rate'])} ({frac(t['detected'], t['vulnerable'])}), "
              f"false alarms {pct(t['false_alarm_rate'])} ({frac(t['false_alarms'], t['safe'])}).",
              f"Any level (note and above): detection {pct(t['detection_rate_any_level'])}, "
              f"false alarms {pct(t['false_alarm_rate_any_level'])}.", ""]
    lines += ["## Per language", "",
              "| Language | Vulnerable | Detected | Detection | Safe | False alarms | FA rate | Detection (any level) | FA rate (any level) |",
              "|---|---|---|---|---|---|---|---|---|"]
    for name, r in s["by_language"].items():
        lines.append(f"| {name} | {r['vulnerable']} | {r['detected']} | {pct(r['detection_rate'])} | {r['safe']} | "
                     f"{r['false_alarms']} | {pct(r['false_alarm_rate'])} | {pct(r['detection_rate_any_level'])} | "
                     f"{pct(r['false_alarm_rate_any_level'])} |")
    lines += ["", "## Per category", "",
              "| Category | CWE | Vulnerable | Detected | Detection | Safe | False alarms | Detection (any level) |",
              "|---|---|---|---|---|---|---|---|"]
    for name, r in sorted(s["by_category"].items(), key=lambda kv: (int(kv[1]["cwe"].split("-")[1]), kv[0])):
        lines.append(f"| {name} | {r['cwe']} | {r['vulnerable']} | {r['detected']} | {pct(r['detection_rate'])} | "
                     f"{r['safe']} | {r['false_alarms']} | {pct(r['detection_rate_any_level'])} |")
    if t.get("located_rate") is not None:
        lines += ["", f"Location check: among detected vulnerable cases that carry a sink line, "
                      f"{pct(t['located_rate'])} have a matching finding within +-{LINE_TOLERANCE} lines of it."]
    if res["unmapped_rules"]:
        lines += ["", "## Tool rules without a CWE (cannot match any case; map them with --rule-map)", ""]
        lines += [f"- `{r}`: {n} findings" for r, n in res["unmapped_rules"].items()]
    if errors:
        lines += ["", "## Errors", ""] + [f"- {e}" for e in errors]
    return "\n".join(lines) + "\n"


def compare(prev_path: Path, res: dict) -> list[str]:
    prev = json.loads(prev_path.read_text(encoding="utf-8"))
    out = []
    if prev.get("min_level") != res["min_level"]:
        out.append(f"note: previous run used min-level {prev.get('min_level')}, this one {res['min_level']}")
    pc, nc = prev.get("cases", {}), res["cases"]
    for cid in sorted(set(pc) | set(nc)):
        a, b = pc.get(cid, {}).get("outcome", "absent"), nc.get(cid, {}).get("outcome", "absent")
        if a != b:
            info = nc.get(cid) or pc.get(cid)
            out.append(f"{cid} [{info['language']}, {info['category']}, {info['label']}]: {a} -> {b}")
    pt, nt = prev["summary"]["total"], res["summary"]["total"]
    out.insert(0, f"detection {pct(pt['detection_rate'])} -> {pct(nt['detection_rate'])}, "
                  f"false alarms {pct(pt['false_alarm_rate'])} -> {pct(nt['false_alarm_rate'])}; "
                  f"{sum(1 for l in out if '->' in l and l[0] != 'd')} case(s) changed")
    return out


# ----------------------------------------------------------------------------- main

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--manifest", default=str(HERE / "manifest.jsonl"))
    ap.add_argument("--cases-dir", default=str(HERE / "cases"))
    ap.add_argument("--cwe-map", default=str(HERE / "cwe_map.json"))
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--sarif", nargs="+", metavar="PATH", help="SARIF file(s) or directory from any tool")
    src.add_argument("--run-vetgate", action="store_true", help="run vetgate on every case folder (own root each)")
    ap.add_argument("--vetgate-cmd", default=None,
                    help="command used by --run-vetgate, e.g. 'vetgate' or 'python -m vetgate' "
                         "(default: this Python, -m vetgate; use forward slashes in paths)")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--tool-name", default=None, help="label for the report (default: SARIF driver name)")
    ap.add_argument("--rule-map", default=None, help="file with lines tool_rule=CWE-NNN")
    ap.add_argument("--min-level", default="warning",
                    help="note|warning|error (aliases low|medium|high); default warning")
    ap.add_argument("--report", default=None, help="write a markdown report here")
    ap.add_argument("--json", default=None, help="write the full JSON result here")
    ap.add_argument("--save-sarif", default=None, help="with --run-vetgate: keep the merged SARIF")
    ap.add_argument("--compare", default=None, help="previous JSON result; print cases whose outcome changed")
    ap.add_argument("--language", default=None, help="score only this language")
    a = ap.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    min_level = LEVEL_ALIAS.get(a.min_level.lower(), a.min_level.lower())
    if min_level not in ("note", "warning", "error"):
        ap.error("--min-level must be note, warning or error")

    manifest_path = Path(a.manifest)
    cases = load_manifest(manifest_path)
    if a.language:
        cases = [c for c in cases if c["language"] == a.language]
    cwe_map = load_cwe_map(Path(a.cwe_map))
    rule_map = load_rule_map(Path(a.rule_map)) if a.rule_map else {}
    errors: list[str] = []

    if a.run_vetgate:
        import shlex
        cmd = shlex.split(a.vetgate_cmd) if a.vetgate_cmd else [sys.executable, "-m", "vetgate"]
        doc, errors = run_vetgate(cases, Path(a.cases_dir), a.jobs, cmd)
        if a.save_sarif:
            Path(a.save_sarif).write_text(json.dumps(doc, indent=1, sort_keys=True), encoding="utf-8")
        findings = parse_sarif(doc, "vetgate")
    else:
        findings = read_sarif_paths(a.sarif)

    tool_name = a.tool_name or (findings[0]["tool"] if findings else "tool")
    version = ""
    if a.run_vetgate:
        version = doc["runs"][0]["tool"]["driver"].get("version", "")
    elif a.sarif:
        try:
            for f in read_sarif_files_versions(a.sarif):
                version = f
                break
        except Exception:
            pass
    res = score(cases, findings, cwe_map, rule_map, min_level, tool_name)
    res["tool_version"] = version
    # newlines normalised so a CRLF checkout hashes like the repository copy
    res["manifest_sha256"] = hashlib.sha256(manifest_path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    res["case_count"] = len(cases)
    res["errors"] = errors

    text = render_markdown(res, version, res["manifest_sha256"], len(cases), errors)
    print(text)
    if a.report:
        Path(a.report).write_text(text, encoding="utf-8", newline="\n")
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    if a.compare:
        print("## Compared with", a.compare)
        for line in compare(Path(a.compare), res):
            print("-", line)
    return 1 if errors else 0


def read_sarif_files_versions(paths: list[str]):
    for p in paths:
        pp = Path(p)
        files = sorted(pp.rglob("*.sarif")) if pp.is_dir() else [pp]
        for f in files:
            doc = json.loads(f.read_text(encoding="utf-8-sig"))
            for run in doc.get("runs", []):
                v = (run.get("tool") or {}).get("driver", {}).get("semanticVersion") or \
                    (run.get("tool") or {}).get("driver", {}).get("version")
                if v:
                    yield v


if __name__ == "__main__":
    sys.exit(main())
