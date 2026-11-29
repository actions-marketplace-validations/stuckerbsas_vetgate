"""Compact, agent-facing rendering of post-edit hook findings (pure functions, no I/O).

Format (one header, one group per rule + severity, cause/fix one line each, new lows summarised):

    vetgate OrdersController.cs: FAIL 7H 0M. Resolve blocking issues now.
      H SQL_INJ x7 @ L40, L49, L59, L71, L79, L138, L174
        cause: request data concatenated / interpolated into SQL text
        fix: pass values as parameters (@p / SqlParameter / FromSqlInterpolated); whitelist column/table names
      low (new, non-blocking): ENDPOINT_NO_AUTH x9 @ L37, L45 +7; ASYNC_NO_TRY_CATCH x12 @ L37 +11
      details: vetgate src/OrdersController.cs --focus all --format text

Identifiers (rule ids, paths, line numbers) are never cut: overflow drops whole groups / line numbers and says how
many (`+N`, `+N more groups`). Free text (cause / fix) is shortened only at a word boundary.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}

MAX_BLOCKING_GROUPS = 5
MAX_BLOCKING_LINES = 15
MAX_LOW_GROUPS = 4
MAX_LOW_LINES = 3
CAUSE_CHARS = 100
FIX_CHARS = 130

# Remediation text when the finding's own metadata does not give a clean one-liner. Precedence in fix_of():
# the finding's own short `fix` field > RULE_FIX_OVERRIDE for (rule, language) > the imperative part of `reason`
# > RULE_FIX (fallback for reasons that only describe the impact; checked by the fixture sweep in tests/test_hook.py).
RULE_CAUSE = {
    "SQL_INJ": "request data concatenated / interpolated into SQL text",
}
RULE_FIX_OVERRIDE = {
    ("SQL_INJ", "csharp"): "pass values as parameters (@p / SqlParameter / FromSqlInterpolated); "
                           "whitelist column/table names",
}
RULE_FIX = {
    "CERT_VALIDATION_DISABLED": "keep certificate validation on; trust a specific CA or pin the expected certificate",
    "DEBUG_CONSOLE_OUTPUT": "use the project logger (levels, redaction) or remove the print",
    "JWT_VALIDATION_DISABLED": "keep signature, signing-key and lifetime validation on",
    "NOSQL_INJ": "build the filter from validated scalar values (cast to string / schema); never pass $where input",
    "OPEN_REDIRECT": "redirect only to relative paths or allow-listed hosts",
    "PATH_TRAVERSAL": "reduce the input to a file name, or resolve it and check it stays under the base directory",
    "SSRF": "build URLs from a fixed base and allow-list the host",
    "TEST_STUB_LEAK": "move test doubles / placeholder data to test code; load real values from configuration",
    "XSS_RAW_HTML": "output with the framework's escaping, or sanitize (allow-list) the HTML before rendering it raw",
    "XXE": "disable external entities / DTD processing in the XML parser",
    "ASYNC_PROMISE_EXECUTOR": "make the executor non-async; await inside an async function that returns the promise",
    "CMD_INJ": "use a fixed executable with an argument list (ArgumentList / args array); allowlist request values",
    "CODE_INJECTION": "never evaluate request data as code; map the input to a fixed set of functions",
    "COUNT_INSTEAD_OF_ANY": "use Any() instead of comparing Count() with 0",
    "DB_NO_PRIMARY_KEY": "add a PRIMARY KEY (inline, table constraint or ALTER TABLE ... ADD PRIMARY KEY)",
    "DB_RLS_MISSING": "ENABLE ROW LEVEL SECURITY on the table and CREATE POLICY filtering by tenant",
    "DEV_EXCEPTION_PAGE_UNGUARDED": "wrap it in if (env.IsDevelopment())",
    "INSECURE_COOKIE": "set Secure, HttpOnly and SameSite on the cookie",
    "INSECURE_DESERIALIZATION": "never let the payload name the types: safe serializer / no type info, or a strict type allowlist",
    "PROTOTYPE_POLLUTION": "drop __proto__ / constructor / prototype keys before merging, or merge into Object.create(null)",
    "SECURITY_BYPASS_TODO": "implement the pending check (or remove the marker if nothing is skipped)",
    "WEAK_CRYPTO": "use SHA-256+ / HMAC-SHA256 / AES-GCM; PBKDF2 / Argon2 / bcrypt for passwords",
}

_IMPERATIVE = frozenset("""
use add declare pass log remove replace validate check call set move split group avoid keep return store load reload
verify compare wrap escape encode sanitize restrict pin require enable disable configure read prefer handle rethrow
await limit bound cap extract rename make apply hash generate whitelist allowlist run mark delete drop define lock
guard sign put give ensure consider dispose close cache index parameterize bind filter fetch look query recompute
compute derive take treat create register specify never don't serve send turn strip trim normalize resolve reject
redirect hide mask redact upgrade update install rotate revoke clamp parse convert cast inject build download bind
grant list hoist batch implement name switch coerce fix allow map allow-list
""".split())
_ABBREV = {"e.g.", "i.e.", "etc.", "vs.", "cf."}
_BOUNDARY_RE = re.compile(r"(?<=\S)[.!?]\s+(?=[A-Z\[(`'\"])")
_OTHERWISE_RE = re.compile(r"(?:^|[,;]\s*)otherwise\s+", re.I)
_TAG_RE = re.compile(r"^\[[^\]]{1,20}\]\s*")  # "[PostgreSQL] ..." dialect prefix


@dataclass
class Group:
    rule: str
    severity: str
    lines: list[int]
    findings: list[dict] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.lines)


def clip(text: str, limit: int) -> str:
    """Collapse whitespace; shorten at a word boundary only (never inside an identifier)."""
    text = " ".join((text or "").split())
    if len(text) <= limit:
        return text
    cut = text.rfind(" ", 0, limit - 3)
    if cut <= 0:
        return text  # one huge token: keep it whole rather than cut an identifier
    return text[:cut].rstrip(" ,;:") + "..."


def _is_imperative(clause: str) -> bool:
    words = clause.strip().lstrip("(").split()
    if not words:
        return False
    w = words[0].strip(",.;:")
    return not (len(w) > 1 and w.isupper()) and w.lower() in _IMPERATIVE  # `ADD from a URL` is code, not a verb


def _sentences(text: str) -> list[str]:
    """Split at sentence ends, but not after e.g. / i.e. / `...` (keeps `Path.GetFileName` and `UPDATE ... WHERE`)."""
    text = _TAG_RE.sub("", " ".join((text or "").split()))
    out, start = [], 0
    for m in _BOUNDARY_RE.finditer(text):
        chunk = text[start:m.start() + 1]
        last = chunk.split()[-1].lstrip("([`'\"") if chunk.split() else ""
        if last.lower() in _ABBREV or last.endswith(".."):
            continue
        out.append(chunk.strip())
        start = m.end()
    if text[start:].strip():
        out.append(text[start:].strip())
    return out


def _sentence_case(text: str) -> str:
    """Lower-case the first letter of prose ("Use" -> "use"), never of an identifier ("ILogger", "ADD")."""
    text = text.strip().rstrip(".")
    if len(text) > 1 and text[0].isupper() and text[1].islower():
        return text[0].lower() + text[1:]
    return text


def derive_fix(reason: str) -> str:
    """The remediation part of a `reason`: its imperative sentence(s), else an imperative clause after `;` or
    `otherwise`; "" when the reason only describes the impact (then RULE_FIX should cover the rule)."""
    sents = _sentences(reason)
    picked = [s for s in sents if _is_imperative(s)]
    if picked:
        return _sentence_case(" ".join(picked))
    for s in reversed(sents):
        m = _OTHERWISE_RE.search(s)
        if m and _is_imperative(s[m.end():]):
            return _sentence_case(s[m.end():])
        for clause in s.split("; ")[1:]:
            if _is_imperative(clause):
                return _sentence_case(clause)
    return ""


def _first_sentence(reason: str) -> str:
    sents = _sentences(reason)
    return sents[0].split("; ")[0] if sents else ""


def _most_common(values: list[str]) -> str:
    vals = [v for v in values if v]
    return Counter(vals).most_common(1)[0][0] if vals else ""


def cause_of(group: Group) -> str:
    if group.rule in RULE_CAUSE:
        return RULE_CAUSE[group.rule]
    return _most_common([f.get("guard") or "" for f in group.findings]) \
        or _first_sentence(_most_common([f.get("reason") or "" for f in group.findings]))


def language_of(finding: dict) -> str:
    """Language pack of a finding (`language`, else the `module` prefix such as `csharp-security`)."""
    return finding.get("language") or (finding.get("module") or "").split("-")[0]


def fix_of(group: Group) -> str:
    own = _most_common([f.get("fix") or "" for f in group.findings])
    if own:
        return own
    lang = _most_common([language_of(f) for f in group.findings])
    if (group.rule, lang) in RULE_FIX_OVERRIDE:
        return RULE_FIX_OVERRIDE[(group.rule, lang)]
    return derive_fix(_most_common([f.get("reason") or "" for f in group.findings])) or RULE_FIX.get(group.rule, "")


def group_findings(findings: list[dict]) -> list[Group]:
    """Group by (rule, severity); most severe first, then largest, then first line."""
    groups: dict[tuple[str, str], Group] = {}
    for f in findings:
        g = groups.setdefault((f["rule"], f["severity"]), Group(f["rule"], f["severity"], []))
        g.findings.append(f)
        if f["line"] not in g.lines:
            g.lines.append(f["line"])
    for g in groups.values():
        g.lines.sort()
    return sorted(groups.values(), key=lambda g: (-SEVERITY_RANK[g.severity], -g.count, g.lines[0], g.rule))


def fmt_lines(lines: list[int], limit: int) -> str:
    shown = ", ".join(f"L{n}" for n in lines[:limit])
    return shown + (f" +{len(lines) - limit}" if len(lines) > limit else "")


def details_command(rel_path: str) -> str:
    p = f'"{rel_path}"' if any(c.isspace() for c in rel_path) else rel_path
    return f"vetgate {p} --focus all --format text"


def render(name: str, rel_path: str, blocking: list[dict], new_low: list[dict], *,
           blocking_severity: str = "medium", announce_pass: bool = False) -> tuple[str, list[dict]]:
    """Hook message and the non-blocking findings actually shown (only those count as seen).

    `blocking` is always rendered in full (grouped); `new_low` only as a one-line summary. Returns ("", []) when
    there is nothing worth saying: no blocking, no new lows and not `announce_pass` (the caller sets it when the file
    was just fixed or still has already-shown lows, so a bare PASS line confirms the gate state).
    """
    if not blocking and not new_low and not announce_pass:
        return "", []
    sev_counts = Counter(f["severity"] for f in blocking)
    if blocking:
        counts = f"{sev_counts['high']}H" + ("" if blocking_severity == "high" else f" {sev_counts['medium']}M")
        out = [f"vetgate {name}: FAIL {counts}. Resolve blocking issues now."]
    else:
        out = [f"vetgate {name}: PASS. No blocking fixes required."]

    bgroups = group_findings(blocking)
    for g in bgroups[:MAX_BLOCKING_GROUPS]:
        out.append(f"  {g.severity[0].upper()} {g.rule} x{g.count} @ {fmt_lines(g.lines, MAX_BLOCKING_LINES)}")
        cause, fix = clip(cause_of(g), CAUSE_CHARS), clip(fix_of(g), FIX_CHARS)
        if cause:
            out.append(f"    cause: {cause}")
        if fix:
            out.append(f"    fix: {fix}")
    if len(bgroups) > MAX_BLOCKING_GROUPS:
        out.append(f"  +{len(bgroups) - MAX_BLOCKING_GROUPS} more groups")

    shown: list[dict] = []
    lgroups = group_findings(new_low)
    if lgroups:
        parts = []
        for g in lgroups[:MAX_LOW_GROUPS]:
            prefix = "" if g.severity == "low" else f"{g.severity[0].upper()} "
            parts.append(f"{prefix}{g.rule} x{g.count} @ {fmt_lines(g.lines, MAX_LOW_LINES)}")
            shown.extend(g.findings)
        more = f"; +{len(lgroups) - MAX_LOW_GROUPS} more groups" if len(lgroups) > MAX_LOW_GROUPS else ""
        out.append(f"  low (new, non-blocking): {'; '.join(parts)}{more}")
    if blocking or lgroups:
        out.append(f"  details: {details_command(rel_path)}")
    return "\n".join(out), shown
