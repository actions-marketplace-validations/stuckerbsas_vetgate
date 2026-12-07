"""Best-effort secret redaction, applied to everything stored or printed. Not a guarantee: obvious tokens, keys, passwords, connection strings."""
from __future__ import annotations

import math
import re

R = "[REDACTED]"
_KEYS = r"(?:password|passwd|pwd|passphrase|secret|token|apikey|api_key|api-key|access_key|accesskey|private_key|client_secret|connectionstring|sas|signature|authorization)"
_RULES = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)"), R),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), R),
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_\-]{16,}"), R),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{20,}"), R),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b|\bAIza[0-9A-Za-z_\-]{30,}|\bxox[abprs]-[A-Za-z0-9-]{10,}"), R),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=\-]{16,}"), r"\1 " + R),
    (re.compile(r"(?i)(AccountKey|SharedAccessKey|SharedAccessSignature)\s*=\s*[^;\s\"']+"), r"\1=" + R),
    # key = value  (also JSON "password": "x", env FOO_TOKEN=x)
    (re.compile(r"(?i)(\b[\w.\-]{0,40}" + _KEYS + r"[\w.\-]{0,40}[\"']?\s*[:=]\s*[\"']?)(?!\[REDACTED\])[^\s\"';,&)}\]]{4,}"), r"\1" + R),
    # flags: --password x, -Password 'x'
    (re.compile(r"(?i)((?:^|\s)--?(?:password|pwd|token|secret|api-?key|passphrase)[ =]+[\"']?)(?!\[REDACTED\])[^\s\"']{3,}"), r"\1" + R),
    # url credentials
    (re.compile(r"(?i)(\b[a-z][a-z0-9+.\-]{0,20}://[^\s/:@]+:)[^\s/@]+@"), r"\1" + R + "@"),
]
# ---- personal / network identifiers (placeholders are lowercase so they never look like secrets)
_EMAIL = re.compile(r"(?<![\w/])[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){0,7}\.[A-Za-z]{2,24}(?![\w])")
_IPV4 = re.compile(r"(?<![\w.])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\w]|\.\d)")
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]{3,45}(?![\w:])")
_HOST = re.compile(r"(?i)\b(?:[a-z0-9][a-z0-9\-]{0,62}\.){1,8}(?:local|internal|corp|lan|intranet|home|localdomain|private|ad|intra)\b")
_PHONE = re.compile(r"(?<![\w.])(?:\+\d{1,3}[ .\-]?)?(?:\(\d{2,4}\)[ .\-]?|\d{2,4}[ .\-])\d{3,4}[ .\-]\d{3,4}(?![\w])|(?<![\w.])\+\d{8,14}(?![\w])")
_USERPATH = re.compile(r"(?i)((?:[A-Za-z]:[\\/]+Users|/Users|/home)[\\/]+)(?!(?:Public|Default|All Users|Shared|<user>)(?:[\\/]|$))([^\\/\s\"'<>|:*?]+)")


def _ip6(m: re.Match) -> str:
    t = m.group(0)
    if t.count(":") < 2 or not re.fullmatch(r"[0-9A-Fa-f:]+", t):
        return t
    groups = [g for g in t.split(":") if g]
    if "::" in t or len(groups) >= 4 and any(re.search(r"[A-Fa-f]", g) for g in groups) or len(groups) >= 6:
        return "<ip>"
    return t                                         # 12:30:45 style times stay


def _pii(s: str) -> str:
    s = _USERPATH.sub(r"\1<user>", s)
    s = _EMAIL.sub("<email>", s)
    s = _HOST.sub("<host>", s)
    s = _IPV4.sub("<ip>", s)
    s = _IPV6.sub(_ip6, s)
    return _PHONE.sub("<phone>", s)


_LONG = re.compile(r"(?<![\w/.\-])[A-Za-z0-9+/_\-]{32,}={0,2}(?![\w/\-])")


def _entropy(s: str) -> float:
    n = len(s)
    return -sum((s.count(c) / n) * math.log2(s.count(c) / n) for c in set(s))


def _wordish(t: str) -> bool:
    segs = [x for x in re.split(r"[-_/]", t) if x]
    return len(segs) >= 3 and sum(1 for x in segs if x.isalpha() or x.isdigit()) / len(segs) >= 0.6


def _long(m: re.Match) -> str:
    t = m.group(0)
    if _wordish(t) or re.match(r"\.[A-Za-z]{1,5}\b", m.string[m.end():m.end() + 6]):
        return t                                    # file names such as my-long-feature-name-20261105.md
    if re.fullmatch(r"[0-9a-fA-F]+", t) or "/" in t.strip("/") and t.count("/") > 2:
        return t                                    # git hashes, paths
    if not (re.search(r"[A-Za-z]", t) and re.search(r"\d", t)):
        return t                                    # plain words / identifiers
    return R if _entropy(t) >= 4.0 else t


MAX_CHARS = 10000          # hard cap on what one redact() call scans (bounds worst-case regex time); callers clip fields earlier


def cut(s: str, n: int = 8000) -> str:
    """Bound the text handed to redact() (regex time) WITHOUT splitting a token: cut back to the last whitespace anywhere before n;
    a run with no whitespace at all becomes a placeholder rather than a partial (unredactable) prefix."""
    if len(s) <= n:
        return s
    s = s[:n]
    i = max(s.rfind(" "), s.rfind(chr(10)), s.rfind(chr(9)))
    return s[:i] if i > 0 else "[long-token]"


def redact(s: str) -> str:
    if not s:
        return s
    s = cut(s, MAX_CHARS)
    for rx, rep in _RULES:
        s = rx.sub(rep, s)
    return _pii(_LONG.sub(_long, s))
