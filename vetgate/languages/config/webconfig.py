"""web.config hardening: cookie flags (INSECURE_COOKIE) and permissive framing headers (SECURITY_HEADER_DISABLED).

Line-based. `requireSSL="false"` / `httpOnlyCookies="false"` are low in the base web.config (local development
usually runs over HTTP) and medium in Release / Production / Staging transforms. Debug / Dev transforms are skipped."""
import re

from ...core import make_finding

MODULE = "config-security"
WEB_CONFIG_RE = re.compile(r"(?i)^web(?:\.[\w-]+)*\.config$")
DEV_TRANSFORM_RE = re.compile(r"(?i)\.(?:debug|dev|development|local|test)\b")
PROD_TRANSFORM_RE = re.compile(r"(?i)\.(?:release|prod|production|staging|live)\b")
COOKIE_FLAG_RE = re.compile(
    r"(?i)<(?P<tag>httpCookies|forms)\b[^>]*?\b(?P<attr>requireSSL|httpOnlyCookies)\s*=\s*[\"']false[\"']")
FRAME_HEADER_RE = re.compile(
    r"(?i)<add\s+name\s*=\s*[\"']X-Frame-Options[\"']\s+value\s*=\s*[\"'](?:ALLOWALL|ALLOW-FROM\s+\*)[\"']")


def bare_name(name: str) -> str:
    return name.replace("_fixture", "").replace("_test", "")


def is_web_config(name: str) -> bool:
    return bool(WEB_CONFIG_RE.match(bare_name(name)))


def analyze(name: str, text: str) -> list[dict]:
    bare = bare_name(name)
    if DEV_TRANSFORM_RE.search(bare):
        return []
    sev = "medium" if PROD_TRANSFORM_RE.search(bare) else "low"
    out = []
    for i, line in enumerate(text.splitlines(), start=1):
        if len(line) > 3000 or line.lstrip().startswith("<!--"):
            continue
        m = COOKIE_FLAG_RE.search(line)
        if m:
            attr = m.group("attr")
            secure = attr.lower() == "requiressl"
            f = make_finding(
                "INSECURE_COOKIE", i, severity=sev,
                source=f'<{m.group("tag")} {attr}="false">',
                guard=("cookie sent over plain HTTP" if secure else "cookies readable from JavaScript"),
                sink="browser cookie",
                reason=("requireSSL=false lets the session / forms-auth cookie leak over HTTP to network attackers; "
                        "set requireSSL=\"true\" (or transform it in the Release config)." if secure else
                        "httpOnlyCookies=false lets any XSS read the session cookie; set httpOnlyCookies=\"true\"."))
            f["module"] = MODULE
            out.append(f)
        if FRAME_HEADER_RE.search(line):
            f = make_finding(
                "SECURITY_HEADER_DISABLED", i, severity="low",
                source="X-Frame-Options: ALLOWALL",
                guard="framing allowed from any origin (ALLOWALL is not a valid value, browsers ignore it)",
                sink="HTTP response",
                reason="The site can be framed by any page. If embedding is intended, list the origins in a CSP "
                       "frame-ancestors directive instead.")
            f["module"] = MODULE
            out.append(f)
    return out
