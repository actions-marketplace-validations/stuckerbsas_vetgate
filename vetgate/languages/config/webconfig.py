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


# (rule, regex, base severity, source, guard, reason). Production transforms raise "low" to "medium"; Debug / Dev skipped.
IIS_RULES = [
    ("WEBSERVER_DEBUG_ERRORS", re.compile(r"(?i)<customErrors\b[^>]*\bmode\s*=\s*[\"']Off[\"']"), "medium",
     '<customErrors mode="Off">', "detailed ASP.NET errors shown to every visitor",
     "Stack traces, paths and connection strings reach the browser. Use mode=\"RemoteOnly\" or \"On\"."),
    ("WEBSERVER_DEBUG_ERRORS", re.compile(r"(?i)<httpErrors\b[^>]*\berrorMode\s*=\s*[\"']Detailed[\"']"), "medium",
     '<httpErrors errorMode="Detailed">', "detailed IIS errors shown to remote clients",
     "Use errorMode=\"DetailedLocalOnly\" or \"Custom\"."),
    ("WEBSERVER_DEBUG_ERRORS", re.compile(r"(?i)<compilation\b[^>]*\bdebug\s*=\s*[\"']true[\"']"), "low",
     '<compilation debug="true">', "debug build settings in the deployed config",
     "debug=true disables timeouts and batch optimizations and leaks details. Set it to false in Release."),
    ("WEBSERVER_DEBUG_ERRORS", re.compile(r"(?i)<trace\b[^>]*\benabled\s*=\s*[\"']true[\"'](?![^>]*localOnly\s*=\s*[\"']true)"),
     "medium", '<trace enabled="true">', "ASP.NET trace.axd available to remote clients",
     "trace.axd shows requests, session and server variables. Disable it or set localOnly=\"true\"."),
    ("WEBSERVER_DIR_LISTING", re.compile(r"(?i)<directoryBrowse\b[^>]*\benabled\s*=\s*[\"']true[\"']"), "medium",
     '<directoryBrowse enabled="true">', "directory listing enabled",
     "Anyone can browse folders without a default document. Set enabled=\"false\"."),
    ("WEBSERVER_VALIDATION_DISABLED", re.compile(r"(?i)\b(?:validateRequest|enableEventValidation)\s*=\s*[\"']false[\"']"),
     "medium", "request / event validation off", "ASP.NET request validation disabled",
     "Request validation is a basic XSS filter; turning it off pushes all escaping onto the code."),
    ("WEBSERVER_VALIDATION_DISABLED", re.compile(r"(?i)\benableViewStateMac\s*=\s*[\"']false[\"']"), "high",
     'enableViewStateMac="false"', "ViewState is not signed",
     "An unsigned ViewState lets an attacker send a forged one and get code execution. Keep it true."),
    ("WEBSERVER_VALIDATION_DISABLED", re.compile(r"(?i)<requestFiltering\b[^>]*\ballowDoubleEscaping\s*=\s*[\"']true[\"']"),
     "medium", '<requestFiltering allowDoubleEscaping="true">', "double-escaped URLs accepted",
     "Double escaping is used to bypass path and extension filters. Keep it false."),
    ("WEBSERVER_HARDCODED_KEY", re.compile(r"(?i)<machineKey\b[^>]*\b(?:validationKey|decryptionKey)\s*=\s*[\"'](?!AutoGenerate)[^\"'$]{16,}"),
     "medium", "<machineKey> with literal keys", "ASP.NET signing / encryption keys committed in the config",
     "Anyone who sees the repository can forge ViewState and auth cookies (known RCE). Generate keys per server and "
     "keep them out of source control."),
    ("WEBSERVER_SESSION_IN_URL", re.compile(r"(?i)\bcookieless\s*=\s*[\"'](?:UseUri|true|AutoDetect|UseDeviceProfile)[\"']"),
     "medium", 'cookieless="UseUri"', "session / forms ticket carried in the URL",
     "The id leaks through logs, Referer and shared links and enables fixation. Use cookies (cookieless=\"UseCookies\")."),
    ("WEBSERVER_VERSION_DISCLOSURE", re.compile(r"(?i)<httpRuntime\b[^>]*\benableVersionHeader\s*=\s*[\"']true[\"']"),
     "low", 'enableVersionHeader="true"', "X-AspNet-Version header sent", "Set enableVersionHeader=\"false\"."),
]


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
        for rule, rx, base, source, guard, reason in IIS_RULES:
            if rx.search(line):
                f = make_finding(rule, i, severity=base if base != "low" or sev == "low" else "medium", source=source,
                                 guard=guard, sink="web server response / hosting config", reason=reason)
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
