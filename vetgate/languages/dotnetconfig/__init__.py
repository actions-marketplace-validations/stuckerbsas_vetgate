""".NET configuration files pack: committed secrets in appsettings*.json and web.config / app.config.

Line-based (config files are flat key/value data); every finding points at the exact line.
"""
import re
from pathlib import Path

from ...core import make_finding
from ..csharp.common import is_test_file  # noqa: F401  (same test-folder conventions as the C# projects)

NAME = "dotnetconfig"
EXTENSIONS = {".json", ".config"}
FOCUSES = {"security": "dotnetconfig-security"}

ACCEPT_RE = re.compile(r"(?i)^(?:appsettings(?:\.[\w-]+)*\.json|(?:web|app)(?:\.[\w-]+)*\.config|[\w.-]+\.exe\.config)$")
JSON_PAIR_RE = re.compile(r'"(?P<key>[^"\\]+)"\s*:\s*"(?P<val>(?:[^"\\]|\\.)*)"')
XML_ATTR_RE = re.compile(r'(?i)\b(?P<key>connectionString|value|password|secret)\s*=\s*"(?P<val>[^"]*)"')
XML_ADD_KEY_RE = re.compile(r'(?i)<add\s+[^>]*\bkey\s*=\s*"(?P<key>[^"]+)"[^>]*\bvalue\s*=\s*"(?P<val>[^"]*)"')
SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|api_?key|access_?key|private_?key|signing_?key|jwt_?key|client_?secret|"
    r"access_?token|auth_?token|webhook_?secret|encryption_?key|sas_?token|^token$)")
CONN_PASSWORD_RE = re.compile(r"(?i)(?:^|;)\s*(?:password|pwd)\s*=\s*(?P<pw>[^;]*)")
ACCOUNT_KEY_RE = re.compile(r"(?i)(?:AccountKey|SharedAccessKey)\s*=\s*(?P<k>[A-Za-z0-9+/=]{20,})")
PROVIDER_PATTERNS = [
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("GitHub token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36}")),
    ("OpenAI/Anthropic-style key", re.compile(r"sk-(?:ant-)?[0-9A-Za-z\-_]{20,}")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("Stripe secret key", re.compile(r"sk_live_[0-9A-Za-z]{16,}")),
    ("PEM private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:|\s+|<[^>]*>|\$\{[^}]*\}|#\{[^}]*\}#?|\{\{[^}]*\}\}|__\w+__|%\w+%|@Microsoft\.KeyVault\(.*|"
    r"changeme|change_me|your[-_ ].*|xxx+|\*+|replace.*|todo|tbd|none|null|secret|password|example.*|"
    r"placeholder|dummy|sample|set[-_ ]?(?:in|via|by).*|from[-_ ].*|see .*|required|missing|empty|field|parameter)$")
LOCAL_DEV_FILE_RE = re.compile(r"(?i)\.(?:development|dev|local|test|testing|docker|ci)\.")
LOCAL_DEV_CONN_RE = re.compile(r"(?i)(?:server|host|data source)\s*=\s*(?:localhost|127\.0\.0\.1|\(localdb\)|\.|db|postgres|sqlserver|mssql)\b")


def accepts(path: Path) -> bool:
    return bool(ACCEPT_RE.match(path.name)) or "_fixture" in path.name


def _is_placeholder(value: str) -> bool:
    v = value.strip().strip("'")
    return bool(PLACEHOLDER_RE.match(v)) or len(set(v)) <= 2


def _finding(line: int, kind: str, key: str, severity: str, where: str) -> dict:
    f = make_finding(
        "HARDCODED_SECRET", line, severity=severity,
        source=f"{where} '{key}' ({kind}, value redacted)",
        guard="credential committed in a configuration file instead of a secret store / environment",
        sink="repository history, build artifacts and deployed config",
        reason=("Anyone with repository or artifact access gets this credential, and it stays in git history even "
                "after removal. Use user-secrets / environment variables / Key Vault and rotate the exposed value."),
    )
    f["module"] = "dotnetconfig-security"
    return f


def _check_value(key: str, value: str) -> str | None:
    """Return the secret kind if this key/value pair holds a real-looking credential."""
    for kind, pat in PROVIDER_PATTERNS:
        if pat.search(value):
            return kind
    m = CONN_PASSWORD_RE.search(value)
    if m and not _is_placeholder(m.group("pw")):
        return "connection-string password"
    m = ACCOUNT_KEY_RE.search(value)
    if m:
        return "storage/service-bus account key"
    if SENSITIVE_KEY_RE.search(key) and not _is_placeholder(value) and len(value.strip()) >= 8 \
            and not re.match(r"(?i)^https?://", value.strip()):
        return "sensitive key"
    return None


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    if "security" not in focuses:
        return [], False
    text = source.decode("utf-8", errors="ignore")
    is_json = path.suffix.lower() == ".json"
    dev_file = bool(LOCAL_DEV_FILE_RE.search(path.name))
    findings = []
    for i, line in enumerate(text.splitlines(), start=1):
        pairs = []
        if is_json:
            pairs = [(m.group("key"), m.group("val")) for m in JSON_PAIR_RE.finditer(line)]
        else:
            pairs = [(m.group("key"), m.group("val")) for m in XML_ADD_KEY_RE.finditer(line)]
            pairs += [(m.group("key"), m.group("val")) for m in XML_ATTR_RE.finditer(line)
                      if m.group("key").lower() != "value"]
        for key, val in pairs:
            kind = _check_value(key, val)
            if not kind:
                continue
            # Local/dev databases with throwaway passwords in *.Development.json are common and low-risk.
            low = dev_file or (kind == "connection-string password" and LOCAL_DEV_CONN_RE.search(val))
            findings.append(_finding(i, kind, key, "low" if low else "high",
                                     "JSON setting" if is_json else "config attribute"))
            break
    return findings, False
