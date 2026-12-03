"""Apache and nginx configuration audit (config pack, focus security). Line-based, no parser library.

Files: .htaccess, httpd.conf, apache2.conf, nginx.conf and any *.conf that looks like a virtual host / server block.
Rules (shared with the IIS checks in webconfig.py so one name covers every web server):
  WEBSERVER_DIR_LISTING        (medium) Apache `Options Indexes`, nginx `autoindex on`
  WEBSERVER_WEAK_TLS           (medium) SSLv2/SSLv3/TLS 1.0/1.1 enabled, or a cipher list with RC4 / DES / NULL / EXPORT / MD5
  WEBSERVER_TRACE_ENABLED      (medium) Apache `TraceEnable On`
  WEBSERVER_VERSION_DISCLOSURE (low)    `ServerTokens Full/OS/...`, `ServerSignature On`, nginx `server_tokens on`
  WEBSERVER_ROOT_OPEN          (high)   Apache `<Directory />` granted to everyone (the whole filesystem is servable)
  WEBSERVER_STATUS_EXPOSED     (medium) server-status / server-info / stub_status reachable by anyone
  WEBSERVER_OPEN_PROXY         (high)   Apache `ProxyRequests On` open to all, nginx `proxy_pass` built from request data
  WEBSERVER_PATH_TRAVERSAL     (medium) nginx `location /x { alias /dir/; }` (missing slash lets /x../ escape the directory)
  WEBSERVER_CORS_WILDCARD      (low)    `Access-Control-Allow-Origin *` (medium with credentials or a reflected Origin)
  WEBSERVER_DEBUG_ERRORS       (medium) php display_errors On set from .htaccess / vhost
"""
import re
from pathlib import Path

from ...core import make_finding

MODULE = "config-security"
NAME_RE = re.compile(r"(?i)^(?:\.htaccess|httpd(?:-[\w.-]+)?\.conf|apache2?\.conf|nginx\.conf|[\w.-]+\.conf)$")
SNIFF_RE = re.compile(r"(?im)^\s*(?:<VirtualHost\b|<Directory\b|<IfModule\b|ServerName\b|DocumentRoot\b|"
                      r"server\s*\{|location\s+[^{]*\{|listen\s+\d|proxy_pass\b|RewriteEngine\b|Options\b|"
                      r"AllowOverride\b|ServerTokens\b|SSLProtocol\b|ssl_protocols\b|server_tokens\b|autoindex\b)")
WEAK_PROTO_RE = re.compile(r"(?i)(?<![-!\w])(?:SSLv2|SSLv3|TLSv1(?:\.0)?|TLSv1\.1)(?![\w.])")
WEAK_CIPHER_RE = re.compile(r"(?i)(?<![-!\w])(?:RC4|3DES|DES|NULL|aNULL|eNULL|EXPORT|LOW|MD5|ADH)(?![\w])")


CREDS_RE = re.compile(r"(?i)allow-credentials\s+[\"']?true")


def _in_block(lines: list[tuple[int, str]], idx: int) -> bool:
    """True when line idx sits inside an Apache <Tag ...> ... </Tag> block (looks back at most 40 lines, one pass)."""
    depth = 0
    for j in range(idx - 1, max(idx - 40, -1), -1):
        t = lines[j][1]
        if t.startswith("</"):
            depth += 1
        elif t.startswith("<") and not t.startswith("<!"):
            if depth == 0:
                return True
            depth -= 1
    return False


def is_webserver_name(name: str) -> bool:
    return bool(NAME_RE.match(name.replace("_fixture", "")))


def looks_like_webserver(name: str, text: str) -> bool:
    bare = name.replace("_fixture", "").lower()
    if bare in {".htaccess", "nginx.conf", "apache2.conf", "httpd.conf"} or bare.startswith("httpd-"):
        return True
    return bool(SNIFF_RE.search(text[:20000]))


def _f(rule: str, line: int, severity: str, source: str, guard: str, sink: str, reason: str) -> dict:
    f = make_finding(rule, line, severity=severity, source=source, guard=guard, sink=sink, reason=reason)
    f["module"] = MODULE
    return f


def _logical_lines(text: str) -> list[tuple[int, str]]:
    out, buf, start = [], [], 0
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not buf:
            if not line or line.startswith("#"):
                continue
            start = i
        cont = line.endswith("\\")
        buf.append(line[:-1].strip() if cont else line)
        if not cont:
            out.append((start, " ".join(buf)))
            buf = []
    if buf:
        out.append((start, " ".join(buf)))
    return out


def _block_end(lines: list[tuple[int, str]], idx: int, close: str) -> int:
    for j in range(idx + 1, min(len(lines), idx + 500)):  # a block longer than 500 lines is not a status / root rule
        if lines[j][1].lower().startswith(close):
            return j
    return len(lines) - 1


def _nginx_block_end(lines: list[tuple[int, str]], idx: int) -> int:
    depth = 0
    for j in range(idx, min(len(lines), idx + 500)):
        depth += lines[j][1].count("{") - lines[j][1].count("}")
        if depth <= 0:
            return j
    return len(lines) - 1


def _open_to_all(block: list[str]) -> bool:
    joined = "\n".join(block).lower()
    restricted = re.search(r"require\s+(?:ip|host|user|valid-user|local|all\s+denied)|allow\s+from\s+(?!all\b)|"
                           r"deny\s+from\s+all|auth(?:type|name|userfile)|\ballow\s+\d|\ballow\s+[0-9a-f:./]+;|\bdeny\s+all\b",
                           joined)
    return not restricted


def analyze(name: str, text: str) -> list[dict]:
    lines = _logical_lines(text)
    out = []
    creds = any(CREDS_RE.search(x[1]) for x in lines)  # computed once: Allow-Credentials anywhere in the file
    for idx, (n, ln) in enumerate(lines):
        low = ln.lower()
        # ---------------------------------------------------------------- Apache
        m = re.match(r"(?i)options\s+(?P<v>.+)$", ln)
        if m and re.search(r"(?i)(?<![-\w])\+?indexes\b", m.group("v")) and not re.search(r"(?i)-indexes", m.group("v")):
            out.append(_f("WEBSERVER_DIR_LISTING", n, "medium", f"Options {m.group('v')[:60]}",
                          "directory listing enabled", "files in the web root",
                          "Anyone can browse a folder with no index file and download backups, configs and source. "
                          "Use `Options -Indexes`."))
        if re.match(r"(?i)traceenable\s+on\b", ln):
            out.append(_f("WEBSERVER_TRACE_ENABLED", n, "medium", "TraceEnable On", "HTTP TRACE method answers",
                          "cross-site tracing (cookie / header leak)",
                          "TRACE echoes the request, including headers the browser hides from scripts. Use `TraceEnable Off`."))
        m = re.match(r"(?i)servertokens\s+(?P<v>\w+)", ln)
        if m and m.group("v").lower() not in {"prod", "productonly"}:
            out.append(_f("WEBSERVER_VERSION_DISCLOSURE", n, "low", f"ServerTokens {m.group('v')}",
                          "server version and modules sent in every response", "attacker reconnaissance",
                          "Exact versions tell an attacker which CVEs to try. Use `ServerTokens Prod`."))
        if re.match(r"(?i)serversignature\s+(?:on|email)\b", ln):
            out.append(_f("WEBSERVER_VERSION_DISCLOSURE", n, "low", "ServerSignature On",
                          "version footer on error pages", "attacker reconnaissance", "Use `ServerSignature Off`."))
        if re.match(r"(?i)<directory\s+[\"']?/[\"']?\s*>", ln):
            end = _block_end(lines, idx, "</directory")
            block = [x[1] for x in lines[idx + 1:end]]
            if re.search(r"(?i)require\s+all\s+granted|allow\s+from\s+all", "\n".join(block)) and \
                    not re.search(r"(?i)require\s+all\s+denied|deny\s+from\s+all", "\n".join(block)):
                out.append(_f("WEBSERVER_ROOT_OPEN", n, "high", "<Directory /> granted to everyone",
                              "the filesystem root is not denied by default", "every file readable by the server user",
                              "A symlink or alias anywhere can then expose /etc, keys and other sites. Deny the root "
                              "(`Require all denied`) and grant only the document roots."))
        if re.match(r"(?i)<(?:location|locationmatch)\s+[\"']?~?\s*[\"']?/?(?:server-status|server-info)", ln) or \
                (re.match(r"(?i)sethandler\s+server-(?:status|info)\b", ln) and not _in_block(lines, idx)):
            end = _block_end(lines, idx, "</location") if ln.startswith("<") else idx
            block = [x[1] for x in lines[idx:end + 1]]
            if _open_to_all(block) or re.search(r"(?i)require\s+all\s+granted|allow\s+from\s+all", "\n".join(block)):
                out.append(_f("WEBSERVER_STATUS_EXPOSED", n, "medium", "server-status / server-info",
                              "status page without an IP restriction", "internal URLs, client IPs and request details",
                              "The page lists live requests and configuration. Restrict it (`Require ip 127.0.0.1`)."))
        if re.match(r"(?i)proxyrequests\s+on\b", ln):
            out.append(_f("WEBSERVER_OPEN_PROXY", n, "high", "ProxyRequests On", "forward proxy enabled",
                          "the server as a relay for anyone",
                          "An open forward proxy is used to attack third parties and reach internal hosts. Keep "
                          "`ProxyRequests Off` (a reverse proxy does not need it) or restrict it with `Require ip`."))
        m = re.match(r"(?i)sslprotocol\s+(?P<v>.+)$", ln)
        if m:
            v = m.group("v")
            enabled = re.sub(r"(?i)[-!]\s*(?:SSLv2|SSLv3|TLSv1(?:\.0|\.1)?)(?![\w.])", "", v)
            all_open = re.search(r"(?i)(?<![-!\w])all\b", v) and not (re.search(r"(?i)-TLSv1(?![\w.])", v) and
                                                                      re.search(r"(?i)-TLSv1\.1", v))
            if WEAK_PROTO_RE.search(enabled) or all_open:
                out.append(_f("WEBSERVER_WEAK_TLS", n, "medium", f"SSLProtocol {v[:60]}",
                              "obsolete SSL / TLS versions enabled", "encrypted traffic",
                              "SSLv3, TLS 1.0 and 1.1 are broken or deprecated (POODLE, BEAST). Use `SSLProtocol -all +TLSv1.2 +TLSv1.3`."))
        m = re.match(r"(?i)sslciphersuite\s+(?P<v>.+)$", ln)
        if m and WEAK_CIPHER_RE.search(re.sub(r"(?i)[!-]\s*[\w+]+", "", m.group("v"))):
            out.append(_f("WEBSERVER_WEAK_TLS", n, "medium", "SSLCipherSuite with a weak cipher",
                          "RC4 / DES / NULL / EXPORT / MD5 ciphers allowed", "encrypted traffic",
                          "Weak ciphers can be broken or negotiated down. Use the Mozilla intermediate list."))
        m = re.match(r"(?i)header\s+(?:always\s+)?(?:set|add|merge)\s+access-control-allow-origin\s+[\"']?(?P<v>\*)", ln)
        if m:
            out.append(_f("WEBSERVER_CORS_WILDCARD", n, "medium" if creds else "low", "Access-Control-Allow-Origin: *",
                          "any website may read the responses", "cross-origin reads",
                          "Fine for fully public data. Never combine with credentials; list the allowed origins instead."))
        m = re.match(r"(?i)php_(?:admin_)?flag\s+display_errors\s+(?:on|1|true)\b", ln) or \
            re.match(r"(?i)php_(?:admin_)?value\s+display_errors\s+(?:on|1|true|stdout)\b", ln)
        if m:
            out.append(_f("WEBSERVER_DEBUG_ERRORS", n, "medium", "php display_errors On",
                          "PHP errors printed to the visitor", "paths, queries and secrets in error text",
                          "Log errors to a file and keep `display_errors Off` in production."))
        # ----------------------------------------------------------------- nginx
        if re.match(r"autoindex\s+on\s*;", low):
            out.append(_f("WEBSERVER_DIR_LISTING", n, "medium", "autoindex on", "directory listing enabled",
                          "files in the web root",
                          "Anyone can browse folders and download backups and sources. Remove it or use `autoindex off;`."))
        if re.match(r"server_tokens\s+(?:on|build)\s*;", low):
            out.append(_f("WEBSERVER_VERSION_DISCLOSURE", n, "low", "server_tokens on",
                          "nginx version sent in every response", "attacker reconnaissance", "Use `server_tokens off;`."))
        m = re.match(r"(?i)ssl_protocols\s+(?P<v>[^;]+);", ln)
        if m and WEAK_PROTO_RE.search(m.group("v")):
            out.append(_f("WEBSERVER_WEAK_TLS", n, "medium", f"ssl_protocols {m.group('v')[:60]}",
                          "obsolete SSL / TLS versions enabled", "encrypted traffic",
                          "Use `ssl_protocols TLSv1.2 TLSv1.3;`."))
        m = re.match(r"(?i)ssl_ciphers\s+[\"']?(?P<v>[^;\"']+)", ln)
        if m and WEAK_CIPHER_RE.search(re.sub(r"[!-]\s*[\w+]+", "", m.group("v"))):
            out.append(_f("WEBSERVER_WEAK_TLS", n, "medium", "ssl_ciphers with a weak cipher",
                          "RC4 / DES / NULL / EXPORT / MD5 ciphers allowed", "encrypted traffic",
                          "Use the Mozilla intermediate list."))
        if re.match(r"(?i)stub_status\b", ln):
            blk = _enclosing_nginx_block(lines, idx)
            if _open_to_all(blk):
                out.append(_f("WEBSERVER_STATUS_EXPOSED", n, "medium", "stub_status", "status page without allow / deny",
                              "connection counts and traffic details",
                              "Restrict it with `allow 127.0.0.1; deny all;`."))
        m = re.match(r"(?i)location\s+(?:(?:=|\^~)\s+)?(?P<p>/[^\s{~*]*)\s*\{", ln)
        if m and not m.group("p").endswith("/") and ln.endswith("{"):
            end = _nginx_block_end(lines, idx)
            for k in range(idx + 1, end):
                a = re.match(r"(?i)alias\s+(?P<d>[^;]+);", lines[k][1])
                if a and a.group("d").strip().endswith("/") and not a.group("d").strip().startswith("$"):
                    out.append(_f("WEBSERVER_PATH_TRAVERSAL", lines[k][0], "medium",
                                  f"location {m.group('p')} + alias {a.group('d').strip()[:40]}",
                                  "location without a trailing slash and an alias with one",
                                  "files outside the aliased directory",
                                  "`/files../secret` resolves one level above the alias. End the location with `/` "
                                  "(`location /files/ {`) or drop the slash from the alias."))
                    break
        m = re.match(r"(?i)proxy_pass\s+(?P<u>[^;]+);", ln)
        if m and re.search(r"(?i)https?://\$(?:arg_\w+|http_\w+|host|request_uri|uri)\b|^\$(?:arg_\w+|http_\w+)", m.group("u").strip()):
            out.append(_f("WEBSERVER_OPEN_PROXY", n, "high", f"proxy_pass {m.group('u').strip()[:50]}",
                          "upstream chosen from request data", "any host reachable from the server (SSRF)",
                          "A client can point nginx at internal services or other sites. Use a fixed upstream or a map of "
                          "allowed names."))
        m = re.match(r"(?i)add_header\s+access-control-allow-origin\s+[\"']?(?P<v>[^\s;\"']+)", ln)
        if m and m.group("v") in {"*", "$http_origin"}:
            reflected = m.group("v") == "$http_origin"
            if reflected or creds or m.group("v") == "*":
                out.append(_f("WEBSERVER_CORS_WILDCARD", n, "medium" if (reflected or creds) else "low",
                              f"Access-Control-Allow-Origin {m.group('v')}", "any website may read the responses",
                              "cross-origin reads",
                              "A reflected Origin is the same as `*` and works with credentials. List allowed origins in a `map`."))
    return out


def _enclosing_nginx_block(lines: list[tuple[int, str]], idx: int) -> list[str]:
    depth, start = 0, idx
    for j in range(idx, -1, -1):
        depth += lines[j][1].count("}") - lines[j][1].count("{")
        if depth < 0:
            start = j
            break
    return [x[1] for x in lines[start:_nginx_block_end(lines, start) + 1]]
