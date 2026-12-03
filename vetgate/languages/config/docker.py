"""Dockerfile and docker-compose misconfigurations (config pack, focus security). Line-based, no YAML library.

Dockerfile:
  DOCKER_RUNS_AS_ROOT    (medium) final stage has no USER, or the last USER is root / 0
  DOCKER_CURL_PIPE_SH    (medium) RUN downloads a script and pipes it into a shell
  DOCKER_ADD_REMOTE_URL  (low)    ADD from an http(s) URL without --checksum
  DOCKER_IMAGE_LATEST    (low)    FROM without a tag / digest, or :latest
docker-compose:
  DOCKER_PRIVILEGED      (medium) privileged: true
  DOCKER_DB_PORT_EXPOSED (medium) a database / cache port published on all interfaces ("5432:5432")
  DOCKER_IMAGE_LATEST    (low)    image: without a tag or :latest (services with build: are skipped)
Secrets in ENV / ARG / environment: are CONFIG_HARDCODED_SECRET (see __init__.py).
"""
import re

from ...core import make_finding

DB_PORTS = {
    "5432": "PostgreSQL", "1433": "SQL Server", "3306": "MySQL/MariaDB", "33060": "MySQL X", "27017": "MongoDB",
    "27018": "MongoDB", "6379": "Redis", "9200": "Elasticsearch", "9300": "Elasticsearch", "5984": "CouchDB",
    "11211": "Memcached", "1521": "Oracle", "26257": "CockroachDB", "9042": "Cassandra", "8086": "InfluxDB",
    "7687": "Neo4j", "8529": "ArangoDB",
}
FROM_RE = re.compile(r"(?i)^FROM\s+(?:--\S+\s+)*(?P<image>\S+)(?:\s+AS\s+(?P<alias>\S+))?")
USER_RE = re.compile(r"(?i)^USER\s+(?P<user>\S+)")
RUN_RE = re.compile(r"(?i)^RUN\s")
ADD_RE = re.compile(r"(?i)^ADD\s+(?P<flags>(?:--\S+\s+)*)(?P<src>\S+)")
PIPE_SH_RE = re.compile(r"(?i)\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:-\S+\s+)*(?:/usr)?(?:/bin/)?"
                        r"(?:sh|bash|zsh|ash|dash|ksh)\b|\b(?:sh|bash)\s+-c\s+[\"']?\$\((?:curl|wget)\b|"
                        r"\b(?:sh|bash)\s+<\(\s*(?:curl|wget)\b")
ROOT_USERS = {"root", "0", "root:root", "0:0", "root:0", "0:root"}
NONROOT_IMAGE_RE = re.compile(r"(?i)nonroot|rootless")
# The container starts as root on purpose and its entrypoint steps down to a service user: `gosu app /app/Api`.
DROP_TOOL_RE = re.compile(r"(?i)\b(?:gosu|su-exec|setpriv|chpst|runuser)\b")
# Official images whose entrypoint drops to the service user before starting the server (no USER line needed).
DROPPING_OFFICIAL_IMAGES = {"mysql", "mariadb", "postgres", "redis", "mongo", "memcached", "rabbitmq", "cassandra",
                            "couchdb", "elasticsearch", "influxdb", "neo4j"}


def _is_dropping_official(image: str) -> bool:
    ref = image.split("@")[0]
    name = ref.rsplit("/", 1)[-1].split(":")[0].lower()
    official = "/" not in ref or ref.startswith(("docker.io/library/", "library/"))
    return official and name in DROPPING_OFFICIAL_IMAGES


def _f(rule: str, line: int, severity: str, source: str, guard: str, sink: str, reason: str) -> dict:
    f = make_finding(rule, line, severity=severity, source=source, guard=guard, sink=sink, reason=reason)
    f["module"] = "config-security"
    return f


def _instructions(text: str) -> list[tuple[int, str]]:
    """Logical Dockerfile instructions (continuations joined, comments dropped) with their first line."""
    out, buf, start = [], [], 0
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if buf and line.startswith("#"):
            continue
        if not buf:
            start = i
        cont = line.endswith("\\")
        buf.append(line[:-1] if cont else line)
        if not cont:
            out.append((start, " ".join(buf)))
            buf = []
    if buf:
        out.append((start, " ".join(buf)))
    return out


def _untagged(image: str) -> bool:
    if "@" in image:
        return False
    last = image.rsplit("/", 1)[-1]
    return ":" not in last or last.endswith(":latest")


def analyze_dockerfile(text: str) -> list[dict]:
    out = []
    aliases: dict[str, tuple] = {}  # stage alias -> (effective user, its line, steps down) at the end of that stage
    stage_from, stage_image, user, user_line, drops = 0, "", None, 0, False
    stages = 0
    for line, ins in _instructions(text):
        m = FROM_RE.match(ins)
        if m:
            if stages and stage_alias:
                aliases[stage_alias.lower()] = (user, user_line, drops)
            stages += 1
            image = m.group("image")
            stage_alias = m.group("alias")
            stage_from, stage_image = line, image
            user, user_line, drops = aliases.get(image.lower(), (None, 0, False))
            if image.lower() != "scratch" and image.lower() not in aliases and "$" not in image and _untagged(image):
                out.append(_f("DOCKER_IMAGE_LATEST", line, "low", f"FROM {image}",
                              "base image not pinned to a version tag or digest",
                              "reproducible builds / supply chain",
                              "An unpinned base image changes under you (new CVEs, breaking changes, a hijacked tag). "
                              "Pin a version tag, ideally with an @sha256 digest, and update it on purpose."))
            continue
        if not stages:
            continue
        if DROP_TOOL_RE.search(ins):
            drops = True
        m = USER_RE.match(ins)
        if m:
            user, user_line = m.group("user").strip("\"'"), line
            continue
        if RUN_RE.match(ins) and PIPE_SH_RE.search(ins):
            out.append(_f("DOCKER_CURL_PIPE_SH", line, "medium", "RUN downloads a script and pipes it into a shell",
                          "no checksum / signature check of the downloaded script",
                          "image build (runs with build privileges)",
                          "Whoever controls that URL, DNS or a proxy runs arbitrary code in your image. Download to a "
                          "file, verify a pinned checksum or signature, then run it, or use the distro package."))
            continue
        m = ADD_RE.match(ins)
        if m and re.match(r"(?i)^https?://", m.group("src")) and "--checksum" not in m.group("flags"):
            url = re.sub(r"(?i)^(https?://)[^/@]*@", r"\1", m.group("src")).split("?")[0].split("#")[0]
            out.append(_f("DOCKER_ADD_REMOTE_URL", line, "low", f"ADD {url[:80]}",
                          "remote file added without --checksum", "image contents",
                          "ADD from a URL is not verified and not cached predictably. Use ADD --checksum=sha256:... "
                          "or RUN curl with a checksum check."))
    if not stages:
        return out
    if drops:
        return out  # root only until the entrypoint steps down (gosu / su-exec / setpriv): the service does not run as root
    if user is None:
        if (not NONROOT_IMAGE_RE.search(stage_image) and stage_image.lower() != "scratch"
                and not _is_dropping_official(stage_image)):
            out.append(_f("DOCKER_RUNS_AS_ROOT", stage_from, "medium", f"final stage FROM {stage_image} has no USER",
                          "container process runs as root (uid 0)", "container runtime / host kernel",
                          "A bug or RCE in the app gives root inside the container, which makes escapes and writes to "
                          "mounted volumes far worse. Add a non-root user (e.g. `USER app` or `USER 10001`) after the "
                          "install steps."))
    elif user.lower() in ROOT_USERS:
        out.append(_f("DOCKER_RUNS_AS_ROOT", user_line, "medium", f"USER {user} in the final stage",
                      "container process runs as root (uid 0)", "container runtime / host kernel",
                      "Switch back to a non-root user after the steps that need root (`USER app`)."))
    return out


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _port_findings(item: str, line: int) -> list[dict]:
    v = item.strip().strip("\"'").split("/")[0]
    if not v or "$" in v:
        return []
    parts = v.rsplit(":", 2) if not v.startswith("[") else re.findall(r"\[[^\]]*\]|[^:]+", v)
    if len(parts) == 2:
        ip, container = "", parts[1]
    elif len(parts) == 3:
        ip, container = parts[0], parts[2]
    else:
        return []
    container = container.split("-")[0]
    if container not in DB_PORTS or ip not in {"", "0.0.0.0", "::", "[::]"}:
        return []
    return [_f("DOCKER_DB_PORT_EXPOSED", line, "medium", f"ports \"{v}\" ({DB_PORTS[container]})",
               "database port published on all host interfaces (no 127.0.0.1: prefix)",
               "the host's network (LAN, VPN, or the internet on a cloud VM)",
               "Docker publishes ports past host firewalls such as ufw, so the database is reachable by anyone who "
               "can reach the host. Bind to localhost (`127.0.0.1:5432:5432`) or drop `ports:` and use the compose "
               "network.")]


def analyze_compose(text: str) -> list[dict]:
    out = []
    lines = text.splitlines()
    services_indent = None
    service_indent = None
    service = None  # {"image": (line, value) | None, "build": bool}
    services = []
    ports_indent = None
    for i, raw in enumerate(lines, start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        line = re.sub(r"\s+#.*$", "", raw)
        ind = _indent(line)
        s = line.strip()
        if ports_indent is not None:
            if ind > ports_indent or (ind == ports_indent and s.startswith("-")):
                if s.startswith("-"):
                    out += _port_findings(s[1:], i)
                continue
            ports_indent = None
        if re.match(r"^services\s*:\s*$", s):
            services_indent, service_indent, service = ind, None, None
            continue
        if services_indent is not None:
            if ind <= services_indent:
                services_indent, service = None, None
            elif service_indent is None or ind == service_indent:
                if re.match(r"^[\w.\-\"']+\s*:\s*$", s):
                    service_indent = ind
                    service = {"image": None, "build": False}
                    services.append(service)
                    continue
        m = re.match(r"^(?:-\s+)?(?P<key>[\w.\-]+)\s*:\s*(?P<val>.*)$", s)
        if not m:
            continue
        key, val = m.group("key").lower(), m.group("val").strip()
        if key == "privileged" and re.match(r"(?i)^[\"']?(?:true|yes)[\"']?$", val):
            out.append(_f("DOCKER_PRIVILEGED", i, "medium", "privileged: true",
                          "container gets every capability and access to host devices", "host kernel / host root",
                          "A privileged container can mount the host disk and load kernel modules: any compromise of the "
                          "app is a compromise of the host. Grant only the capabilities it needs (cap_add) instead."))
        elif key == "ports":
            if val.startswith("["):
                for item in re.findall(r"[\"']?([^,\[\]\"']+)[\"']?", val):
                    out += _port_findings(item, i)
            elif not val:
                ports_indent = ind
        elif service is not None and key == "image" and val:
            service["image"] = (i, val.strip("\"'"))
        elif service is not None and key == "build":
            service["build"] = True
    for svc in services:
        if svc["image"] and not svc["build"]:
            line, image = svc["image"]
            if "$" not in image and _untagged(image):
                out.append(_f("DOCKER_IMAGE_LATEST", line, "low", f"image: {image}",
                              "image not pinned to a version tag or digest", "reproducible deploys / supply chain",
                              "`docker compose pull` silently moves to whatever the tag points at today. Pin a version "
                              "tag (and digest) and upgrade on purpose."))
    return out
