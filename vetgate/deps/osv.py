"""OSV.dev client for the deps focus: batch queries, advisory details, an on-disk cache with a TTL.

Only ecosystem, package name and version leave the machine (no paths, repo names or host details); the user agent
is `vetgate/<version>`. Network problems never raise: the client falls back to the cache (stale entries allowed)
and records a note.
"""
import concurrent.futures
import hashlib
import json
import os
import re
import sys
import time
import urllib.request
from pathlib import Path

from .. import __version__

API = "https://api.osv.dev/v1"
TTL = 24 * 3600
BATCH = 500           # OSV accepts up to 1000 queries per batch
TIMEOUT = 15          # seconds per request
DEADLINE = 90         # seconds for all lookups of one run
WORKERS = 8


def cache_dir() -> Path:
    env = os.environ.get("VETGATE_CACHE_DIR")
    if env:
        return Path(env)
    if sys.platform == "win32" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "vetgate" / "osv"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "vetgate" / "osv"


def http_json(method: str, url: str, body: dict | None = None, timeout: float = TIMEOUT) -> dict:
    """Default transport (tests replace it). Raises on any network or decoding problem."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"User-Agent": f"vetgate/{__version__}", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URL)
        return json.loads(resp.read().decode("utf-8"))


class Cache:
    """`queries.json` (key -> {t, ids}) plus one `vulns/<id>.json` per advisory. Corrupt or unwritable -> no cache."""

    def __init__(self, root: Path):
        self.root = root
        self.ok = True
        try:
            self.queries = json.loads((root / "queries.json").read_text(encoding="utf-8"))
            if not isinstance(self.queries, dict):
                self.queries = {}
        except (OSError, ValueError):
            self.queries = {}

    @staticmethod
    def qkey(eco: str, name: str, version: str) -> str:
        n = name.lower() if eco in ("NuGet", "Packagist") else name
        return hashlib.sha256(f"{eco}\0{n}\0{version}".encode("utf-8")).hexdigest()

    def get_query(self, key: str, max_age: float | None):
        e = self.queries.get(key)
        if not isinstance(e, dict) or not isinstance(e.get("ids"), list):
            return None
        if max_age is not None and time.time() - e.get("t", 0) > max_age:
            return None
        return e["ids"]

    def put_query(self, key: str, ids: list[str]) -> None:
        self.queries[key] = {"t": time.time(), "ids": ids}

    def _vpath(self, vid: str) -> Path:
        return self.root / "vulns" / (re.sub(r"[^A-Za-z0-9._-]", "_", vid) + ".json")

    def get_vuln(self, vid: str, max_age: float | None):
        try:
            e = json.loads(self._vpath(vid).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(e, dict) or "data" not in e:
            return None
        if max_age is not None and time.time() - e.get("t", 0) > max_age:
            return None
        return e["data"]

    def _write(self, path: Path, obj) -> None:
        if not self.ok:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(f".{os.getpid()}.tmp")
            tmp.write_text(json.dumps(obj), encoding="utf-8")
            os.replace(tmp, path)
        except OSError:
            self.ok = False

    def put_vuln(self, vid: str, data: dict) -> None:
        self._write(self._vpath(vid), {"t": time.time(), "data": data})

    def save(self) -> None:
        self._write(self.root / "queries.json", self.queries)


class Client:
    def __init__(self, offline: bool = False, transport=None, cache_root: Path | None = None, ttl: float = TTL):
        self.offline = offline
        self.transport = transport or http_json
        self.cache = Cache(cache_root or cache_dir())
        self.ttl = ttl
        self.notes: list[str] = []
        self.unknown = 0        # packages without any (fresh or stale) answer
        self.failed = False
        self._t0 = time.monotonic()

    def _budget(self) -> float:
        return DEADLINE - (time.monotonic() - self._t0)

    def _fail(self, what: str, err: Exception) -> None:
        if not self.failed:
            self.notes.append(f"deps: OSV lookup unavailable ({what}: {type(err).__name__}); cached results used")
        self.failed = True

    def query(self, packages: list[tuple[str, str, str]]) -> dict[tuple, list[str]]:
        """(ecosystem, name, version) -> advisory ids. Missing keys = unknown (no network, no cache)."""
        out, todo = {}, []
        for p in dict.fromkeys(packages):
            ids = self.cache.get_query(Cache.qkey(*p), self.ttl)
            if ids is not None:
                out[p] = ids
            else:
                todo.append(p)
        if todo and not self.offline:
            for i in range(0, len(todo), BATCH):
                if self.failed or self._budget() <= 0:
                    break
                chunk = todo[i:i + BATCH]
                try:
                    res = self._batch(chunk)
                except Exception as e:  # noqa: BLE001  any network / protocol / payload problem -> note
                    self._fail("querybatch", e)
                    break
                for p, ids in zip(chunk, res):
                    out[p] = ids
                    self.cache.put_query(Cache.qkey(*p), ids)
            self.cache.save()
        for p in todo:  # stale cache beats nothing
            if p not in out:
                ids = self.cache.get_query(Cache.qkey(*p), None)
                if ids is not None:
                    out[p] = ids
                else:
                    self.unknown += 1
        if self.unknown:
            why = "offline" if self.offline else "lookup failed"
            self.notes.append(f"deps: {self.unknown} package(s) not checked ({why}, not in cache)")
        return out

    def _batch(self, chunk: list[tuple[str, str, str]]) -> list[list[str]]:
        queries = [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]
        data = self.transport("POST", f"{API}/querybatch", {"queries": queries},
                              min(TIMEOUT, max(self._budget(), 1)))
        results = data["results"]
        if len(results) != len(chunk):
            raise ValueError("querybatch result count mismatch")
        ids = [[v["id"] for v in (r.get("vulns") or [])] for r in results]
        for _ in range(5):  # pagination: re-query only the entries that have a next_page_token
            pending = [(i, r["next_page_token"]) for i, r in enumerate(results) if r.get("next_page_token")]
            if not pending:
                break
            body = {"queries": [{**queries[i], "page_token": tok} for i, tok in pending]}
            more = self.transport("POST", f"{API}/querybatch", body, TIMEOUT)["results"]
            for (i, _tok), r in zip(pending, more):
                ids[i] += [v["id"] for v in (r.get("vulns") or [])]
            results = [{}] * len(chunk)
            for (i, _tok), r in zip(pending, more):
                results[i] = r
        return [list(dict.fromkeys(x)) for x in ids]

    def vulns(self, ids: list[str]) -> dict[str, dict]:
        """Advisory details by id (cache first, then parallel GETs). Missing ids are skipped."""
        out, todo = {}, []
        for vid in dict.fromkeys(ids):
            d = self.cache.get_vuln(vid, self.ttl)
            if d is not None:
                out[vid] = d
            else:
                todo.append(vid)
        if todo and not self.offline and not self.failed and self._budget() > 0:
            def fetch(vid):
                return vid, self.transport("GET", f"{API}/vulns/{urllib.request.quote(vid)}", None,
                                           min(TIMEOUT, max(self._budget(), 1)))
            with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
                for fut in [pool.submit(fetch, v) for v in todo]:
                    try:
                        vid, d = fut.result()
                    except Exception as e:  # noqa: BLE001
                        self._fail("vulns", e)
                        continue
                    if isinstance(d, dict):
                        out[vid] = d
                        self.cache.put_vuln(vid, d)
        for vid in todo:
            if vid not in out:
                d = self.cache.get_vuln(vid, None)
                out[vid] = d if d is not None else {"id": vid}  # id only: still reported, severity unknown
        return out
