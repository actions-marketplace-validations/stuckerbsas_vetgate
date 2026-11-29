"""Offline OSV stand-in for tests and run_fixtures.py: never touches the network."""
import json
from pathlib import Path


def fake_transport(db: dict, log: list | None = None):
    """Transport answering querybatch / vulns from {"queries": {"eco|name|version": [ids]}, "vulns": {id: {...}}}.
    Every request body is appended to `log` so tests can assert what would have been sent."""
    def key(q: dict) -> str:
        eco, name = q["package"]["ecosystem"], q["package"]["name"]
        return f"{eco}|{name if eco == 'npm' else name.lower()}|{q['version']}"

    def transport(method: str, url: str, body: dict | None = None, timeout: float = 0) -> dict:
        if log is not None:
            log.append((method, url, body))
        if url.endswith("/querybatch"):
            return {"results": [{"vulns": [{"id": i} for i in db["queries"].get(key(q), [])]} if
                                db["queries"].get(key(q)) else {} for q in body["queries"]]}
        vid = url.rsplit("/", 1)[1]
        if vid not in db["vulns"]:
            raise OSError(f"404 {vid}")
        return db["vulns"][vid]
    return transport


def load_db(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def check_fixtures(root: Path, cache_root: Path) -> list[str]:
    """fixtures/deps: scan every manifest against osv_mock.json and compare with EXPECT.json (path:line:severity)."""
    from . import manifests, scan, unpinned_results
    expect = json.loads((root / "EXPECT.json").read_text(encoding="utf-8"))
    log: list = []
    paths = manifests.discover([root])
    vuln, _ = scan(paths, min_severity="low", transport=fake_transport(load_db(root / "osv_mock.json"), log),
                   cache_root=cache_root, stop=root)
    found = {"DEPENDENCY_VULNERABLE": set(), "DEPENDENCY_UNPINNED": set()}
    errors = []
    for r in vuln + unpinned_results(paths, stop=root):
        for f in r["findings"]:
            found[f["rule"]].add(f"{Path(f['file']).relative_to(root).as_posix()}:{f['line']}:{f['severity']}")
            if not all(f.get(k) for k in ("source", "guard", "sink", "reason")):
                errors.append(f"deps: {f['file']}:{f['line']}: {f['rule']} has an empty why-field")
    for rule, got in found.items():
        want = set(expect[rule])
        errors += [f"deps: MISSED {rule} {x}" for x in sorted(want - got)]
        errors += [f"deps: UNEXPECTED {rule} {x}" for x in sorted(got - want)]
    sent = {q["package"]["name"].lower() for _m, _u, body in log if body for q in body["queries"]}
    errors += [f"deps: {n} must never be sent to OSV" for n in expect["never_sent"] if n.lower() in sent]
    print(f"  [{'ok ' if not errors else 'FAIL'}] deps: {len(found['DEPENDENCY_VULNERABLE'])} vulnerable, "
          f"{len(found['DEPENDENCY_UNPINNED'])} unpinned, {len(paths)} manifests (offline mock OSV)")
    return errors
