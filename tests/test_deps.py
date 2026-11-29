"""deps focus (DEPENDENCY_VULNERABLE via OSV) and DEPENDENCY_UNPINNED. No test touches the network."""
import json
import shutil
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import __version__, cli, deps  # noqa: E402
from vetgate.deps import manifests, osv  # noqa: E402
from vetgate.deps.testing import check_fixtures, fake_transport, load_db  # noqa: E402

FX = ROOT / "fixtures" / "deps"
DB = load_db(FX / "osv_mock.json")


@pytest.fixture(autouse=True)
def no_network(monkeypatch, tmp_path):
    def boom(*a, **k):
        raise AssertionError("tests must not hit the network")
    monkeypatch.setattr(urllib.request, "urlopen", boom)
    monkeypatch.setenv("VETGATE_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.delenv("VETGATE_NO_NETWORK", raising=False)


def _copy(tmp_path, *names) -> Path:
    dest = tmp_path / "repo"
    for n in names:
        shutil.copytree(FX / n, dest / n)
    return dest


def test_fixtures_match_expectations(tmp_path):
    assert check_fixtures(FX, tmp_path / "c") == []


def test_version_order_and_fixed_branch():
    vk = deps.version_key
    assert vk("1.2.3-beta") < vk("1.2.3") < vk("1.2.3.1") < vk("1.10.0")
    assert vk("v2.0.0") == vk("2.0.0")
    guzzle = DB["vulns"]["GHSA-25mq-v84q-4j7r"]  # real OSV record: fixed 6.5.8 and 7.4.5 branches
    assert deps.fixed_version(guzzle, "Packagist", "guzzlehttp/guzzle", "7.4.0") == "7.4.5"
    assert deps.fixed_version(guzzle, "Packagist", "guzzlehttp/guzzle", "6.0.0") == "6.5.8"
    ms = DB["vulns"]["GHSA-fake-ms00-0001"]
    assert deps.fixed_version(ms, "npm", "ms", "2.0.0") is None


def test_severity_mapping_and_dev_downgrade():
    sev = deps.advisory_severity
    assert sev({"database_specific": {"severity": "CRITICAL"}}) == "high"
    assert sev({"database_specific": {"severity": "MODERATE"}}) == "medium"
    assert sev({"database_specific": {"severity": "LOW"}}) == "low"
    assert sev({"id": "GHSA-x"}) == "medium"
    assert sev({"id": "MAL-2024-1"}) == "high"
    pkg = manifests.Package("npm", "lodash", "4.17.15", Path("p.json"), 3, dev=True)
    f = deps.build_finding(pkg, [DB["vulns"]["GHSA-29mw-wpgm-hmr9"]], [])
    assert f["severity"] == "low" and f["fixed"] == "4.17.21"
    assert "lodash@4.17.15" in f["source"] and "GHSA-29mw-wpgm-hmr9" in f["reason"] and "CVE-2020-28500" in f["reason"]


def test_withdrawn_only_yields_nothing():
    pkg = manifests.Package("npm", "debug", "2.6.9", Path("p.json"), 3)
    assert deps.build_finding(pkg, [DB["vulns"]["GHSA-fake-wdrn-0001"]], []) is None


def test_cache_ttl_and_offline(tmp_path):
    log = []
    t = fake_transport(DB, log)
    q = [("npm", "lodash", "4.17.15")]
    c1 = osv.Client(transport=t, cache_root=tmp_path)
    assert c1.query(q)[q[0]] == ["GHSA-29mw-wpgm-hmr9"]
    c1.vulns(["GHSA-29mw-wpgm-hmr9"])
    n = len(log)
    c2 = osv.Client(transport=t, cache_root=tmp_path)  # fresh cache: no request
    assert c2.query(q)[q[0]] == ["GHSA-29mw-wpgm-hmr9"] and c2.vulns(["GHSA-29mw-wpgm-hmr9"])
    assert len(log) == n
    c3 = osv.Client(transport=t, cache_root=tmp_path, ttl=-1)  # expired: asks again
    c3.query(q)
    assert len(log) == n + 1
    def down(*a, **k):
        raise OSError("network down")
    c4 = osv.Client(offline=True, transport=down, cache_root=tmp_path, ttl=-1)  # offline: stale cache is used
    assert c4.query(q)[q[0]] == ["GHSA-29mw-wpgm-hmr9"] and not c4.notes


def test_network_failure_never_raises(tmp_path):
    def down(*a, **k):
        raise TimeoutError("timed out")
    c = osv.Client(transport=down, cache_root=tmp_path)
    assert c.query([("npm", "lodash", "4.17.15")]) == {}
    assert any("lookup unavailable" in n for n in c.notes) and c.unknown == 1
    assert c.vulns(["GHSA-x"]) == {"GHSA-x": {"id": "GHSA-x"}}


def test_corrupt_or_unwritable_cache(tmp_path):
    (tmp_path / "queries.json").write_text("{not json", encoding="utf-8")
    c = osv.Client(transport=fake_transport(DB), cache_root=tmp_path)
    assert c.query([("npm", "lodash", "4.17.15")])
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    c2 = osv.Client(transport=fake_transport(DB), cache_root=blocker / "sub")
    assert c2.query([("npm", "lodash", "4.17.15")]) and not c2.cache.ok


def test_http_payload_is_minimal(monkeypatch):
    sent = []

    class Resp:
        def __init__(self, body):
            self.body = body
        def read(self):
            return self.body
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout=None):
        sent.append(req)
        return Resp(json.dumps({"results": [{}]}).encode())
    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    osv.http_json("POST", f"{osv.API}/querybatch",
                  {"queries": [{"package": {"ecosystem": "npm", "name": "x"}, "version": "1.0.0"}]})
    req = sent[0]
    assert req.full_url == "https://api.osv.dev/v1/querybatch"
    assert req.get_header("User-agent") == f"vetgate/{__version__}"
    body = json.loads(req.data)
    assert set(body["queries"][0]) == {"package", "version"} and set(body["queries"][0]["package"]) == {"ecosystem", "name"}


def test_pagination(tmp_path):
    calls = []
    def t(method, url, body=None, timeout=0):
        calls.append(body)
        if len(calls) == 1:
            return {"results": [{"vulns": [{"id": "A"}], "next_page_token": "tok"}, {}]}
        assert body["queries"][0]["page_token"] == "tok" and len(body["queries"]) == 1
        return {"results": [{"vulns": [{"id": "B"}]}]}
    c = osv.Client(transport=t, cache_root=tmp_path)
    res = c.query([("npm", "a", "1.0.0"), ("npm", "b", "1.0.0")])
    assert res[("npm", "a", "1.0.0")] == ["A", "B"] and res[("npm", "b", "1.0.0")] == []


def test_parsers_privacy_and_dev():
    lock = manifests.parse_package_lock(FX / "npm-lock-v3" / "package-lock.json")
    names = {p.name: p for p in lock.packages}
    assert "fixture-app" not in names and "internal-lib" not in names and "local-pkg" not in names
    assert names["chalk"].dev and not names["lodash"].dev
    yarn = manifests.parse_yarn_lock(FX / "yarn-v1" / "yarn.lock")
    assert {p.name for p in yarn.packages} == {"nanoid", "semver"}
    berry = manifests.parse_yarn_lock(FX / "yarn-berry" / "yarn.lock")
    assert [p.name for p in berry.packages] == ["evil-pkg"]
    pnpm6 = manifests.parse_pnpm_lock(FX / "pnpm-v6" / "pnpm-lock.yaml")
    assert pnpm6.packages[0].name == "ws" and pnpm6.packages[0].dev
    req = manifests.parse_requirements(FX / "python-req" / "requirements.txt")
    assert {(p.name, p.version) for p in req.packages} == {("django", "3.2.0"), ("jinja2", "3.0.0"), ("urllib3", "1.26.0")}
    uv = manifests._toml_packages(FX / "python-uv" / "uv.lock", "uv")
    assert {p.name: p.dev for p in uv.packages} == {"jinja2": False, "pytest": True}


def test_bom_and_empty_manifests(tmp_path):
    (tmp_path / "package.json").write_bytes(b'\xef\xbb\xbf{"dependencies": {"minimist": "1.2.5"}}')
    assert manifests.parse(tmp_path / "package.json").packages[0].name == "minimist"
    d = tmp_path / "empty"
    d.mkdir()
    (d / "package.json").write_text('{"type": "module"}', encoding="utf-8")
    assert manifests.parse(d / "package.json").packages == []
    (d / "composer.lock").write_text("{broken", encoding="utf-8")
    assert manifests.parse(d / "composer.lock").error


def test_discover_skips_vendor_dirs(tmp_path):
    for rel in ("node_modules/x/package.json", "vendor/a/composer.json", ".worktrees/w/package.json",
                ".vite/deps/package.json", "app/package.json", "obj/project.assets.json"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("{}", encoding="utf-8")
    assert [p.relative_to(tmp_path).as_posix() for p in manifests.discover([tmp_path])] == ["app/package.json"]


def _cli(monkeypatch, capsys, argv, log=None):
    monkeypatch.setattr(osv, "http_json", fake_transport(DB, log))
    code = cli.main(argv)
    out = capsys.readouterr()
    return code, out


def test_cli_deps_subcommand_dedupes_and_ignores(monkeypatch, capsys, tmp_path):
    repo = _copy(tmp_path, "nuget-central", "npm-lock-v3", "npm-lock-v1")
    code, out = _cli(monkeypatch, capsys, ["deps", str(repo), "--no-config", "--no-baseline", "--min-severity", "low"])
    report = json.loads(out.out)
    fs = [f for r in report["results"] for f in r["findings"] if f["rule"] == "DEPENDENCY_VULNERABLE"]
    assert code == 1 and report["deps"]["vulnerable"] == len(fs)
    lodash = [f for f in fs if f["package"] == "lodash"]
    assert len(lodash) == 1 and "also in" in lodash[0]["sink"]  # same package@version in two lockfiles
    assert not any(f["package"] == "System.Text.Encodings.Web" for f in fs)  # vetgate-ignore in the csproj
    newton = [f for f in fs if f["package"] == "Newtonsoft.Json"][0]
    assert newton["severity"] == "high" and newton["file"].endswith("Directory.Packages.props")


def test_cli_offline_note_and_exit(monkeypatch, capsys, tmp_path):
    repo = _copy(tmp_path, "npm-lock-v3")
    log = []
    code, out = _cli(monkeypatch, capsys, ["deps", str(repo), "--offline", "--no-config", "--format", "text"], log)
    assert code == 0 and not log and "not checked (offline" in out.err


def test_baseline_hides_known(monkeypatch, capsys, tmp_path):
    repo = _copy(tmp_path, "npm-lock-v3")
    bl = tmp_path / "bl.json"
    _cli(monkeypatch, capsys, ["deps", str(repo), "--no-config", "--write-baseline", str(bl), "--min-severity", "low"])
    code, out = _cli(monkeypatch, capsys, ["deps", str(repo), "--no-config", "--baseline", str(bl), "--min-severity", "low"])
    rep = json.loads(out.out)
    assert code == 0 and rep["total_findings"] == 0 and rep["baseline_hidden"] >= 3


def test_all_never_includes_deps_and_hooks_switch(monkeypatch, capsys, tmp_path):
    repo = _copy(tmp_path, "npm-lock-v3", "npm-manifest-only")
    log = []
    code, out = _cli(monkeypatch, capsys, [str(repo), "--focus", "all", "--no-config", "--no-baseline"], log)
    rules = {f["rule"] for r in json.loads(out.out)["results"] for f in r["findings"]}
    assert not log and "DEPENDENCY_VULNERABLE" not in rules and "DEPENDENCY_UNPINNED" in rules
    monkeypatch.setenv("VETGATE_NO_NETWORK", "1")
    code, out = _cli(monkeypatch, capsys, [str(repo), "--focus", "all,deps", "--no-config", "--no-baseline"], log)
    assert not log and "VETGATE_NO_NETWORK" in json.dumps(json.loads(out.out)["notes"])
    monkeypatch.delenv("VETGATE_NO_NETWORK")
    _cli(monkeypatch, capsys, [str(repo), "--focus", "all,deps", "--no-config", "--no-baseline"], log)
    assert log  # explicit deps alongside all does run


def test_unpinned_is_offline_security_low(monkeypatch, capsys, tmp_path):
    repo = _copy(tmp_path, "npm-manifest-only")
    log = []
    code, out = _cli(monkeypatch, capsys, [str(repo), "--no-config", "--no-baseline"], log)
    assert code == 0 and not log  # default security / medium: unpinned is low, never blocks, no network
    code, out = _cli(monkeypatch, capsys, [str(repo), "--no-config", "--no-baseline", "--min-severity", "low"], log)
    fs = [f for r in json.loads(out.out)["results"] for f in r["findings"]]
    assert {f["package"] for f in fs} == {"express", "react", "typescript"} and not log


def test_pre_commit_never_runs_deps(monkeypatch, capsys, tmp_path):
    from vetgate import pre_commit  # hooks/pre_commit.py is a thin wrapper around it
    repo = _copy(tmp_path, "npm-lock-v3")
    (repo / ".vetgate.toml").write_text('focus = ["deps"]\n', encoding="utf-8")
    gitdir = tmp_path / "gitdir"
    gitdir.mkdir()
    monkeypatch.chdir(repo)
    monkeypatch.setattr(pre_commit, "staged", lambda: ["npm-lock-v3/package-lock.json"])

    real_run = pre_commit.subprocess.run

    class Done:
        stdout, returncode = str(gitdir), 0

    def fake_run(cmd, *a, **k):
        return Done() if cmd[:3] == ["git", "rev-parse", "--git-dir"] else real_run(cmd, *a, **k)
    monkeypatch.setattr(pre_commit.subprocess, "run", fake_run)
    log = []
    monkeypatch.setattr(osv, "http_json", fake_transport(DB, log))
    import os
    try:
        pre_commit.main()
        assert not log
        # even when deps is requested explicitly, the hook's switch keeps the network off
        assert cli.main([str(repo), "--focus", "deps", "--no-baseline"]) == 0 and not log
    finally:
        os.environ.pop("VETGATE_NO_NETWORK", None)
    capsys.readouterr()


def test_post_edit_hook_never_runs_deps(monkeypatch, tmp_path):
    from vetgate import hook
    repo = _copy(tmp_path, "npm-lock-v3")
    (repo / ".vetgate.toml").write_text('focus = ["deps", "security"]\n', encoding="utf-8")
    monkeypatch.setenv("VETGATE_NO_LOG", "1")
    log = []
    monkeypatch.setattr(osv, "http_json", fake_transport(DB, log))
    for f in (repo / "npm-lock-v3").iterdir():
        monkeypatch.setattr(sys, "stdin", __import__("io").StringIO(json.dumps({"tool_input": {"file_path": str(f)}})))
        try:
            hook.main()
        except SystemExit:
            pass
    assert not log


def test_transport_garbage_never_raises(tmp_path):
    import http.client

    def incomplete(*a, **k):
        raise http.client.IncompleteRead(b"")
    c = osv.Client(transport=incomplete, cache_root=tmp_path)
    assert c.query([("npm", "lodash", "4.17.15")]) == {} and c.notes
    c2 = osv.Client(transport=lambda *a, **k: {"results": [None]}, cache_root=tmp_path / "b")
    assert c2.query([("npm", "lodash", "4.17.15")]) == {} and c2.notes
    c3 = osv.Client(transport=lambda m, u, *a, **k: {"results": [{"vulns": [{"id": "X"}]}]} if "batch" in u else [1],
                    cache_root=tmp_path / "c")
    paths = [FX / "npm-lock-v3" / "package-lock.json"]
    res, st = deps.scan(paths, transport=c3.transport, cache_root=tmp_path / "d", min_severity="low")
    assert all(f["rule"] == "DEPENDENCY_VULNERABLE" for r in res for f in r["findings"])


def test_dev_optional_counts_as_prod(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "x"}, "node_modules/fsevents": {"version": "2.3.2", "devOptional": True},
        "node_modules/chalk": {"version": "4.1.0", "dev": True}}}), encoding="utf-8")
    pk = {p.name: p.dev for p in manifests.parse_package_lock(tmp_path / "package-lock.json").packages}
    assert pk == {"fsevents": False, "chalk": True}


def test_workspace_lockfile_above_supersedes_manifest(tmp_path):
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": {}}', encoding="utf-8")
    ws = tmp_path / "packages" / "foo"
    ws.mkdir(parents=True)
    (ws / "package.json").write_text('{"dependencies": {"@corp/private": "1.0.0", "x": "*"}}', encoding="utf-8")
    assert manifests.parse(ws / "package.json", tmp_path) is None
    assert [p.relative_to(tmp_path).as_posix() for p in manifests.discover([tmp_path])] == [
        "package-lock.json", "packages/foo/package.json"]


def test_central_props_with_relative_target(monkeypatch, tmp_path):
    repo = _copy(tmp_path, "nuget-central")
    monkeypatch.chdir(repo / "nuget-central" / "App")
    res = manifests.parse(Path("App.csproj"), Path(".."))  # relative stop above the cwd
    assert any(p.name == "Newtonsoft.Json" and p.file.name == "Directory.Packages.props" for p in res.packages)


def test_pep440_lock_versions(tmp_path):
    (tmp_path / "uv.lock").write_text(
        '[[package]]\nname = "python-dateutil"\nversion = "2.9.0.post0"\n'
        'source = { registry = "https://pypi.org/simple" }\n', encoding="utf-8")
    pk = manifests.parse(tmp_path / "uv.lock").packages
    assert [(p.name, p.version) for p in pk] == [("python-dateutil", "2.9.0.post0")]
    assert deps.version_key("3.1.0rc1") < deps.version_key("3.1.0")


def test_deadline_stops_lookups(monkeypatch, tmp_path):
    monkeypatch.setattr(osv, "DEADLINE", 0)
    log = []
    c = osv.Client(transport=fake_transport(DB, log), cache_root=tmp_path)
    c._t0 = time.monotonic() - 1
    assert c.query([("npm", "lodash", "4.17.15")]) == {} and not log and c.unknown == 1


# ------------------------------------------------------------------ [deps] options

def _deps_cfg(text: str) -> dict:
    from vetgate import config
    return config.parse(config.tomllib.loads(text))


def test_deps_config_parse_and_warnings(capsys):
    cfg = _deps_cfg('[deps]\nprivate_packages = ["@acme/*"]\nbogus = 1\n'
                    'ignore_advisories = ["ghsa-aaaa", {id = "CVE-1", until = 2026-12-31}, {until = "x"},'
                    ' {id = "CVE-2", until = "31/12/2026"}]\n')
    assert cfg["deps"]["private_packages"] == ["@acme/*"]
    assert [e["id"] for e in cfg["deps"]["ignore_advisories"]] == ["GHSA-AAAA", "CVE-1"]
    assert cfg["deps"]["ignore_advisories"][1]["until"] == "2026-12-31"
    err = capsys.readouterr().err
    assert "bogus" in err and "needs an id" in err and "YYYY-MM-DD" in err


def test_example_config_parses_cleanly(capsys):
    from vetgate import config
    cfg = config.load(ROOT / "docs" / "vetgate.example.toml")
    assert cfg["deps"]["private_packages"] and len(cfg["deps"]["ignore_advisories"]) == 2
    assert capsys.readouterr().err == ""


def _scan_v3(tmp_path, cfg, log=None):
    repo = _copy(tmp_path, "npm-lock-v3")
    paths = manifests.discover([repo])
    return deps.scan(paths, cfg=cfg, min_severity="low", transport=fake_transport(DB, log), cache_root=tmp_path / "c",
                     stop=repo)


def test_private_packages_never_sent_or_reported(tmp_path):
    log = []
    res, st = _scan_v3(tmp_path, {"deps": {"private_packages": ["LODASH", "ax*"]}}, log)
    sent = {q["package"]["name"] for _m, _u, b in log if b for q in b["queries"]}
    reported = {f["package"] for r in res for f in r["findings"]}
    assert not {"lodash", "axios"} & sent and not {"lodash", "axios"} & reported and "chalk" in reported
    assert any("2 private package(s)" in n for n in st["notes"])


def test_npmrc_and_yarnrc_private_registries(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/@acme/core": {"version": "1.0.0"}, "node_modules/@corp/ui": {"version": "1.0.0"},
        "node_modules/lodash": {"version": "4.17.15"}}}), encoding="utf-8")
    (tmp_path / ".npmrc").write_text("@acme:registry=https://npm.acme.example/\n@pub:registry=https://registry.npmjs.org/\n",
                                     encoding="utf-8")
    (tmp_path / ".yarnrc.yml").write_text('npmScopes:\n  corp:\n    npmRegistryServer: "https://corp.example/npm"\n',
                                          encoding="utf-8")
    log = []
    deps.scan([tmp_path / "package-lock.json"], transport=fake_transport(DB, log), cache_root=tmp_path / "c",
              stop=tmp_path)
    sent = {q["package"]["name"] for _m, _u, b in log if b for q in b["queries"]}
    assert sent == {"lodash"}
    (tmp_path / ".npmrc").write_text("registry=https://npm.internal.example/\n", encoding="utf-8")
    log.clear()
    deps.scan([tmp_path / "package-lock.json"], transport=fake_transport(DB, log), cache_root=tmp_path / "c2",
              stop=tmp_path)
    assert not log  # default registry is private: nothing from this project is sent


def test_ignore_advisories_with_expiry(tmp_path):
    import datetime
    future = (datetime.date.today() + datetime.timedelta(days=30)).isoformat()
    past = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
    cfg = {"deps": {"ignore_advisories": [{"id": "CVE-2020-28500", "until": future, "reason": ""},  # lodash, by alias
                                          {"id": "GHSA-FAKE-AXIO-0001", "until": past, "reason": ""}]}}
    res, st = _scan_v3(tmp_path, cfg)
    reported = {f["package"] for r in res for f in r["findings"]}
    assert "lodash" not in reported and "axios" in reported
    assert any("GHSA-FAKE-AXIO-0001 expired" in n for n in st["notes"])


def test_action_deps_input_is_opt_in():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert 'deps:\n    description' in text and 'default: "false"' in text
    assert 'if [ "$IN_DEPS" = "true" ]; then focus="$focus,deps"; fi' in text
