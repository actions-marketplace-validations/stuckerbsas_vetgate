import pytest

from vetgate import projectfacts as pf


@pytest.mark.parametrize("name,suffix,ok", [
    ("package.json", ".json", True),
    ("appsettings.Production.json", ".json", True),
    ("staticwebapp.config.json", ".json", True),
    ("vercel.json", ".json", True),
    ("package-lock.json", ".json", False),
    ("pnpm-lock.yaml", ".yaml", False),
    ("common.json", ".json", False),
    ("OpenApi.json", ".json", False),
    ("ci.yml", ".yml", True),
    ("Startup.cs", ".cs", True),
])
def test_worth_reading(name, suffix, ok):
    assert pf._worth_reading(name, suffix) is ok


def _walk(tmp_path):
    return pf._walk(tmp_path)


def test_walk_finds_a_control_in_config_and_code(tmp_path):
    (tmp_path / "package.json").write_text('{"dependencies": {"helmet": "^7"}}')
    (tmp_path / "app.js").write_text("app.use(csurf())")
    facts = _walk(tmp_path)
    assert facts["headers_xfo"] and facts["js_csrf"] and not facts["js_samesite"]


def test_walk_ignores_lockfiles_and_translations(tmp_path):
    (tmp_path / "package-lock.json").write_text('{"helmet": 1}')
    (tmp_path / "locales").mkdir()
    (tmp_path / "locales" / "en.json").write_text('{"csrf": "token"}')
    (tmp_path / "lang").mkdir()
    (tmp_path / "lang" / "es.yml").write_text("csrf: token")
    facts = _walk(tmp_path)
    assert not any(facts.values())
