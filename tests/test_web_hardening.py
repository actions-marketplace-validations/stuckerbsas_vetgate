"""Hardening rules: CSRF_MISSING, cookie attributes, security headers, cryptographic misuse (C#, Node, PHP).

Every rule has vulnerable and healthy cases side by side; the healthy ones must stay silent."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate.languages import csharp, nodejs, php  # noqa: E402


def run(pack, tmp_path, name: str, code: str, rules=None) -> list[dict]:
    (tmp_path / ".git").mkdir(exist_ok=True)  # pins the project root: absence rules walk it, never a parent of tmp
    p = tmp_path / name
    p.write_text(code, encoding="utf-8")
    findings, _ = pack.analyze(p, p.read_bytes(), ["security"], {})
    return [f for f in findings if rules is None or f["rule"] in rules]


def cs(tmp_path, code: str, rule: str):
    return run(csharp, tmp_path, "C.cs", "using System;\nusing Microsoft.AspNetCore.Mvc;\n" + code, {rule})


def js(tmp_path, code: str, rule: str, name="a.js"):
    return run(nodejs, tmp_path, name, code, {rule})


def phpf(tmp_path, code: str, rule: str):
    return run(php, tmp_path, "a.php", "<?php\n" + code, {rule})


# ------------------------------------------------------------------ CSRF_MISSING: C#
def test_cs_csrf_flags_post_without_token(tmp_path):
    f = cs(tmp_path, "public class A : Controller { [HttpPost] public IActionResult P(int id) { return View(); } }",
           "CSRF_MISSING")
    assert len(f) == 1 and f[0]["severity"] == "low"


def test_cs_csrf_medium_when_a_sibling_validates(tmp_path):
    f = cs(tmp_path, "public class A : Controller {"
                     " [HttpPost][ValidateAntiForgeryToken] public IActionResult P() { return View(); }"
                     " [HttpPost] public IActionResult Q() { return View(); } }", "CSRF_MISSING")
    assert [x["severity"] for x in f] == ["medium"]


@pytest.mark.parametrize("code", [
    "public class A : Controller { [HttpPost][ValidateAntiForgeryToken] public IActionResult P() { return View(); } }",
    "[ValidateAntiForgeryToken] public class A : Controller { [HttpPost] public IActionResult P() { return View(); } }",
    "[AutoValidateAntiforgeryToken] public class A : Controller { [HttpPost] public IActionResult P() { return View(); } }",
    "public class A : Controller { [HttpPost][IgnoreAntiforgeryToken] public IActionResult P() { return View(); } }",
    "public class A : Controller { [HttpGet] public IActionResult P() { return View(); } }",
    "[ApiController] public class A : ControllerBase { [HttpPost] public IActionResult P() { return Ok(); } }",
    "public class A : ControllerBase { [HttpPost] public IActionResult P() { return Ok(); } }",
    "public class A : Controller { [HttpPost] public IActionResult P([FromBody] Foo f) { return Ok(); } }",
    "public class A : Controller { [HttpPost] public ActionResult<Foo> P(Foo f) { return Ok(); } }",
    "[Route(\"api/[controller]\")] public class A : Controller { [HttpPost] public IActionResult P() { return Ok(); } }",
    "public class A : Controller { [HttpPost(\"stripe-webhook\")] public IActionResult P() { return Ok(); } }",
    "public class A : Controller { [HttpPost][Authorize(AuthenticationSchemes = \"Bearer\")] public IActionResult P() { return Ok(); } }",
    "public class A : Controller { [HttpPost] public IActionResult P() { _af.ValidateRequestAsync(HttpContext); return Ok(); } }",
    "public class S { void C(IServiceCollection s) { s.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute())); } }"
    " public class A : Controller { [HttpPost] public IActionResult P() { return View(); } }",
])
def test_cs_csrf_quiet(tmp_path, code):
    assert cs(tmp_path, code, "CSRF_MISSING") == []


def test_cs_csrf_quiet_when_project_has_global_filter(tmp_path):
    (tmp_path / ".git").mkdir(exist_ok=True)
    (tmp_path / "Startup.cs").write_text(
        "class S { void C(IServiceCollection s) { s.AddMvc(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute())); } }")
    f = cs(tmp_path, "public class A : Controller { [HttpPost] public IActionResult P() { return View(); } }",
           "CSRF_MISSING")
    assert f == []


# ------------------------------------------------------------------ CSRF_MISSING: Node
SESSION_APP = ("const express = require('express'); const session = require('express-session');\n"
               "const app = express(); app.use(session({ secret: process.env.S }));\n")


def test_js_csrf_flags_session_post_once(tmp_path):
    code = SESSION_APP + ("app.post('/a', (req, res) => { req.session.x = req.body.x; res.end(); });\n"
                          "app.post('/b', (req, res) => { res.end(); });\n")
    f = js(tmp_path, code, "CSRF_MISSING")
    assert len(f) == 1 and f[0]["severity"] == "low"


@pytest.mark.parametrize("extra", [
    "const csrf = require('csurf'); app.use(csrf());\n",
    "app.use(session({ secret: 's', cookie: { sameSite: 'strict' } }));\n",
    "app.use(session({ secret: 's', cookie: { sameSite: 'lax' } }));\n",
    "const lusca = require('lusca'); app.use(lusca.csrf());\n",
    "const jwt = require('jsonwebtoken');\n",
])
def test_js_csrf_quiet_with_protection(tmp_path, extra):
    code = SESSION_APP + extra + "app.post('/a', (req, res) => { res.end(); });\n"
    assert js(tmp_path, code, "CSRF_MISSING") == []


def test_js_csrf_quiet_without_session(tmp_path):
    code = "const express = require('express'); const app = express();\napp.post('/a', (req, res) => res.end());\n"
    assert js(tmp_path, code, "CSRF_MISSING") == []


def test_js_csrf_quiet_when_project_uses_csrf(tmp_path):
    (tmp_path / ".git").mkdir(exist_ok=True)
    (tmp_path / "app.js").write_text("const csurf = require('csurf'); module.exports = csurf();\n")
    code = ("const express = require('express'); const router = express.Router();\n"
            "router.post('/a', (req, res) => { req.session.x = 1; res.end(); });\n")
    assert js(tmp_path, code, "CSRF_MISSING", name="routes.js") == []


# ------------------------------------------------------------------ CSRF_MISSING: PHP
def test_php_csrf_except_star(tmp_path):
    f = phpf(tmp_path, "class V extends Middleware { protected $except = ['*']; } // VerifyCsrfToken", "CSRF_MISSING")
    assert [x["severity"] for x in f] == ["medium"]


def test_php_csrf_except_webhook_ok(tmp_path):
    assert phpf(tmp_path, "class V extends Middleware { protected $except = ['stripe/*']; } // VerifyCsrfToken",
                "CSRF_MISSING") == []


def test_php_csrf_validate_tokens_star(tmp_path):
    f = phpf(tmp_path, "$m->validateCsrfTokens(except: ['*']); // csrf", "CSRF_MISSING")
    assert len(f) == 1


def test_php_csrf_without_middleware(tmp_path):
    bad = phpf(tmp_path, "Route::post('/a', 'C@a')->withoutMiddleware([VerifyCsrfToken::class]);", "CSRF_MISSING")
    ok = phpf(tmp_path, "Route::post('/a', 'C@a')->withoutMiddleware(['throttle']);", "CSRF_MISSING")
    assert len(bad) == 1 and bad[0]["severity"] == "low" and ok == []


def test_php_csrf_without_middleware_sso_routes_quiet(tmp_path):
    for route in ("/saml2/acs", "/webhooks/stripe", "/oauth/callback", "/hooks/github"):
        code = f"Route::post('{route}', 'C@a')->withoutMiddleware([VerifyCsrfToken::class]);"
        assert phpf(tmp_path, code, "CSRF_MISSING") == [], route


def test_php_symfony_csrf_protection_false_is_not_reported(tmp_path):
    code = "class T extends AbstractType { function configureOptions($r) { $r->setDefaults(['csrf_protection' => false]); } }"
    assert phpf(tmp_path, code, "CSRF_MISSING") == []  # API / headless forms disable it on purpose


@pytest.mark.parametrize("html,expected", [
    ('<form method="POST" action="/x"><input name="a"></form>', 1),
    ("<form method='post'><input></form>", 1),
    ('<form method="POST" action="/x">@csrf<input></form>', 0),
    ('<form method="POST">{{ csrf_field() }}</form>', 0),
    ('<form method="POST"><input type="hidden" name="_token" value="{{ csrf_token() }}"></form>', 0),
    ('<form method="GET" action="/s"><input></form>', 0),
    ('<form method="POST" action="https://pay.example.com/x"><input></form>', 0),
    ('<form method="POST" wire:submit="save"><input></form>', 0),
    ('<form method="POST">@include("p.token")</form>', 0),
    ('{{-- <form method="POST"><input></form> --}}', 0),
    ('<form component="ajax-form" method="POST" action="/x"><input></form>', 0),
    ('<form method="POST" data-turbo="true"><input></form>', 0),
])
def test_blade_form_csrf(tmp_path, html, expected):
    (tmp_path / ".git").mkdir(exist_ok=True)
    p = tmp_path / "v.blade.php"
    p.write_text(html, encoding="utf-8")
    findings, _ = php.analyze(p, p.read_bytes(), ["security"], {})
    assert len([f for f in findings if f["rule"] == "CSRF_MISSING"]) == expected


