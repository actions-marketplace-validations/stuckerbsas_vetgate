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


# ------------------------------------------------------------------ INSECURE_COOKIE attributes
def cs_cookie(tmp_path, body: str):
    code = ("using System; using Microsoft.AspNetCore.Http;\nclass C { void M(HttpResponse r) {\n" + body + "\n} }\n")
    return run(csharp, tmp_path, "C.cs", code, {"INSECURE_COOKIE"})


@pytest.mark.parametrize("body", [
    'var o = new CookieOptions { SameSite = SameSiteMode.None }; r.Cookies.Append("auth_token", "x", o);',
    'var o = new CookieOptions(); o.Domain = ".example.com"; r.Cookies.Append("session_id", "x", o);',
    'var o = new CookieOptions(); o.Expires = DateTime.UtcNow.AddYears(2); r.Cookies.Append("session_id", "x", o);',
    'var o = new CookieOptions(); o.MaxAge = TimeSpan.FromDays(365); r.Cookies.Append("auth", "x", o);',
])
def test_cs_cookie_attrs_flagged(tmp_path, body):
    f = cs_cookie(tmp_path, body)
    assert len(f) == 1 and f[0]["severity"] == "low"


@pytest.mark.parametrize("body", [
    'var o = new CookieOptions { SameSite = SameSiteMode.Lax }; r.Cookies.Append("auth_token", "x", o);',
    'var o = new CookieOptions { SameSite = SameSiteMode.None }; r.Cookies.Append("widget_theme", "x", o);',
    'var o = new CookieOptions(); o.Domain = "app.example.com"; r.Cookies.Append("session_id", "x", o);',
    'var o = new CookieOptions(); o.Expires = DateTime.UtcNow.AddYears(1); r.Cookies.Append("remember_me", "x", o);',
    'var o = new CookieOptions(); o.Expires = DateTime.UtcNow.AddDays(7); r.Cookies.Append("session_id", "x", o);',
    'var o = new CookieOptions(); o.Expires = DateTime.UtcNow.AddYears(1); r.Cookies.Append("culture", "es", o);',
    'var o = new CookieOptions(); o.MaxAge = TimeSpan.FromDays(365); r.Cookies.Append("csrf_token", "x", o);',
])
def test_cs_cookie_attrs_quiet(tmp_path, body):
    assert cs_cookie(tmp_path, body) == []


@pytest.mark.parametrize("opts", ["sameSite: 'none'", "domain: '.example.com'", "maxAge: 1000 * 60 * 60 * 24 * 90",
                                  "maxAge: 31536000000"])
def test_js_session_cookie_attrs_flagged(tmp_path, opts):
    code = f"const session = require('express-session'); app.use(session({{ secret: 's', cookie: {{ {opts} }} }}));\n"
    f = js(tmp_path, code, "INSECURE_COOKIE")
    assert len(f) == 1 and f[0]["severity"] == "low"


@pytest.mark.parametrize("opts", ["sameSite: 'lax'", "sameSite: 'strict'", "domain: 'app.example.com'",
                                  "maxAge: 1000 * 60 * 60 * 24", "maxAge: 1000 * 60 * 60 * 24 * 30", "maxAge: ttl"])
def test_js_session_cookie_attrs_quiet(tmp_path, opts):
    code = f"const session = require('express-session'); app.use(session({{ secret: 's', cookie: {{ {opts} }} }}));\n"
    assert js(tmp_path, code, "INSECURE_COOKIE") == []


def test_js_res_cookie_attrs(tmp_path):
    bad = js(tmp_path, "app.get('/', (req, res) => { res.cookie('session_id', 'x', { sameSite: 'none', secure: true }); });",
             "INSECURE_COOKIE")
    ok1 = js(tmp_path, "app.get('/', (req, res) => { res.cookie('theme', 'x', { sameSite: 'none', secure: true }); });",
             "INSECURE_COOKIE")
    ok2 = js(tmp_path, "obj.cookie('session_id', 'x', { sameSite: 'none' });", "INSECURE_COOKIE")
    assert len(bad) == 1 and ok1 == [] and ok2 == []


def test_php_cookie_ini_and_options(tmp_path):
    cases = {
        "ini_set('session.cookie_secure', '0');": ("medium", 1),
        "ini_set('session.cookie_httponly', 0);": ("medium", 1),
        "ini_set('session.cookie_samesite', 'None');": ("low", 1),
        "ini_set('session.cookie_domain', '.example.com');": ("low", 1),
        "ini_set('session.cookie_secure', '1');": (None, 0),
        "ini_set('session.cookie_samesite', 'Lax');": (None, 0),
        "ini_set('display_errors', '0');": (None, 0),
        "setcookie('sid', $v, ['samesite' => 'None', 'secure' => true, 'httponly' => true]);": ("low", 1),
        "setcookie('sid', $v, ['samesite' => 'Strict', 'secure' => true, 'httponly' => true]);": (None, 0),
        "$cors = ['samesite' => 'None'];": (None, 0),
    }
    for code, (sev, n) in cases.items():
        f = phpf(tmp_path, code, "INSECURE_COOKIE")
        assert len(f) == n, code
        if n:
            assert f[0]["severity"] == sev, code


def test_php_laravel_session_config(tmp_path):
    base = ("<?php\nreturn [ 'driver' => 'file', 'cookie' => 'laravel_session', 'expire_on_close' => false,\n %s ];\n")
    for entry, n in [("'lifetime' => 525600, 'same_site' => 'lax',", 1), ("'lifetime' => 120, 'same_site' => 'none',", 1),
                     ("'lifetime' => 120, 'same_site' => 'lax', 'domain' => '.example.com',", 1),
                     ("'lifetime' => 120, 'same_site' => 'lax', 'domain' => null,", 0),
                     ("'lifetime' => env('SESSION_LIFETIME', 120), 'same_site' => 'lax',", 0)]:
        (tmp_path / ".git").mkdir(exist_ok=True)
        p = tmp_path / "x.php"
        p.write_text(base % entry)
        findings, _ = php.analyze(p, p.read_bytes(), ["security"], {})
        assert len([f for f in findings if f["rule"] == "INSECURE_COOKIE"]) == n, entry
    # a non-session array with the same keys does not count
    (tmp_path / ".git").mkdir(exist_ok=True)
    p = tmp_path / "y.php"
    p.write_text("<?php\n$x = ['lifetime' => 525600, 'same_site' => 'none'];\n")
    findings, _ = php.analyze(p, p.read_bytes(), ["security"], {})
    assert [f for f in findings if f["rule"] == "INSECURE_COOKIE"] == []


# ------------------------------------------------------------------ web.config
def test_web_config_flags(tmp_path):
    from vetgate.languages import config
    text = ('<configuration><system.web><httpCookies requireSSL="false" httpOnlyCookies="false" />\n'
            '<forms loginUrl="~/L" requireSSL="false" /></system.web></configuration>\n')
    expect = {"web.config": "low", "web.Release.config": "medium", "web.Production.config": "medium",
              "web.Debug.config": None, "web.Development.config": None}
    for name, sev in expect.items():
        f, _ = config.analyze(tmp_path / name, text.encode(), ["security"], {})
        got = {x["severity"] for x in f if x["rule"] == "INSECURE_COOKIE"}
        assert got == ({sev} if sev else set()), name
    ok, _ = config.analyze(tmp_path / "web.config", b'<httpCookies requireSSL="true" httpOnlyCookies="true" />', ["security"], {})
    assert [x for x in ok if x["rule"] == "INSECURE_COOKIE"] == []
    hdr, _ = config.analyze(tmp_path / "web.config", b'<add name="X-Frame-Options" value="ALLOWALL" />', ["security"], {})
    assert [x["rule"] for x in hdr] == ["SECURITY_HEADER_DISABLED"]
    other, _ = config.analyze(tmp_path / "app.config", text.encode(), ["security"], {})
    assert [x for x in other if x["rule"] == "INSECURE_COOKIE"] == []
# ------------------------------------------------------------------ security headers
def test_cs_headers_missing_and_present(tmp_path):
    pages = ("var builder = WebApplication.CreateBuilder(args); builder.Services.AddControllersWithViews();\n"
             "var app = builder.Build(); app.UseHttpsRedirection(); app.UseRouting(); app.MapDefaultControllerRoute(); app.Run();\n")
    f = run(csharp, tmp_path, "Program.cs", pages, {"SECURITY_HEADER_MISSING"})
    assert len(f) == 2 and {x["severity"] for x in f} == {"low"}
    hsts = pages.replace("app.UseHttpsRedirection();", "app.UseHsts(); app.UseHttpsRedirection();")
    assert len(run(csharp, tmp_path, "P2.cs", hsts, {"SECURITY_HEADER_MISSING"})) == 1
    both = hsts.replace("app.UseRouting();", 'app.Use(async (c, n) => { c.Response.Headers["X-Frame-Options"] = "DENY"; await n(); }); app.UseRouting();')
    assert run(csharp, tmp_path, "P3.cs", both, {"SECURITY_HEADER_MISSING"}) == []
    api = ("var builder = WebApplication.CreateBuilder(args); builder.Services.AddControllers();\n"
           "var app = builder.Build(); app.UseRouting(); app.MapControllers(); app.Run();\n")
    assert run(csharp, tmp_path, "P4.cs", api, {"SECURITY_HEADER_MISSING"}) == []


def test_cs_headers_quiet_when_project_sets_them_elsewhere(tmp_path):
    (tmp_path / ".git").mkdir(exist_ok=True)
    (tmp_path / "SecurityHeaders.cs").write_text('class H { void A(HttpContext c) { c.Response.Headers["X-Frame-Options"] = "DENY"; } '
                                                 'void B(HttpContext c) { c.Response.Headers["Strict-Transport-Security"] = "max-age=1"; } }')
    pages = ("var builder = WebApplication.CreateBuilder(args); builder.Services.AddRazorPages();\n"
             "var app = builder.Build(); app.UseHttpsRedirection(); app.UseRouting(); app.MapRazorPages(); app.Run();\n")
    assert run(csharp, tmp_path, "Program.cs", pages, {"SECURITY_HEADER_MISSING"}) == []


def test_js_headers_missing_and_present(tmp_path):
    html = ("const express = require('express'); const https = require('https');\nconst app = express();\n"
            "app.get('/', (req, res) => res.render('i'));\nhttps.createServer({}, app).listen(443);\n")
    f = js(tmp_path, html, "SECURITY_HEADER_MISSING")
    assert len(f) == 2
    assert js(tmp_path, html.replace("const app = express();", "const app = express(); app.use(require('helmet')());"),
              "SECURITY_HEADER_MISSING", name="b.js") == []
    api = "const express = require('express'); const app = express();\napp.get('/a', (req, res) => res.json({}));\n"
    assert js(tmp_path, api, "SECURITY_HEADER_MISSING", name="c.js") == []


@pytest.mark.parametrize("opts,n", [("frameguard: false", 1), ("hsts: false", 1), ("noSniff: false", 1),
                                    ("contentSecurityPolicy: false", 0), ("frameguard: { action: 'deny' }", 0),
                                    ("contentSecurityPolicy: { directives: {} }", 0), ("xssFilter: false", 0),
                                    ("hidePoweredBy: false", 0)])
def test_js_helmet_disabled(tmp_path, opts, n):
    code = f"const helmet = require('helmet'); app.use(helmet({{ {opts} }}));\n"
    assert len(js(tmp_path, code, "SECURITY_HEADER_DISABLED")) == n


def test_js_helmet_dev_switch_quiet(tmp_path):
    code = "app.use(helmet({ contentSecurityPolicy: process.env.NODE_ENV === 'production' ? undefined : false }));\n"
    assert js(tmp_path, code, "SECURITY_HEADER_DISABLED") == []


def test_js_frame_header_calls(tmp_path):
    bad = "app.get('/', (req, res) => { res.setHeader('X-Frame-Options', 'ALLOWALL'); res.removeHeader('X-Frame-Options'); });\n"
    ok = "app.get('/', (req, res) => { res.setHeader('X-Frame-Options', 'DENY'); res.removeHeader('X-Powered-By'); });\n"
    assert len(js(tmp_path, bad, "SECURITY_HEADER_DISABLED")) == 2
    assert js(tmp_path, ok, "SECURITY_HEADER_DISABLED", name="b.js") == []


