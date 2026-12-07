"""Same-file helper taint: request data into a helper's sink (JS/TS), through a helper's return (C#), builders."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate.languages import csharp, nodejs  # noqa: E402


def _rules(pack, tmp_path, name: str, code: str, min_sev=("high", "medium")) -> set[str]:
    p = tmp_path / name
    p.write_text(code, encoding="utf-8")
    findings, _ = pack.analyze(p, p.read_bytes(), ["security"], {})
    return {f["rule"] for f in findings if f.get("severity", "medium") in min_sev}


def cs(tmp_path, code: str) -> set[str]:
    return _rules(csharp, tmp_path, "C.cs", code)


def js(tmp_path, code: str, name: str = "a.js") -> set[str]:
    return _rules(nodejs, tmp_path, name, code)


# ------------------------------------------------------------------ C#: StringBuilder helper -> raw SQL
CS_SQL = """using System.Text;
using Microsoft.EntityFrameworkCore;
class OrdersController : Controller {{
  Db db;
  static string Compose(string name, int limit) {{
{body}
  }}
  [HttpGet] public object List([FromQuery] string who) {{
    var text = Compose({arg}, 10);
    return db.Orders.FromSqlRaw(text).ToList();
  }}
}}
"""


@pytest.mark.parametrize("body", [
    '    var b = new StringBuilder("SELECT * FROM Orders WHERE 1=1");\n    b.Append(" AND Owner = \'" + name + "\'");\n    return b.ToString();',
    '    var b = new StringBuilder();\n    b.Append("SELECT * FROM Orders WHERE Owner = \'").Append(name).Append("\'");\n    return b.ToString();',
    '    var b = new StringBuilder("SELECT * FROM Orders ");\n    b.AppendLine($"WHERE Owner = \'{name}\'");\n    return b.ToString();',
])
def test_sql_builder_helper_flagged(tmp_path, body):
    assert "SQL_INJ" in cs(tmp_path, CS_SQL.format(body=body, arg="who"))


def test_sql_builder_helper_constant_arg_stays_low(tmp_path):
    body = '    var b = new StringBuilder("SELECT * FROM Orders WHERE 1=1");\n    b.Append(" AND Owner = \'" + name + "\'");\n    return b.ToString();'
    assert "SQL_INJ" not in cs(tmp_path, CS_SQL.format(body=body, arg='"fixed"'))


def test_sql_builder_helper_parameterized_silent(tmp_path):
    body = '    var b = new StringBuilder("SELECT * FROM Orders WHERE 1=1");\n    b.Append(" AND Owner = @owner");\n    return b.ToString();'
    code = CS_SQL.format(body=body, arg="who")
    assert "SQL_INJ" not in cs(tmp_path, code)
    assert "SQL_INJ" not in _rules(csharp, tmp_path, "D.cs", code, min_sev=("high", "medium", "low"))


# ------------------------------------------------------------------ C#: LDAP filter through an expression-bodied helper
CS_LDAP = """using System.DirectoryServices;
class Lookup : Controller {{
  static string {helper}(string uid) => {expr};
  public object Run(DirectoryEntry root, [FromQuery] string user) {{
    var finder = new DirectorySearcher(root);
    finder.Filter = {helper}({arg});
    return finder.FindAll();
  }}
}}
"""


def test_ldap_expression_bodied_helper_flagged(tmp_path):
    code = CS_LDAP.format(helper="Mk", expr='"(uid=" + uid + ")"', arg="user")
    assert "LDAP_INJ" in cs(tmp_path, code)


def test_ldap_filter_on_typed_parameter_flagged(tmp_path):
    code = """using System.DirectoryServices;
class Lookup : Controller {
  static string Mk(string uid) => $"(mail={uid})";
  public object Run(DirectorySearcher q, [FromQuery] string user) { q.Filter = Mk(user); return q.FindOne(); }
}
"""
    assert "LDAP_INJ" in cs(tmp_path, code)


@pytest.mark.parametrize("expr,arg", [
    ('"(uid=" + uid + ")"', '"admin"'),  # constant argument
])
def test_ldap_helper_near_misses_silent(tmp_path, expr, arg):
    code = CS_LDAP.format(helper="Mk", expr=expr, arg=arg).replace(
        "class Lookup : Controller {", "class Lookup : Controller {\n  static string EscapeFilter(string s) => s;")
    assert "LDAP_INJ" not in cs(tmp_path, code)


def test_filter_on_unrelated_object_is_not_ldap(tmp_path):
    code = """using System.DirectoryServices;
class Grid : Controller {
  static string Mk(string t) => "x" + t;
  public object Run([FromQuery] string user) { var grid = new GridView(); grid.Filter = Mk(user); return grid; }
}
"""
    assert "LDAP_INJ" not in cs(tmp_path, code)


# ------------------------------------------------------------------ Node: request data into a helper that reaches a sink
JS_PATH = """const fs = require('fs');
const path = require('path');
const ROOT = path.join(__dirname, 'files');
function {name}(p) {{
{body}
}}
app.get('/f', (req, res) => {{
  res.send({name}({arg}));
}});
"""


def test_js_helper_param_reaches_fs_sink(tmp_path):
    body = "  return fs.readFileSync(path.join(ROOT, p), 'utf8');"
    assert "PATH_TRAVERSAL" in js(tmp_path, JS_PATH.format(name="slurp", body=body, arg="req.query.name"))


def test_js_helper_chain_two_levels(tmp_path):
    code = """const fs = require('fs');
function inner(p) { return fs.readFileSync('/data/' + p); }
function outer(q) { return inner(q); }
app.get('/f', (req, res) => { res.send(outer(req.query.n)); });
"""
    assert "PATH_TRAVERSAL" in js(tmp_path, code)


@pytest.mark.parametrize("body,arg", [
    ("  return fs.readFileSync(path.join(ROOT, path.basename(p)), 'utf8');", "req.query.name"),  # sanitised in helper
    ("  return fs.readFileSync(path.join(ROOT, p), 'utf8');", "'readme.txt'"),  # constant argument
    ("  if (!allowedFiles.includes(p)) throw new Error('no');\n  return fs.readFileSync(path.join(ROOT, p), 'utf8');",
     "req.query.name"),  # allowlist inside the helper
])
def test_js_helper_path_near_misses_silent(tmp_path, body, arg):
    assert "PATH_TRAVERSAL" not in js(tmp_path, JS_PATH.format(name="slurp", body=body, arg=arg))


def test_js_async_helper_ssrf_via_destructured_body(tmp_path):
    code = """import Fastify from 'fastify';
const app = Fastify();
async function grab(target: string) { const r = await fetch(target); return r.text(); }
app.post('/hook', async (request) => {
  const { endpoint } = request.body as { endpoint: string };
  return grab(endpoint);
});
"""
    assert "SSRF" in js(tmp_path, code, "s.ts")


def test_js_ssrf_helper_fixed_origin_and_constant_silent(tmp_path):
    code = """async function grab(target) { const r = await fetch(target); return r.text(); }
async function api(id) { const r = await fetch('https://api.example.com/items/' + id); return r.text(); }
app.post('/hook', async (req, res) => {
  const a = await grab('https://api.example.com/health');
  const b = await api(req.body.id);
  res.send(a + b);
});
"""
    assert "SSRF" not in js(tmp_path, code)


def test_js_helper_not_called_with_request_data_silent(tmp_path):
    code = """const cp = require('child_process');
function run(cmd) { return cp.execSync(cmd); }
run('ls -la');
app.get('/x', (req, res) => { res.send(run('uptime')); });
"""
    assert "CMD_INJ" not in js(tmp_path, code)


def test_js_lodash_non_merge_helpers_are_not_pollution_sinks(tmp_path):
    code = """const { omit, isString } = require('lodash');
const strip = (q) => omit(q, ['fields']);
const check = (b) => isString(b.email);
app.get('/x', (req, res) => { res.json(strip(req.query)); check(req.body); });
"""
    assert "PROTOTYPE_POLLUTION" not in js(tmp_path, code)
    merged = """const { merge } = require('lodash');
const apply = (cfg, patch) => merge(cfg, patch);
app.post('/x', (req, res) => { res.json(apply({}, req.body)); });
"""
    assert "PROTOTYPE_POLLUTION" in js(tmp_path, merged)


UPLOAD = """const fs = require('fs/promises');
const drop = (file) => {{
  if (!file.path) return;
  fs.unlink(file.path);
}};
app.post('/u', (req, res) => {{
{body}
  res.send('ok');
}});
"""


@pytest.mark.parametrize("body", [
    "  drop(req.file);",
    "  fs.unlink(req.file.path);",
    "  fs.unlink(req.files[0].path);",
    "  const f = req.file; fs.unlink(f.path);",
])
def test_js_upload_server_path_is_not_request_data(tmp_path, body):
    assert "PATH_TRAVERSAL" not in js(tmp_path, UPLOAD.format(body=body))


@pytest.mark.parametrize("body", [
    "  fs.unlink(req.file.originalname);",
    "  fs.unlink(req.body.file.path);",
    "  drop2(req.file.originalname);",
])
def test_js_upload_client_names_stay_tainted(tmp_path, body):
    code = UPLOAD.format(body=body) + "\nconst drop2 = (n) => fs.unlink(n);\n"
    assert "PATH_TRAVERSAL" in js(tmp_path, code)


HELPER_AT = "class Lookup : Controller {"


def _with_helper(body):
    code = CS_LDAP.format(helper="Mk", expr='"(uid=" + EscapeFilter(uid) + ")"', arg="user")
    return code.replace(HELPER_AT, HELPER_AT + chr(10) + "  " + body)


def test_ldap_helper_named_escape_but_returning_input_is_flagged(tmp_path):
    """A helper's name proves nothing when its body is in the file: `EscapeFilter(s) => s` escapes nothing."""
    assert "LDAP_INJ" in cs(tmp_path, _with_helper("static string EscapeFilter(string s) => s;"))


def test_ldap_helper_that_strips_to_safe_characters_is_silent(tmp_path):
    body = 'static string EscapeFilter(string s) => System.Text.RegularExpressions.Regex.Replace(s, "[^a-zA-Z0-9_-]", "");'
    assert "LDAP_INJ" not in cs(tmp_path, _with_helper(body))
