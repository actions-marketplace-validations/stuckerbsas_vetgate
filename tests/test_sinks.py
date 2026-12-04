"""Missing sources / sinks: C# Response.Write + System.Web request accessors, Angular DomSanitizer bypass."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate.languages import csharp, nodejs  # noqa: E402


def _findings(pack, tmp_path, name: str, code: str) -> list[dict]:
    p = tmp_path / name
    p.write_text(code, encoding="utf-8")
    findings, _ = pack.analyze(p, p.read_bytes(), ["security"], {})
    return findings


def cs_rules(tmp_path, body: str, sev=("high", "medium")) -> set[str]:
    code = ("using System; using System.Web; using System.Data.SqlClient; using System.IO;\n"
            "public class Page : System.Web.UI.Page {\n  void Run(SqlConnection conn) {\n" + body + "\n  }\n}\n")
    return {f["rule"] for f in _findings(csharp, tmp_path, "P.cs", code) if f.get("severity", "medium") in sev}


# ------------------------------------------------------------------ C#: Response.Write sink
@pytest.mark.parametrize("stmt", [
    'Response.Write("Hello " + Request.QueryString["name"]);',
    'HttpContext.Current.Response.Write(Request.Form["bio"]);',
    'Response.Output.Write("<p>" + Request.Params["q"] + "</p>");',
    'string n = Request.Params.Get("n"); Response.Write(n);',
    'var n = Request["name"]; Response.Write($"<h1>{n}</h1>");',
    'Response.Write(Request.Cookies["theme"].Value);',
    'Response.Write(Request.ServerVariables["QUERY_STRING"]);',
    'Response.Write(Request.ServerVariables["SERVER_NAME"]);',
    'Response.Write(Request.ServerVariables["REMOTE_HOST"]);',
    'Response.Write(Request.ServerVariables["AUTH_USER"]);',
    'Response.Write(Request.ServerVariables["LOGON_USER"]);',
    'Response.Write(Request.ServerVariables["HTTP_REFERER"] + Request.ServerVariables["REMOTE_ADDR"]);',
    'Response.Write(Request.ServerVariables["REMOTE_ADDR"] + Request.QueryString["x"]);',
    'if (a) { Response.ContentType = "application/json"; } Response.Write(Request.QueryString["x"]);',
    'Response.Write(Request.QueryString["x"]); Response.ContentType = "application/json";',
    'Response.ContentType = "application/json"; Response.ContentType = "text/html"; Response.Write(Request.QueryString["x"]);',
    'var q = Request.Params["q"]; HttpResponse.Write(q);',
])
def test_response_write_flagged(tmp_path, stmt):
    assert "XSS_RAW_HTML" in cs_rules(tmp_path, "    " + stmt)


@pytest.mark.parametrize("stmt", [
    'Response.Write(HttpUtility.HtmlEncode(Request.QueryString["name"]));',
    'Response.Write("<p>" + System.Net.WebUtility.HtmlEncode(Request.Form["a"]) + "</p>");',
    'Response.Write(Microsoft.Security.Application.Encoder.HtmlEncode(Request.Params["a"]));',
    'Response.Write(Server.HtmlEncode(Request["a"]));',
    'var s = HttpUtility.HtmlEncode(Request.Params["a"]); Response.Write(s);',
    'Response.Write("static text");',
    'Response.Write(DateTime.Now.ToString());',
    'Response.Write(int.Parse(Request.QueryString["id"]));',
    'Response.ContentType = "application/json"; Response.Write(Request.QueryString["x"]);',
    'Response.Write(Request.ServerVariables["REMOTE_ADDR"]);',
    'Console.Write(Request.QueryString["x"]);',
    'writer.Write(Request.QueryString["x"]);',
])
def test_response_write_quiet(tmp_path, stmt):
    assert "XSS_RAW_HTML" not in cs_rules(tmp_path, "    " + stmt, sev=("high", "medium", "low"))


def test_response_write_html_encoder_default(tmp_path):
    code = ("using System.Text.Encodings.Web;\nclass C : Controller {\n"
            "  [HttpGet] public void Show([FromQuery] string name) {\n"
            "    Response.Write(HtmlEncoder.Default.Encode(name));\n"
            "    Response.Write(name);\n  }\n}\n")
    hits = [f["line"] for f in _findings(csharp, tmp_path, "H.cs", code) if f["rule"] == "XSS_RAW_HTML"]
    assert hits == [5]


# ------------------------------------------------------------------ C#: request-data sources
SINKS = {
    "SQL_INJ": 'new SqlCommand("SELECT * FROM T WHERE N = \'" + {src} + "\'", conn);',
    "PATH_TRAVERSAL": 'File.ReadAllText(Path.Combine("/data", {src}));',
    "CMD_INJ": 'System.Diagnostics.Process.Start("tool", {src});',
    "SSRF": 'new System.Net.WebClient().DownloadString({src});',
    "OPEN_REDIRECT": 'Response.Redirect({src});',
}
SOURCES = [
    'Request.Params["x"]',
    'Request.Params.Get("x")',
    'Request.QueryString.Get("x")',
    'Request.Form.Get("x")',
    'Request.ServerVariables["HTTP_REFERER"]',
    'Request.ServerVariables.Get("QUERY_STRING")',
    'Request.Cookies["c"].Value',
    'Request["x"]',
    'HttpContext.Current.Request.Params["x"]',
    'this.Request.Params["x"]',
]


@pytest.mark.parametrize("rule", sorted(SINKS))
@pytest.mark.parametrize("source", SOURCES)
def test_source_reaches_sinks(tmp_path, rule, source):
    direct = SINKS[rule].format(src=source)
    assert rule in cs_rules(tmp_path, "    " + direct)
    via_local = "    var v = " + source + ";\n    " + SINKS[rule].format(src="v")
    assert rule in cs_rules(tmp_path, via_local)


@pytest.mark.parametrize("source", [
    'Request.ServerVariables["REMOTE_ADDR"]',
    'Request.ServerVariables.Get("SERVER_PORT")',
    'Request.Params["x"].Length.ToString()',
    'int.Parse(Request.Params["x"]).ToString()',
    'Config.Params["x"]',
    'Settings["x"]',
])
def test_source_near_misses_quiet(tmp_path, source):
    for rule in ("SQL_INJ", "CMD_INJ", "PATH_TRAVERSAL"):
        body = "    var v = " + source + ";\n    " + SINKS[rule].format(src="v")
        assert rule not in cs_rules(tmp_path, body), rule


# ------------------------------------------------------------------ Angular DomSanitizer bypass
NG = """import {{ Component }} from '@angular/core';
import {{ ActivatedRoute }} from '@angular/router';
import {{ DomSanitizer }} from '@angular/platform-browser';
const STATIC_BANNER = '<b>hello</b>';
const GREETING = 'hi ' + 'there';
@Component({{ selector: 'x', template: '' }})
export class XComponent {{
  html: any;
  constructor(private route: ActivatedRoute, private sanitizer: DomSanitizer) {{}}
  run(input: string) {{
{body}
  }}
}}
"""


def ng(tmp_path, body: str) -> list[dict]:
    fs = _findings(nodejs, tmp_path, "x.component.ts", NG.format(body=body))
    return [f for f in fs if f["rule"] == "XSS_RAW_HTML"]


@pytest.mark.parametrize("variant", ["Html", "Script", "Style", "Url", "ResourceUrl"])
def test_angular_bypass_route_data_high(tmp_path, variant):
    hits = ng(tmp_path, f"    this.html = this.sanitizer.bypassSecurityTrust{variant}(this.route.snapshot.queryParams['q']);")
    assert [f["severity"] for f in hits] == ["high"]
    assert f"bypassSecurityTrust{variant}" in hits[0]["sink"]


@pytest.mark.parametrize("body", [
    "    const q = this.route.snapshot.paramMap.get('id');\n    this.html = this.sanitizer.bypassSecurityTrustHtml(`<p>${q}</p>`);",
    "    this.route.queryParams.subscribe(p => { this.html = this.sanitizer.bypassSecurityTrustHtml(p['q']); });",
    "    this.route.queryParams.subscribe(({ q }) => { this.html = this.sanitizer.bypassSecurityTrustUrl(q); });",
    "    this.route.params.pipe(map(p => p.id)).subscribe(id => { this.html = this.sanitizer.bypassSecurityTrustResourceUrl(id); });",
    "    this.html = this.sanitizer.bypassSecurityTrustHtml(window.location.hash.slice(1));",
])
def test_angular_bypass_taint_flows_high(tmp_path, body):
    assert {f["severity"] for f in ng(tmp_path, body)} == {"high"}


@pytest.mark.parametrize("body", [
    "    this.html = this.sanitizer.bypassSecurityTrustHtml(input);",
    "    this.html = this.sanitizer.bypassSecurityTrustUrl(this.api.link);",
])
def test_angular_bypass_unknown_value_is_low(tmp_path, body):
    assert {f["severity"] for f in ng(tmp_path, body)} == {"low"}


@pytest.mark.parametrize("body", [
    "    this.html = this.sanitizer.bypassSecurityTrustHtml('<b>static</b>');",
    "    this.html = this.sanitizer.bypassSecurityTrustHtml(`<b>static</b>`);",
    "    this.html = this.sanitizer.bypassSecurityTrustHtml(STATIC_BANNER);",
    "    this.html = this.sanitizer.bypassSecurityTrustStyle(GREETING + '!');",
    "    this.html = this.sanitizer.bypassSecurityTrustHtml(DOMPurify.sanitize(this.route.snapshot.queryParams['q']));",
    "    this.html = this.sanitizer.sanitize(1, this.route.snapshot.queryParams['q']);",
])
def test_angular_bypass_quiet(tmp_path, body):
    assert ng(tmp_path, body) == []


def test_angular_bypass_numeric_route_value_not_high(tmp_path):
    body = ("    const id = Number(this.route.snapshot.paramMap.get('id'));\n"
            "    this.html = this.sanitizer.bypassSecurityTrustUrl('/item/' + id);")
    assert "high" not in {f["severity"] for f in ng(tmp_path, body)}


# ------------------------------------------------------------------ Node: parseFromString is low, zip-slip reported once per flow
def _js(tmp_path, code: str, name: str = "t.js") -> list[dict]:
    return [f for f in _findings(nodejs, tmp_path, name, code) if f["rule"] in {"XSS_RAW_HTML", "PATH_TRAVERSAL"}]


@pytest.mark.parametrize("src", [
    "const t = document.location.search; new DOMParser().parseFromString(t, 'text/html');",
    "function f(dt) { const d = new DOMParser().parseFromString(dt.getData('text/html'), 'text/html'); use(d); }",
])
def test_parse_from_string_is_low(tmp_path, src):
    found = _js(tmp_path, src)
    assert found and all(f["severity"] == "low" for f in found)


def test_parse_from_string_literal_and_xml_quiet(tmp_path):
    assert not _js(tmp_path, "new DOMParser().parseFromString('<p>x</p>', 'text/html');")
    assert not _js(tmp_path, "new DOMParser().parseFromString(document.location.search, 'application/xml');")


def test_innerhtml_from_paste_still_high(tmp_path):
    found = _js(tmp_path, "function f(e) { el.innerHTML = e.clipboardData.getData('text/html'); }")
    assert any(f["severity"] == "high" for f in found)


ZIP_LOOP = """const fs = require('fs'); const path = require('path'); const AdmZip = require('adm-zip');
function x(z, d) { new AdmZip(z).getEntries().forEach((e) => {
  const full = path.join(d, e.entryName);
%s
}); }
"""


def test_zip_slip_one_finding_per_entry_flow(tmp_path):
    body = ("  fs.mkdirSync(path.dirname(full));\n  fs.writeFileSync(full, e.getData());\n  fs.chmodSync(full, 420);")
    found = [f for f in _js(tmp_path, ZIP_LOOP % body) if f["rule"] == "PATH_TRAVERSAL"]
    assert len(found) == 1 and found[0]["severity"] == "high"
    assert "Also written at line" in found[0]["reason"]


def test_zip_slip_two_loops_two_findings(tmp_path):
    one = ZIP_LOOP % "  fs.writeFileSync(full, e.getData());"
    code = one + one.split("\n", 1)[1].replace("function x", "function y")
    assert len([f for f in _js(tmp_path, code) if f["rule"] == "PATH_TRAVERSAL"]) == 2


def test_zip_slip_containment_check_silences(tmp_path):
    body = ("  if (!full.startsWith(path.resolve(d) + path.sep)) throw new Error('x');\n"
            "  fs.mkdirSync(path.dirname(full));\n  fs.writeFileSync(full, e.getData());")
    code = ZIP_LOOP.replace("path.join(d, e.entryName)", "path.resolve(d, e.entryName)") % body
    assert not _js(tmp_path, code)
