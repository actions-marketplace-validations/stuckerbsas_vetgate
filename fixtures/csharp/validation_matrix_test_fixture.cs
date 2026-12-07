// FIXTURE-RULES: CMD_INJ, PATH_TRAVERSAL, SQL_INJ, SSRF, OPEN_REDIRECT, XSS_RAW_HTML, LDAP_INJ
using System;
using System.Collections.Generic;
using System.Data.SqlClient;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.Net.Http;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.ValidationMatrix;

public enum Mode { Fast, Slow }

// Every standard validation against every sink class: a check that protects the sink class ends the flow, a check
// for another class does not. (Concatenated SQL stays a low-severity smell whatever validates it, so the general
// validations are not asserted against the SQL sink here.)
[ApiController]
public class Matrix : ControllerBase
{
    private static readonly HashSet<string> Allowed = new() { "alpha", "beta" };
    private static readonly HashSet<string> Hosts = new() { "api.example.test" };
    private readonly SqlConnection _c = new();
    private readonly HttpClient _http = new();

    [HttpGet("M_allowlist_cmd")] public void M_allowlist_cmd([FromQuery] string q) { if (!Allowed.Contains(q)) return; Process.Start(q); }
    [HttpGet("M_allowlist_path")] public void M_allowlist_path([FromQuery] string q) { if (!Allowed.Contains(q)) return; System.IO.File.ReadAllText(q); }
    [HttpGet("M_allowlist_ssrf")] public void M_allowlist_ssrf([FromQuery] string q) { if (!Allowed.Contains(q)) return; _http.GetStringAsync(q); }
    [HttpGet("M_allowlist_redir")] public void M_allowlist_redir([FromQuery] string q) { if (!Allowed.Contains(q)) return; Redirect(q); }
    [HttpGet("M_allowlist_xss")] public void M_allowlist_xss([FromQuery] string q) { if (!Allowed.Contains(q)) return; Response.Write("<p>" + q + "</p>"); }
    [HttpGet("M_allowlist_ldap")] public void M_allowlist_ldap([FromQuery] string q) { if (!Allowed.Contains(q)) return; new DirectorySearcher("(uid=" + q + ")"); }
    [HttpGet("M_regex_cmd")] public void M_regex_cmd([FromQuery] string q) { if (!Regex.IsMatch(q, "^[A-Za-z0-9_-]{1,20}$")) return; Process.Start(q); }
    [HttpGet("M_regex_path")] public void M_regex_path([FromQuery] string q) { if (!Regex.IsMatch(q, "^[A-Za-z0-9_-]{1,20}$")) return; System.IO.File.ReadAllText(q); }
    [HttpGet("M_regex_ssrf")] public void M_regex_ssrf([FromQuery] string q) { if (!Regex.IsMatch(q, "^[A-Za-z0-9_-]{1,20}$")) return; _http.GetStringAsync(q); }
    [HttpGet("M_regex_redir")] public void M_regex_redir([FromQuery] string q) { if (!Regex.IsMatch(q, "^[A-Za-z0-9_-]{1,20}$")) return; Redirect(q); }
    [HttpGet("M_regex_xss")] public void M_regex_xss([FromQuery] string q) { if (!Regex.IsMatch(q, "^[A-Za-z0-9_-]{1,20}$")) return; Response.Write("<p>" + q + "</p>"); }
    [HttpGet("M_regex_ldap")] public void M_regex_ldap([FromQuery] string q) { if (!Regex.IsMatch(q, "^[A-Za-z0-9_-]{1,20}$")) return; new DirectorySearcher("(uid=" + q + ")"); }
    [HttpGet("M_enum_cmd")] public void M_enum_cmd([FromQuery] string q) { if (!Enum.TryParse<Mode>(q, out var m)) return; Process.Start(m.ToString()); }
    [HttpGet("M_enum_path")] public void M_enum_path([FromQuery] string q) { if (!Enum.TryParse<Mode>(q, out var m)) return; System.IO.File.ReadAllText(m.ToString()); }
    [HttpGet("M_enum_ssrf")] public void M_enum_ssrf([FromQuery] string q) { if (!Enum.TryParse<Mode>(q, out var m)) return; _http.GetStringAsync(m.ToString()); }
    [HttpGet("M_enum_redir")] public void M_enum_redir([FromQuery] string q) { if (!Enum.TryParse<Mode>(q, out var m)) return; Redirect(m.ToString()); }
    [HttpGet("M_enum_xss")] public void M_enum_xss([FromQuery] string q) { if (!Enum.TryParse<Mode>(q, out var m)) return; Response.Write("<p>" + m.ToString() + "</p>"); }
    [HttpGet("M_enum_ldap")] public void M_enum_ldap([FromQuery] string q) { if (!Enum.TryParse<Mode>(q, out var m)) return; new DirectorySearcher("(uid=" + m.ToString() + ")"); }
    [HttpGet("M_guid_cmd")] public void M_guid_cmd([FromQuery] string q) { if (!Guid.TryParse(q, out var g)) return; Process.Start(g.ToString()); }
    [HttpGet("M_guid_path")] public void M_guid_path([FromQuery] string q) { if (!Guid.TryParse(q, out var g)) return; System.IO.File.ReadAllText(g.ToString()); }
    [HttpGet("M_guid_ssrf")] public void M_guid_ssrf([FromQuery] string q) { if (!Guid.TryParse(q, out var g)) return; _http.GetStringAsync(g.ToString()); }
    [HttpGet("M_guid_redir")] public void M_guid_redir([FromQuery] string q) { if (!Guid.TryParse(q, out var g)) return; Redirect(g.ToString()); }
    [HttpGet("M_guid_xss")] public void M_guid_xss([FromQuery] string q) { if (!Guid.TryParse(q, out var g)) return; Response.Write("<p>" + g.ToString() + "</p>"); }
    [HttpGet("M_guid_ldap")] public void M_guid_ldap([FromQuery] string q) { if (!Guid.TryParse(q, out var g)) return; new DirectorySearcher("(uid=" + g.ToString() + ")"); }
    [HttpGet("M_filename_cmd")] public void M_filename_cmd([FromQuery] string q) {  Process.Start(Path.GetFileName(q)); }  // EXPECT: CMD_INJ
    [HttpGet("M_filename_path")] public void M_filename_path([FromQuery] string q) {  System.IO.File.ReadAllText(Path.GetFileName(q)); }
    [HttpGet("M_filename_sql")] public void M_filename_sql([FromQuery] string q) {  new SqlCommand("select 1 from t where n='" + Path.GetFileName(q) + "'", _c).ExecuteScalar(); }  // EXPECT: SQL_INJ
    [HttpGet("M_filename_ssrf")] public void M_filename_ssrf([FromQuery] string q) {  _http.GetStringAsync(Path.GetFileName(q)); }
    [HttpGet("M_filename_redir")] public void M_filename_redir([FromQuery] string q) {  Redirect(Path.GetFileName(q)); }
    [HttpGet("M_filename_xss")] public void M_filename_xss([FromQuery] string q) {  Response.Write("<p>" + Path.GetFileName(q) + "</p>"); }  // EXPECT: XSS_RAW_HTML
    [HttpGet("M_filename_ldap")] public void M_filename_ldap([FromQuery] string q) {  new DirectorySearcher("(uid=" + Path.GetFileName(q) + ")"); }  // EXPECT: LDAP_INJ
    [HttpGet("M_encode_cmd")] public void M_encode_cmd([FromQuery] string q) {  Process.Start(HtmlEncoder.Default.Encode(q)); }  // EXPECT: CMD_INJ
    [HttpGet("M_encode_path")] public void M_encode_path([FromQuery] string q) {  System.IO.File.ReadAllText(HtmlEncoder.Default.Encode(q)); }  // EXPECT: PATH_TRAVERSAL
    [HttpGet("M_encode_sql")] public void M_encode_sql([FromQuery] string q) {  new SqlCommand("select 1 from t where n='" + HtmlEncoder.Default.Encode(q) + "'", _c).ExecuteScalar(); }  // EXPECT: SQL_INJ
    [HttpGet("M_encode_ssrf")] public void M_encode_ssrf([FromQuery] string q) {  _http.GetStringAsync(HtmlEncoder.Default.Encode(q)); }  // EXPECT: SSRF
    [HttpGet("M_encode_redir")] public void M_encode_redir([FromQuery] string q) {  Redirect(HtmlEncoder.Default.Encode(q)); }  // EXPECT: OPEN_REDIRECT
    [HttpGet("M_encode_xss")] public void M_encode_xss([FromQuery] string q) {  Response.Write("<p>" + HtmlEncoder.Default.Encode(q) + "</p>"); }
    [HttpGet("M_encode_ldap")] public void M_encode_ldap([FromQuery] string q) {  new DirectorySearcher("(uid=" + HtmlEncoder.Default.Encode(q) + ")"); }  // EXPECT: LDAP_INJ
    [HttpGet("M_urlenc_cmd")] public void M_urlenc_cmd([FromQuery] string q) {  Process.Start(Uri.EscapeDataString(q)); }
    [HttpGet("M_urlenc_path")] public void M_urlenc_path([FromQuery] string q) {  System.IO.File.ReadAllText(Uri.EscapeDataString(q)); }
    [HttpGet("M_urlenc_ssrf")] public void M_urlenc_ssrf([FromQuery] string q) {  _http.GetStringAsync(Uri.EscapeDataString(q)); }
    [HttpGet("M_urlenc_redir")] public void M_urlenc_redir([FromQuery] string q) {  Redirect(Uri.EscapeDataString(q)); }
    [HttpGet("M_urlenc_xss")] public void M_urlenc_xss([FromQuery] string q) {  Response.Write("<p>" + Uri.EscapeDataString(q) + "</p>"); }
    [HttpGet("M_urlenc_ldap")] public void M_urlenc_ldap([FromQuery] string q) {  new DirectorySearcher("(uid=" + Uri.EscapeDataString(q) + ")"); }
    [HttpGet("M_islocal_cmd")] public void M_islocal_cmd([FromQuery] string q) { if (!Url.IsLocalUrl(q)) return; Process.Start(q); }  // EXPECT: CMD_INJ
    [HttpGet("M_islocal_path")] public void M_islocal_path([FromQuery] string q) { if (!Url.IsLocalUrl(q)) return; System.IO.File.ReadAllText(q); }  // EXPECT: PATH_TRAVERSAL
    [HttpGet("M_islocal_sql")] public void M_islocal_sql([FromQuery] string q) { if (!Url.IsLocalUrl(q)) return; new SqlCommand("select 1 from t where n='" + q + "'", _c).ExecuteScalar(); }  // EXPECT: SQL_INJ
    [HttpGet("M_islocal_ssrf")] public void M_islocal_ssrf([FromQuery] string q) { if (!Url.IsLocalUrl(q)) return; _http.GetStringAsync(q); }  // EXPECT: SSRF
    [HttpGet("M_islocal_redir")] public void M_islocal_redir([FromQuery] string q) { if (!Url.IsLocalUrl(q)) return; Redirect(q); }
    [HttpGet("M_islocal_xss")] public void M_islocal_xss([FromQuery] string q) { if (!Url.IsLocalUrl(q)) return; Response.Write("<p>" + q + "</p>"); }  // EXPECT: XSS_RAW_HTML
    [HttpGet("M_islocal_ldap")] public void M_islocal_ldap([FromQuery] string q) { if (!Url.IsLocalUrl(q)) return; new DirectorySearcher("(uid=" + q + ")"); }  // EXPECT: LDAP_INJ
    [HttpGet("M_hostlist_cmd")] public void M_hostlist_cmd([FromQuery] string q) { if (!Uri.TryCreate(q, UriKind.Absolute, out var u) || !Hosts.Contains(u.Host)) return; Process.Start(q); }  // EXPECT: CMD_INJ
    [HttpGet("M_hostlist_path")] public void M_hostlist_path([FromQuery] string q) { if (!Uri.TryCreate(q, UriKind.Absolute, out var u) || !Hosts.Contains(u.Host)) return; System.IO.File.ReadAllText(q); }  // EXPECT: PATH_TRAVERSAL
    [HttpGet("M_hostlist_sql")] public void M_hostlist_sql([FromQuery] string q) { if (!Uri.TryCreate(q, UriKind.Absolute, out var u) || !Hosts.Contains(u.Host)) return; new SqlCommand("select 1 from t where n='" + q + "'", _c).ExecuteScalar(); }  // EXPECT: SQL_INJ
    [HttpGet("M_hostlist_ssrf")] public void M_hostlist_ssrf([FromQuery] string q) { if (!Uri.TryCreate(q, UriKind.Absolute, out var u) || !Hosts.Contains(u.Host)) return; _http.GetStringAsync(q); }
    [HttpGet("M_hostlist_redir")] public void M_hostlist_redir([FromQuery] string q) { if (!Uri.TryCreate(q, UriKind.Absolute, out var u) || !Hosts.Contains(u.Host)) return; Redirect(q); }
    [HttpGet("M_hostlist_xss")] public void M_hostlist_xss([FromQuery] string q) { if (!Uri.TryCreate(q, UriKind.Absolute, out var u) || !Hosts.Contains(u.Host)) return; Response.Write("<p>" + q + "</p>"); }  // EXPECT: XSS_RAW_HTML
    [HttpGet("M_hostlist_ldap")] public void M_hostlist_ldap([FromQuery] string q) { if (!Uri.TryCreate(q, UriKind.Absolute, out var u) || !Hosts.Contains(u.Host)) return; new DirectorySearcher("(uid=" + q + ")"); }  // EXPECT: LDAP_INJ
    [HttpGet("M_hosteq_cmd")] public void M_hosteq_cmd([FromQuery] string q) { var u = new Uri(q); if (u.Host != "api.example.test") return; Process.Start(q); }  // EXPECT: CMD_INJ
    [HttpGet("M_hosteq_path")] public void M_hosteq_path([FromQuery] string q) { var u = new Uri(q); if (u.Host != "api.example.test") return; System.IO.File.ReadAllText(q); }  // EXPECT: PATH_TRAVERSAL
    [HttpGet("M_hosteq_sql")] public void M_hosteq_sql([FromQuery] string q) { var u = new Uri(q); if (u.Host != "api.example.test") return; new SqlCommand("select 1 from t where n='" + q + "'", _c).ExecuteScalar(); }  // EXPECT: SQL_INJ
    [HttpGet("M_hosteq_ssrf")] public void M_hosteq_ssrf([FromQuery] string q) { var u = new Uri(q); if (u.Host != "api.example.test") return; _http.GetStringAsync(q); }
    [HttpGet("M_hosteq_redir")] public void M_hosteq_redir([FromQuery] string q) { var u = new Uri(q); if (u.Host != "api.example.test") return; Redirect(q); }
    [HttpGet("M_hosteq_xss")] public void M_hosteq_xss([FromQuery] string q) { var u = new Uri(q); if (u.Host != "api.example.test") return; Response.Write("<p>" + q + "</p>"); }  // EXPECT: XSS_RAW_HTML
    [HttpGet("M_hosteq_ldap")] public void M_hosteq_ldap([FromQuery] string q) { var u = new Uri(q); if (u.Host != "api.example.test") return; new DirectorySearcher("(uid=" + q + ")"); }  // EXPECT: LDAP_INJ
    [HttpGet("M_prefix_cmd")] public void M_prefix_cmd([FromQuery] string q) { if (!q.StartsWith("/srv/")) return; Process.Start(q); }  // EXPECT: CMD_INJ
    [HttpGet("M_prefix_path")] public void M_prefix_path([FromQuery] string q) { if (!q.StartsWith("/srv/")) return; System.IO.File.ReadAllText(q); }  // EXPECT: PATH_TRAVERSAL
    [HttpGet("M_prefix_sql")] public void M_prefix_sql([FromQuery] string q) { if (!q.StartsWith("/srv/")) return; new SqlCommand("select 1 from t where n='" + q + "'", _c).ExecuteScalar(); }  // EXPECT: SQL_INJ
    [HttpGet("M_prefix_ssrf")] public void M_prefix_ssrf([FromQuery] string q) { if (!q.StartsWith("/srv/")) return; _http.GetStringAsync(q); }  // EXPECT: SSRF
    [HttpGet("M_prefix_redir")] public void M_prefix_redir([FromQuery] string q) { if (!q.StartsWith("/srv/")) return; Redirect(q); }
    [HttpGet("M_prefix_xss")] public void M_prefix_xss([FromQuery] string q) { if (!q.StartsWith("/srv/")) return; Response.Write("<p>" + q + "</p>"); }  // EXPECT: XSS_RAW_HTML
    [HttpGet("M_prefix_ldap")] public void M_prefix_ldap([FromQuery] string q) { if (!q.StartsWith("/srv/")) return; new DirectorySearcher("(uid=" + q + ")"); }  // EXPECT: LDAP_INJ
}
