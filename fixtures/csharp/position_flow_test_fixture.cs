// FIXTURE-RULES: CMD_INJ, PATH_TRAVERSAL, SQL_INJ, OPEN_REDIRECT, SSRF, XSS_RAW_HTML
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.PositionFlow;

// The state at the sink decides: a clean reassignment AFTER the sink does not clear it, one BEFORE does.
public class PositionController : Controller
{
    [HttpGet("c1")] public string C1([FromQuery] string cmd) { Process.Start(cmd); cmd = "ls"; return cmd; } // EXPECT: CMD_INJ
    [HttpGet("c2")] public string C2([FromQuery] string cmd) { cmd = "ls"; Process.Start(cmd); return cmd; }
    [HttpGet("c3")] public string C3([FromQuery] string q) { var cmd = q; Process.Start(cmd); cmd = ""; return cmd; } // EXPECT: CMD_INJ
    [HttpGet("c4")] public string C4([FromQuery] string q) { var cmd = "ls"; Process.Start(cmd); cmd = q; return cmd; }
    [HttpGet("p1")] public string P1([FromQuery] string n) { var t = File.ReadAllText(n); n = "fixed.txt"; return t; } // EXPECT: PATH_TRAVERSAL
    [HttpGet("p2")] public string P2([FromQuery] string n) { n = "fixed.txt"; var t = File.ReadAllText(n); return t; }
    [HttpGet("s1")] public int S1([FromQuery] string id, SqlConnection db) { var sql = "select * from t where id='" + id + "'"; var c = new SqlCommand(sql, db); sql = "select 1"; return c.ExecuteNonQuery(); } // EXPECT: SQL_INJ
    [HttpGet("s2")] public int S2([FromQuery] string id, SqlConnection db) { var sql = "select 1"; sql = "select * from t where id=@id"; var c = new SqlCommand(sql, db); c.Parameters.AddWithValue("@id", id); return c.ExecuteNonQuery(); }
    [HttpGet("r1")] public IActionResult R1([FromQuery] string u) { var res = Redirect(u); u = "/"; return res; } // EXPECT: OPEN_REDIRECT
    [HttpGet("r2")] public IActionResult R2([FromQuery] string u) { u = "/"; return Redirect(u); }
    [HttpGet("h1")] public async System.Threading.Tasks.Task<string> H1([FromQuery] string u, HttpClient http) { var t = await http.GetStringAsync(u); u = "https://example.test/"; return t; } // EXPECT: SSRF
    [HttpGet("h2")] public async System.Threading.Tasks.Task<string> H2([FromQuery] string u, HttpClient http) { u = "https://example.test/"; return await http.GetStringAsync(u); }
    [HttpGet("x1")] public object X1([FromQuery] string m) { var h = new HtmlString(m); m = "safe"; return h; } // EXPECT: XSS_RAW_HTML
    [HttpGet("x2")] public object X2([FromQuery] string m) { m = "safe"; return new HtmlString(m); }

    // loop: the tainted value of the previous iteration reaches the sink even though the clean write comes later in the body
    [HttpGet("l1")] public void L1([FromQuery] string[] names) { var cmd = "ls"; foreach (var n in names) { Process.Start(cmd); cmd = n; } } // EXPECT: CMD_INJ
}
