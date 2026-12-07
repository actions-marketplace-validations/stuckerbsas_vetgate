// FIXTURE-RULES: PATH_TRAVERSAL, SQL_INJ, CMD_INJ, OPEN_REDIRECT, SSRF
using System;
using System.Data.SqlClient;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.ValidationProof;

// A check protects only the sink class it is about, and only with positive proof.
[ApiController]
public class Proof : ControllerBase
{
    private const string Root = "/srv/data";
    private readonly HttpClient _http = new();
    private static readonly string[] Hosts = { "api.example.test" };

    // --- kinds: a path-prefix check says nothing about SQL / commands; IsLocalUrl nothing about paths
    [HttpGet("k1")]
    public IActionResult K1([FromQuery] string name)
    {
        var full = Path.GetFullPath(Path.Combine(Root, name));
        if (!full.StartsWith(Root + "/")) return BadRequest();
        var a = System.IO.File.ReadAllText(full);
        return Ok(new SqlCommand("select * from t where n='" + full + "'")); // EXPECT: SQL_INJ
    }

    [HttpGet("k2")]
    public IActionResult K2([FromQuery] string name)
    {
        var full = Path.GetFullPath(Path.Combine(Root, name));
        if (!full.StartsWith(Root + "/")) return BadRequest();
        Process.Start(full); // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("k3")]
    public IActionResult K3([FromQuery] string next)
    {
        if (!Url.IsLocalUrl(next)) return BadRequest();
        return Ok(System.IO.File.ReadAllText(next)); // EXPECT: PATH_TRAVERSAL
    }

    [HttpGet("k4")]
    public async System.Threading.Tasks.Task<IActionResult> K4([FromQuery] string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || Array.IndexOf(Hosts, u.Host) < 0) return BadRequest();
        return Ok(new SqlCommand("select * from t where u='" + url + "'")); // EXPECT: SQL_INJ
    }

    // --- what is validated: the subject, not the prefix / pattern; the prefix must be fixed by the code
    [HttpGet("s1")]
    public IActionResult S1([FromQuery] string name, [FromQuery] string prefix)
    {
        var full = Path.GetFullPath(Path.Combine(Root, name));
        if (!full.StartsWith(prefix)) return BadRequest();
        return Ok(System.IO.File.ReadAllText(full)); // EXPECT: PATH_TRAVERSAL
    }

    [HttpGet("s2")]
    public IActionResult S2([FromQuery] string name)
    {
        if (!name.StartsWith(Root)) return BadRequest();
        return Ok(System.IO.File.ReadAllText(name)); // EXPECT: PATH_TRAVERSAL
    }

    [HttpGet("s3")]
    public IActionResult S3([FromQuery] string id)
    {
        if (!Regex.IsMatch(id, "[a-z]+")) return BadRequest();
        return Ok(new SqlCommand("select * from t where id='" + id + "'")); // EXPECT: SQL_INJ
    }

    [HttpGet("s4")]
    public IActionResult S4([FromQuery] string id)
    {
        if (!Regex.IsMatch(id, "^[a-z/.]+$")) return BadRequest();
        return Ok(new SqlCommand("select * from t where id='" + id + "'")); // EXPECT: SQL_INJ
    }

    [HttpGet("s5")]
    public IActionResult S5([FromQuery] string id)
    {
        if (!Regex.IsMatch(id, "^[a-z0-9_-]+$")) return BadRequest();
        return Ok(System.IO.File.ReadAllText(Root + "/" + id) + Process.Start(id));
    }

    // --- helpers: the check must decide the result
    private bool Logs(string p) { var ok = p.StartsWith(Root); Console.WriteLine(ok); return true; }
    private bool Decides(string p) => Path.GetFullPath(p).StartsWith(Root + "/");

    [HttpGet("h1")]
    public IActionResult H1([FromQuery] string p)
    {
        if (!Logs(p)) return BadRequest();
        return Ok(System.IO.File.ReadAllText(p)); // EXPECT: PATH_TRAVERSAL
    }

    [HttpGet("h2")]
    public IActionResult H2([FromQuery] string p)
    {
        if (!Decides(p)) return BadRequest();
        return Ok(System.IO.File.ReadAllText(p));
    }

    // --- the failing branch must not fall through
    [HttpGet("b1")]
    public IActionResult B1([FromQuery] string p)
    {
        if (!Decides(p)) { Console.WriteLine("bad path"); }
        return Ok(System.IO.File.ReadAllText(p)); // EXPECT: PATH_TRAVERSAL
    }

    // --- writes between the check and the use cancel it (compound, out, redeclaration, deconstruction, foreach)
    [HttpGet("w1")]
    public IActionResult W1([FromQuery] string p, [FromQuery] string extra)
    {
        if (!Decides(p)) return BadRequest();
        p += extra;
        return Ok(System.IO.File.ReadAllText(p)); // EXPECT: PATH_TRAVERSAL
    }

    [HttpGet("w2")]
    public IActionResult W2([FromQuery] string p, [FromQuery] string raw)
    {
        if (!Decides(p)) return BadRequest();
        Fill(raw, out p);
        return Ok(System.IO.File.ReadAllText(p)); // EXPECT: PATH_TRAVERSAL
    }

    [HttpGet("w3")]
    public IActionResult W3([FromQuery] string p, [FromQuery] string raw)
    {
        if (!Decides(p)) return BadRequest();
        (p, _) = (raw, 1);
        return Ok(System.IO.File.ReadAllText(p)); // EXPECT: PATH_TRAVERSAL
    }

    [HttpGet("w4")]
    public IActionResult W4([FromQuery] string p, [FromQuery] string[] many)
    {
        if (!Decides(p)) return BadRequest();
        foreach (var q in many)
        {
            p = q;
            System.IO.File.ReadAllText(p); // EXPECT: PATH_TRAVERSAL
        }
        return Ok();
    }

    private static void Fill(string raw, out string target) { target = raw; }
}
