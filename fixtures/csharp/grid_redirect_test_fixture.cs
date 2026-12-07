// FIXTURE-RULES: OPEN_REDIRECT
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.GridRedirect;

public class Dto { public string Value { get; set; } }
public record Pair(string A, string B);

public class RedirectGrid : Controller
{

    [HttpGet("r1_s1a_prop")] public async Task<IActionResult> r1_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        Redirect(d.Value);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s1b_ctor")] public async Task<IActionResult> r1_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        Redirect(d.A);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s1c_propset")] public async Task<IActionResult> r1_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        Redirect(d.Value);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s2a_decon")] public async Task<IActionResult> r1_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        Redirect(a);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s2b_tuple")] public async Task<IActionResult> r1_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        Redirect(t.Item1);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s2c_named")] public async Task<IActionResult> r1_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        Redirect(a);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s3_field")] public async Task<IActionResult> r1_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r1_s3 = q;
        Run_r1_s3();
        return Ok();
    }
    private string _f_r1_s3;
    private void Run_r1_s3() { Redirect(_f_r1_s3);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r1_s3b_prop")] public async Task<IActionResult> r1_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r1 = q;
        Run_r1_s3b();
        return Ok();
    }
    private string Cur_r1 { get; set; }
    private void Run_r1_s3b() { Redirect(Cur_r1);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r1_s4a_helper1")] public async Task<IActionResult> r1_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(Id_r1(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Id_r1(string v) => v;

    [HttpGet("r1_s4b_helper2")] public async Task<IActionResult> r1_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(Outer_r1(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Inner_r1(string v) { return v; }
    private static string Outer_r1(string v) { var r = Inner_r1(v); return r; }

    [HttpGet("r1_s4c_helper_sink")] public async Task<IActionResult> r1_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r1(q);
        return Ok();
    }
    private void Do_r1(string v) { Redirect(v);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r1_s4d_helper_sink2")] public async Task<IActionResult> r1_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r1(q);
        return Ok();
    }
    private void Do2_r1(string v) { Redirect(v);  } // EXPECT: OPEN_REDIRECT
    private void Mid_r1(string v) { Do2_r1(v); }

    [HttpGet("r1_s4e_helper_wrap")] public async Task<IActionResult> r1_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(Wrap_r1(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Wrap_r1(string v) => v + "/w/";

    [HttpGet("r1_s5a_list")] public async Task<IActionResult> r1_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        Redirect(l[0]);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s5b_dict")] public async Task<IActionResult> r1_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        Redirect(m["k"]);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s5c_foreach")] public async Task<IActionResult> r1_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        Redirect(s);  // EXPECT: OPEN_REDIRECT
        }
        return Ok();
    }

    [HttpGet("r1_s5d_linq")] public async Task<IActionResult> r1_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(new[] { q }.First());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s5e_listinit")] public async Task<IActionResult> r1_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        Redirect(l.Last());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s6a_pluseq")] public async Task<IActionResult> r1_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = q;
        s += "/x";
        Redirect(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s6b_sb")] public async Task<IActionResult> r1_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append(q).Append("/x");
        Redirect(sb.ToString());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s6c_format")] public async Task<IActionResult> r1_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(string.Format("{0}/x", q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s6d_join")] public async Task<IActionResult> r1_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(string.Join("/", q, "x"));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s6e_interp")] public async Task<IActionResult> r1_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{q}/y";
        Redirect(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s6f_concat")] public async Task<IActionResult> r1_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat(q, "/x");
        Redirect(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s7a_func")] public async Task<IActionResult> r1_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Redirect(f(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s7b_taskrun")] public async Task<IActionResult> r1_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Redirect(q);  // EXPECT: OPEN_REDIRECT
        });
        return Ok();
    }

    [HttpGet("r1_s7c_await")] public async Task<IActionResult> r1_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s7d_action")] public async Task<IActionResult> r1_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Redirect(v);  }; // EXPECT: OPEN_REDIRECT
        act(q);
        return Ok();
    }

    [HttpGet("r1_s7e_local")] public async Task<IActionResult> r1_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Redirect(L(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s8a_ternary")] public async Task<IActionResult> r1_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s8b_coalesce")] public async Task<IActionResult> r1_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s8c_switch")] public async Task<IActionResult> r1_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s8d_ifelse")] public async Task<IActionResult> r1_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s9a_trim")] public async Task<IActionResult> r1_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(q.Trim());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s9b_lower")] public async Task<IActionResult> r1_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(q.ToLowerInvariant());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s9c_replace")] public async Task<IActionResult> r1_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(q.Replace("a", "b"));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s9d_substr")] public async Task<IActionResult> r1_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(q.Substring(1));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1_s9e_chain")] public async Task<IActionResult> r1_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(q.Trim().ToUpperInvariant().Normalize());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r1safe_s1a_prop")] public async Task<IActionResult> r1safe_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = "fixed" };
        Redirect(d.Value); 
        return Ok();
    }

    [HttpGet("r1safe_s1b_ctor")] public async Task<IActionResult> r1safe_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair("fixed", "k");
        Redirect(d.A); 
        return Ok();
    }

    [HttpGet("r1safe_s1c_propset")] public async Task<IActionResult> r1safe_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = "fixed";
        Redirect(d.Value); 
        return Ok();
    }

    [HttpGet("r1safe_s2a_decon")] public async Task<IActionResult> r1safe_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = ("fixed", "x");
        Redirect(a); 
        return Ok();
    }

    [HttpGet("r1safe_s2b_tuple")] public async Task<IActionResult> r1safe_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = ("fixed", 1);
        Redirect(t.Item1); 
        return Ok();
    }

    [HttpGet("r1safe_s2c_named")] public async Task<IActionResult> r1safe_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = ("fixed", "k");
        Redirect(a); 
        return Ok();
    }

    [HttpGet("r1safe_s3_field")] public async Task<IActionResult> r1safe_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r1safe_s3 = "fixed";
        Run_r1safe_s3();
        return Ok();
    }
    private string _f_r1safe_s3;
    private void Run_r1safe_s3() { Redirect(_f_r1safe_s3);  }

    [HttpGet("r1safe_s3b_prop")] public async Task<IActionResult> r1safe_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r1safe = "fixed";
        Run_r1safe_s3b();
        return Ok();
    }
    private string Cur_r1safe { get; set; }
    private void Run_r1safe_s3b() { Redirect(Cur_r1safe);  }

    [HttpGet("r1safe_s4a_helper1")] public async Task<IActionResult> r1safe_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(Id_r1safe("fixed")); 
        return Ok();
    }
    private static string Id_r1safe(string v) => v;

    [HttpGet("r1safe_s4b_helper2")] public async Task<IActionResult> r1safe_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(Outer_r1safe("fixed")); 
        return Ok();
    }
    private static string Inner_r1safe(string v) { return v; }
    private static string Outer_r1safe(string v) { var r = Inner_r1safe(v); return r; }

    [HttpGet("r1safe_s4c_helper_sink")] public async Task<IActionResult> r1safe_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r1safe("fixed");
        return Ok();
    }
    private void Do_r1safe(string v) { Redirect(v);  }

    [HttpGet("r1safe_s4d_helper_sink2")] public async Task<IActionResult> r1safe_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r1safe("fixed");
        return Ok();
    }
    private void Do2_r1safe(string v) { Redirect(v);  }
    private void Mid_r1safe(string v) { Do2_r1safe(v); }

    [HttpGet("r1safe_s4e_helper_wrap")] public async Task<IActionResult> r1safe_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(Wrap_r1safe("fixed")); 
        return Ok();
    }
    private static string Wrap_r1safe(string v) => v + "/w/";

    [HttpGet("r1safe_s5a_list")] public async Task<IActionResult> r1safe_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add("fixed");
        Redirect(l[0]); 
        return Ok();
    }

    [HttpGet("r1safe_s5b_dict")] public async Task<IActionResult> r1safe_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = "fixed";
        Redirect(m["k"]); 
        return Ok();
    }

    [HttpGet("r1safe_s5c_foreach")] public async Task<IActionResult> r1safe_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { "fixed" }) {
        Redirect(s); 
        }
        return Ok();
    }

    [HttpGet("r1safe_s5d_linq")] public async Task<IActionResult> r1safe_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(new[] { "fixed" }.First()); 
        return Ok();
    }

    [HttpGet("r1safe_s5e_listinit")] public async Task<IActionResult> r1safe_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", "fixed" };
        Redirect(l.Last()); 
        return Ok();
    }

    [HttpGet("r1safe_s6a_pluseq")] public async Task<IActionResult> r1safe_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "fixed";
        s += "/x";
        Redirect(s); 
        return Ok();
    }

    [HttpGet("r1safe_s6b_sb")] public async Task<IActionResult> r1safe_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("fixed").Append("/x");
        Redirect(sb.ToString()); 
        return Ok();
    }

    [HttpGet("r1safe_s6c_format")] public async Task<IActionResult> r1safe_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(string.Format("{0}/x", "fixed")); 
        return Ok();
    }

    [HttpGet("r1safe_s6d_join")] public async Task<IActionResult> r1safe_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(string.Join("/", "fixed", "x")); 
        return Ok();
    }

    [HttpGet("r1safe_s6e_interp")] public async Task<IActionResult> r1safe_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{"fixed"}/y";
        Redirect(s); 
        return Ok();
    }

    [HttpGet("r1safe_s6f_concat")] public async Task<IActionResult> r1safe_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("fixed", "/x");
        Redirect(s); 
        return Ok();
    }

    [HttpGet("r1safe_s7a_func")] public async Task<IActionResult> r1safe_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Redirect(f("fixed")); 
        return Ok();
    }

    [HttpGet("r1safe_s7b_taskrun")] public async Task<IActionResult> r1safe_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Redirect("fixed"); 
        });
        return Ok();
    }

    [HttpGet("r1safe_s7c_await")] public async Task<IActionResult> r1safe_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult("fixed");
        Redirect(v); 
        return Ok();
    }

    [HttpGet("r1safe_s7d_action")] public async Task<IActionResult> r1safe_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Redirect(v);  };
        act("fixed");
        return Ok();
    }

    [HttpGet("r1safe_s7e_local")] public async Task<IActionResult> r1safe_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Redirect(L("fixed")); 
        return Ok();
    }

    [HttpGet("r1safe_s8a_ternary")] public async Task<IActionResult> r1safe_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? "fixed" : "x";
        Redirect(v); 
        return Ok();
    }

    [HttpGet("r1safe_s8b_coalesce")] public async Task<IActionResult> r1safe_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = "fixed" ?? "d";
        Redirect(v); 
        return Ok();
    }

    [HttpGet("r1safe_s8c_switch")] public async Task<IActionResult> r1safe_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => "fixed", _ => "x" };
        Redirect(v); 
        return Ok();
    }

    [HttpGet("r1safe_s8d_ifelse")] public async Task<IActionResult> r1safe_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = "fixed"; } else { v = "x"; }
        Redirect(v); 
        return Ok();
    }

    [HttpGet("r1safe_s9a_trim")] public async Task<IActionResult> r1safe_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect("fixed".Trim()); 
        return Ok();
    }

    [HttpGet("r1safe_s9b_lower")] public async Task<IActionResult> r1safe_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect("fixed".ToLowerInvariant()); 
        return Ok();
    }

    [HttpGet("r1safe_s9c_replace")] public async Task<IActionResult> r1safe_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect("fixed".Replace("a", "b")); 
        return Ok();
    }

    [HttpGet("r1safe_s9d_substr")] public async Task<IActionResult> r1safe_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect("fixed".Substring(1)); 
        return Ok();
    }

    [HttpGet("r1safe_s9e_chain")] public async Task<IActionResult> r1safe_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect("fixed".Trim().ToUpperInvariant().Normalize()); 
        return Ok();
    }

    [HttpGet("r2_s1a_prop")] public async Task<IActionResult> r2_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        RedirectPermanent(d.Value);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s1b_ctor")] public async Task<IActionResult> r2_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        RedirectPermanent(d.A);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s1c_propset")] public async Task<IActionResult> r2_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        RedirectPermanent(d.Value);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s2a_decon")] public async Task<IActionResult> r2_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        RedirectPermanent(a);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s2b_tuple")] public async Task<IActionResult> r2_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        RedirectPermanent(t.Item1);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s2c_named")] public async Task<IActionResult> r2_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        RedirectPermanent(a);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s3_field")] public async Task<IActionResult> r2_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r2_s3 = q;
        Run_r2_s3();
        return Ok();
    }
    private string _f_r2_s3;
    private void Run_r2_s3() { RedirectPermanent(_f_r2_s3);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r2_s3b_prop")] public async Task<IActionResult> r2_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r2 = q;
        Run_r2_s3b();
        return Ok();
    }
    private string Cur_r2 { get; set; }
    private void Run_r2_s3b() { RedirectPermanent(Cur_r2);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r2_s4a_helper1")] public async Task<IActionResult> r2_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(Id_r2(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Id_r2(string v) => v;

    [HttpGet("r2_s4b_helper2")] public async Task<IActionResult> r2_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(Outer_r2(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Inner_r2(string v) { return v; }
    private static string Outer_r2(string v) { var r = Inner_r2(v); return r; }

    [HttpGet("r2_s4c_helper_sink")] public async Task<IActionResult> r2_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r2(q);
        return Ok();
    }
    private void Do_r2(string v) { RedirectPermanent(v);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r2_s4d_helper_sink2")] public async Task<IActionResult> r2_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r2(q);
        return Ok();
    }
    private void Do2_r2(string v) { RedirectPermanent(v);  } // EXPECT: OPEN_REDIRECT
    private void Mid_r2(string v) { Do2_r2(v); }

    [HttpGet("r2_s4e_helper_wrap")] public async Task<IActionResult> r2_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(Wrap_r2(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Wrap_r2(string v) => v + "/w/";

    [HttpGet("r2_s5a_list")] public async Task<IActionResult> r2_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        RedirectPermanent(l[0]);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s5b_dict")] public async Task<IActionResult> r2_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        RedirectPermanent(m["k"]);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s5c_foreach")] public async Task<IActionResult> r2_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        RedirectPermanent(s);  // EXPECT: OPEN_REDIRECT
        }
        return Ok();
    }

    [HttpGet("r2_s5d_linq")] public async Task<IActionResult> r2_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(new[] { q }.First());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s5e_listinit")] public async Task<IActionResult> r2_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        RedirectPermanent(l.Last());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s6a_pluseq")] public async Task<IActionResult> r2_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = q;
        s += "/x";
        RedirectPermanent(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s6b_sb")] public async Task<IActionResult> r2_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append(q).Append("/x");
        RedirectPermanent(sb.ToString());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s6c_format")] public async Task<IActionResult> r2_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(string.Format("{0}/x", q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s6d_join")] public async Task<IActionResult> r2_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(string.Join("/", q, "x"));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s6e_interp")] public async Task<IActionResult> r2_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{q}/y";
        RedirectPermanent(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s6f_concat")] public async Task<IActionResult> r2_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat(q, "/x");
        RedirectPermanent(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s7a_func")] public async Task<IActionResult> r2_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        RedirectPermanent(f(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s7b_taskrun")] public async Task<IActionResult> r2_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        RedirectPermanent(q);  // EXPECT: OPEN_REDIRECT
        });
        return Ok();
    }

    [HttpGet("r2_s7c_await")] public async Task<IActionResult> r2_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        RedirectPermanent(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s7d_action")] public async Task<IActionResult> r2_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { RedirectPermanent(v);  }; // EXPECT: OPEN_REDIRECT
        act(q);
        return Ok();
    }

    [HttpGet("r2_s7e_local")] public async Task<IActionResult> r2_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        RedirectPermanent(L(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s8a_ternary")] public async Task<IActionResult> r2_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        RedirectPermanent(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s8b_coalesce")] public async Task<IActionResult> r2_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        RedirectPermanent(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s8c_switch")] public async Task<IActionResult> r2_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        RedirectPermanent(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s8d_ifelse")] public async Task<IActionResult> r2_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        RedirectPermanent(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s9a_trim")] public async Task<IActionResult> r2_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(q.Trim());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s9b_lower")] public async Task<IActionResult> r2_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(q.ToLowerInvariant());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s9c_replace")] public async Task<IActionResult> r2_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(q.Replace("a", "b"));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s9d_substr")] public async Task<IActionResult> r2_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(q.Substring(1));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2_s9e_chain")] public async Task<IActionResult> r2_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(q.Trim().ToUpperInvariant().Normalize());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r2safe_s1a_prop")] public async Task<IActionResult> r2safe_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = "fixed" };
        RedirectPermanent(d.Value); 
        return Ok();
    }

    [HttpGet("r2safe_s1b_ctor")] public async Task<IActionResult> r2safe_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair("fixed", "k");
        RedirectPermanent(d.A); 
        return Ok();
    }

    [HttpGet("r2safe_s1c_propset")] public async Task<IActionResult> r2safe_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = "fixed";
        RedirectPermanent(d.Value); 
        return Ok();
    }

    [HttpGet("r2safe_s2a_decon")] public async Task<IActionResult> r2safe_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = ("fixed", "x");
        RedirectPermanent(a); 
        return Ok();
    }

    [HttpGet("r2safe_s2b_tuple")] public async Task<IActionResult> r2safe_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = ("fixed", 1);
        RedirectPermanent(t.Item1); 
        return Ok();
    }

    [HttpGet("r2safe_s2c_named")] public async Task<IActionResult> r2safe_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = ("fixed", "k");
        RedirectPermanent(a); 
        return Ok();
    }

    [HttpGet("r2safe_s3_field")] public async Task<IActionResult> r2safe_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r2safe_s3 = "fixed";
        Run_r2safe_s3();
        return Ok();
    }
    private string _f_r2safe_s3;
    private void Run_r2safe_s3() { RedirectPermanent(_f_r2safe_s3);  }

    [HttpGet("r2safe_s3b_prop")] public async Task<IActionResult> r2safe_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r2safe = "fixed";
        Run_r2safe_s3b();
        return Ok();
    }
    private string Cur_r2safe { get; set; }
    private void Run_r2safe_s3b() { RedirectPermanent(Cur_r2safe);  }

    [HttpGet("r2safe_s4a_helper1")] public async Task<IActionResult> r2safe_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(Id_r2safe("fixed")); 
        return Ok();
    }
    private static string Id_r2safe(string v) => v;

    [HttpGet("r2safe_s4b_helper2")] public async Task<IActionResult> r2safe_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(Outer_r2safe("fixed")); 
        return Ok();
    }
    private static string Inner_r2safe(string v) { return v; }
    private static string Outer_r2safe(string v) { var r = Inner_r2safe(v); return r; }

    [HttpGet("r2safe_s4c_helper_sink")] public async Task<IActionResult> r2safe_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r2safe("fixed");
        return Ok();
    }
    private void Do_r2safe(string v) { RedirectPermanent(v);  }

    [HttpGet("r2safe_s4d_helper_sink2")] public async Task<IActionResult> r2safe_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r2safe("fixed");
        return Ok();
    }
    private void Do2_r2safe(string v) { RedirectPermanent(v);  }
    private void Mid_r2safe(string v) { Do2_r2safe(v); }

    [HttpGet("r2safe_s4e_helper_wrap")] public async Task<IActionResult> r2safe_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(Wrap_r2safe("fixed")); 
        return Ok();
    }
    private static string Wrap_r2safe(string v) => v + "/w/";

    [HttpGet("r2safe_s5a_list")] public async Task<IActionResult> r2safe_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add("fixed");
        RedirectPermanent(l[0]); 
        return Ok();
    }

    [HttpGet("r2safe_s5b_dict")] public async Task<IActionResult> r2safe_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = "fixed";
        RedirectPermanent(m["k"]); 
        return Ok();
    }

    [HttpGet("r2safe_s5c_foreach")] public async Task<IActionResult> r2safe_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { "fixed" }) {
        RedirectPermanent(s); 
        }
        return Ok();
    }

    [HttpGet("r2safe_s5d_linq")] public async Task<IActionResult> r2safe_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(new[] { "fixed" }.First()); 
        return Ok();
    }

    [HttpGet("r2safe_s5e_listinit")] public async Task<IActionResult> r2safe_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", "fixed" };
        RedirectPermanent(l.Last()); 
        return Ok();
    }

    [HttpGet("r2safe_s6a_pluseq")] public async Task<IActionResult> r2safe_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "fixed";
        s += "/x";
        RedirectPermanent(s); 
        return Ok();
    }

    [HttpGet("r2safe_s6b_sb")] public async Task<IActionResult> r2safe_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("fixed").Append("/x");
        RedirectPermanent(sb.ToString()); 
        return Ok();
    }

    [HttpGet("r2safe_s6c_format")] public async Task<IActionResult> r2safe_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(string.Format("{0}/x", "fixed")); 
        return Ok();
    }

    [HttpGet("r2safe_s6d_join")] public async Task<IActionResult> r2safe_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent(string.Join("/", "fixed", "x")); 
        return Ok();
    }

    [HttpGet("r2safe_s6e_interp")] public async Task<IActionResult> r2safe_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{"fixed"}/y";
        RedirectPermanent(s); 
        return Ok();
    }

    [HttpGet("r2safe_s6f_concat")] public async Task<IActionResult> r2safe_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("fixed", "/x");
        RedirectPermanent(s); 
        return Ok();
    }

    [HttpGet("r2safe_s7a_func")] public async Task<IActionResult> r2safe_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        RedirectPermanent(f("fixed")); 
        return Ok();
    }

    [HttpGet("r2safe_s7b_taskrun")] public async Task<IActionResult> r2safe_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        RedirectPermanent("fixed"); 
        });
        return Ok();
    }

    [HttpGet("r2safe_s7c_await")] public async Task<IActionResult> r2safe_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult("fixed");
        RedirectPermanent(v); 
        return Ok();
    }

    [HttpGet("r2safe_s7d_action")] public async Task<IActionResult> r2safe_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { RedirectPermanent(v);  };
        act("fixed");
        return Ok();
    }

    [HttpGet("r2safe_s7e_local")] public async Task<IActionResult> r2safe_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        RedirectPermanent(L("fixed")); 
        return Ok();
    }

    [HttpGet("r2safe_s8a_ternary")] public async Task<IActionResult> r2safe_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? "fixed" : "x";
        RedirectPermanent(v); 
        return Ok();
    }

    [HttpGet("r2safe_s8b_coalesce")] public async Task<IActionResult> r2safe_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = "fixed" ?? "d";
        RedirectPermanent(v); 
        return Ok();
    }

    [HttpGet("r2safe_s8c_switch")] public async Task<IActionResult> r2safe_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => "fixed", _ => "x" };
        RedirectPermanent(v); 
        return Ok();
    }

    [HttpGet("r2safe_s8d_ifelse")] public async Task<IActionResult> r2safe_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = "fixed"; } else { v = "x"; }
        RedirectPermanent(v); 
        return Ok();
    }

    [HttpGet("r2safe_s9a_trim")] public async Task<IActionResult> r2safe_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent("fixed".Trim()); 
        return Ok();
    }

    [HttpGet("r2safe_s9b_lower")] public async Task<IActionResult> r2safe_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent("fixed".ToLowerInvariant()); 
        return Ok();
    }

    [HttpGet("r2safe_s9c_replace")] public async Task<IActionResult> r2safe_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent("fixed".Replace("a", "b")); 
        return Ok();
    }

    [HttpGet("r2safe_s9d_substr")] public async Task<IActionResult> r2safe_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent("fixed".Substring(1)); 
        return Ok();
    }

    [HttpGet("r2safe_s9e_chain")] public async Task<IActionResult> r2safe_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectPermanent("fixed".Trim().ToUpperInvariant().Normalize()); 
        return Ok();
    }

    [HttpGet("r3_s1a_prop")] public async Task<IActionResult> r3_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        Results.Redirect(d.Value);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s1b_ctor")] public async Task<IActionResult> r3_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        Results.Redirect(d.A);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s1c_propset")] public async Task<IActionResult> r3_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        Results.Redirect(d.Value);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s2a_decon")] public async Task<IActionResult> r3_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        Results.Redirect(a);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s2b_tuple")] public async Task<IActionResult> r3_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        Results.Redirect(t.Item1);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s2c_named")] public async Task<IActionResult> r3_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        Results.Redirect(a);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s3_field")] public async Task<IActionResult> r3_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r3_s3 = q;
        Run_r3_s3();
        return Ok();
    }
    private string _f_r3_s3;
    private void Run_r3_s3() { Results.Redirect(_f_r3_s3);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r3_s3b_prop")] public async Task<IActionResult> r3_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r3 = q;
        Run_r3_s3b();
        return Ok();
    }
    private string Cur_r3 { get; set; }
    private void Run_r3_s3b() { Results.Redirect(Cur_r3);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r3_s4a_helper1")] public async Task<IActionResult> r3_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(Id_r3(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Id_r3(string v) => v;

    [HttpGet("r3_s4b_helper2")] public async Task<IActionResult> r3_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(Outer_r3(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Inner_r3(string v) { return v; }
    private static string Outer_r3(string v) { var r = Inner_r3(v); return r; }

    [HttpGet("r3_s4c_helper_sink")] public async Task<IActionResult> r3_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r3(q);
        return Ok();
    }
    private void Do_r3(string v) { Results.Redirect(v);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r3_s4d_helper_sink2")] public async Task<IActionResult> r3_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r3(q);
        return Ok();
    }
    private void Do2_r3(string v) { Results.Redirect(v);  } // EXPECT: OPEN_REDIRECT
    private void Mid_r3(string v) { Do2_r3(v); }

    [HttpGet("r3_s4e_helper_wrap")] public async Task<IActionResult> r3_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(Wrap_r3(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Wrap_r3(string v) => v + "/w/";

    [HttpGet("r3_s5a_list")] public async Task<IActionResult> r3_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        Results.Redirect(l[0]);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s5b_dict")] public async Task<IActionResult> r3_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        Results.Redirect(m["k"]);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s5c_foreach")] public async Task<IActionResult> r3_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        Results.Redirect(s);  // EXPECT: OPEN_REDIRECT
        }
        return Ok();
    }

    [HttpGet("r3_s5d_linq")] public async Task<IActionResult> r3_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(new[] { q }.First());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s5e_listinit")] public async Task<IActionResult> r3_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        Results.Redirect(l.Last());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s6a_pluseq")] public async Task<IActionResult> r3_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = q;
        s += "/x";
        Results.Redirect(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s6b_sb")] public async Task<IActionResult> r3_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append(q).Append("/x");
        Results.Redirect(sb.ToString());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s6c_format")] public async Task<IActionResult> r3_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(string.Format("{0}/x", q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s6d_join")] public async Task<IActionResult> r3_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(string.Join("/", q, "x"));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s6e_interp")] public async Task<IActionResult> r3_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{q}/y";
        Results.Redirect(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s6f_concat")] public async Task<IActionResult> r3_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat(q, "/x");
        Results.Redirect(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s7a_func")] public async Task<IActionResult> r3_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Results.Redirect(f(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s7b_taskrun")] public async Task<IActionResult> r3_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Results.Redirect(q);  // EXPECT: OPEN_REDIRECT
        });
        return Ok();
    }

    [HttpGet("r3_s7c_await")] public async Task<IActionResult> r3_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        Results.Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s7d_action")] public async Task<IActionResult> r3_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Results.Redirect(v);  }; // EXPECT: OPEN_REDIRECT
        act(q);
        return Ok();
    }

    [HttpGet("r3_s7e_local")] public async Task<IActionResult> r3_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Results.Redirect(L(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s8a_ternary")] public async Task<IActionResult> r3_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        Results.Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s8b_coalesce")] public async Task<IActionResult> r3_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        Results.Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s8c_switch")] public async Task<IActionResult> r3_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        Results.Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s8d_ifelse")] public async Task<IActionResult> r3_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        Results.Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s9a_trim")] public async Task<IActionResult> r3_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(q.Trim());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s9b_lower")] public async Task<IActionResult> r3_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(q.ToLowerInvariant());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s9c_replace")] public async Task<IActionResult> r3_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(q.Replace("a", "b"));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s9d_substr")] public async Task<IActionResult> r3_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(q.Substring(1));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3_s9e_chain")] public async Task<IActionResult> r3_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(q.Trim().ToUpperInvariant().Normalize());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r3safe_s1a_prop")] public async Task<IActionResult> r3safe_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = "fixed" };
        Results.Redirect(d.Value); 
        return Ok();
    }

    [HttpGet("r3safe_s1b_ctor")] public async Task<IActionResult> r3safe_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair("fixed", "k");
        Results.Redirect(d.A); 
        return Ok();
    }

    [HttpGet("r3safe_s1c_propset")] public async Task<IActionResult> r3safe_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = "fixed";
        Results.Redirect(d.Value); 
        return Ok();
    }

    [HttpGet("r3safe_s2a_decon")] public async Task<IActionResult> r3safe_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = ("fixed", "x");
        Results.Redirect(a); 
        return Ok();
    }

    [HttpGet("r3safe_s2b_tuple")] public async Task<IActionResult> r3safe_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = ("fixed", 1);
        Results.Redirect(t.Item1); 
        return Ok();
    }

    [HttpGet("r3safe_s2c_named")] public async Task<IActionResult> r3safe_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = ("fixed", "k");
        Results.Redirect(a); 
        return Ok();
    }

    [HttpGet("r3safe_s3_field")] public async Task<IActionResult> r3safe_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r3safe_s3 = "fixed";
        Run_r3safe_s3();
        return Ok();
    }
    private string _f_r3safe_s3;
    private void Run_r3safe_s3() { Results.Redirect(_f_r3safe_s3);  }

    [HttpGet("r3safe_s3b_prop")] public async Task<IActionResult> r3safe_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r3safe = "fixed";
        Run_r3safe_s3b();
        return Ok();
    }
    private string Cur_r3safe { get; set; }
    private void Run_r3safe_s3b() { Results.Redirect(Cur_r3safe);  }

    [HttpGet("r3safe_s4a_helper1")] public async Task<IActionResult> r3safe_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(Id_r3safe("fixed")); 
        return Ok();
    }
    private static string Id_r3safe(string v) => v;

    [HttpGet("r3safe_s4b_helper2")] public async Task<IActionResult> r3safe_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(Outer_r3safe("fixed")); 
        return Ok();
    }
    private static string Inner_r3safe(string v) { return v; }
    private static string Outer_r3safe(string v) { var r = Inner_r3safe(v); return r; }

    [HttpGet("r3safe_s4c_helper_sink")] public async Task<IActionResult> r3safe_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r3safe("fixed");
        return Ok();
    }
    private void Do_r3safe(string v) { Results.Redirect(v);  }

    [HttpGet("r3safe_s4d_helper_sink2")] public async Task<IActionResult> r3safe_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r3safe("fixed");
        return Ok();
    }
    private void Do2_r3safe(string v) { Results.Redirect(v);  }
    private void Mid_r3safe(string v) { Do2_r3safe(v); }

    [HttpGet("r3safe_s4e_helper_wrap")] public async Task<IActionResult> r3safe_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(Wrap_r3safe("fixed")); 
        return Ok();
    }
    private static string Wrap_r3safe(string v) => v + "/w/";

    [HttpGet("r3safe_s5a_list")] public async Task<IActionResult> r3safe_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add("fixed");
        Results.Redirect(l[0]); 
        return Ok();
    }

    [HttpGet("r3safe_s5b_dict")] public async Task<IActionResult> r3safe_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = "fixed";
        Results.Redirect(m["k"]); 
        return Ok();
    }

    [HttpGet("r3safe_s5c_foreach")] public async Task<IActionResult> r3safe_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { "fixed" }) {
        Results.Redirect(s); 
        }
        return Ok();
    }

    [HttpGet("r3safe_s5d_linq")] public async Task<IActionResult> r3safe_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(new[] { "fixed" }.First()); 
        return Ok();
    }

    [HttpGet("r3safe_s5e_listinit")] public async Task<IActionResult> r3safe_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", "fixed" };
        Results.Redirect(l.Last()); 
        return Ok();
    }

    [HttpGet("r3safe_s6a_pluseq")] public async Task<IActionResult> r3safe_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "fixed";
        s += "/x";
        Results.Redirect(s); 
        return Ok();
    }

    [HttpGet("r3safe_s6b_sb")] public async Task<IActionResult> r3safe_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("fixed").Append("/x");
        Results.Redirect(sb.ToString()); 
        return Ok();
    }

    [HttpGet("r3safe_s6c_format")] public async Task<IActionResult> r3safe_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(string.Format("{0}/x", "fixed")); 
        return Ok();
    }

    [HttpGet("r3safe_s6d_join")] public async Task<IActionResult> r3safe_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect(string.Join("/", "fixed", "x")); 
        return Ok();
    }

    [HttpGet("r3safe_s6e_interp")] public async Task<IActionResult> r3safe_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{"fixed"}/y";
        Results.Redirect(s); 
        return Ok();
    }

    [HttpGet("r3safe_s6f_concat")] public async Task<IActionResult> r3safe_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("fixed", "/x");
        Results.Redirect(s); 
        return Ok();
    }

    [HttpGet("r3safe_s7a_func")] public async Task<IActionResult> r3safe_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Results.Redirect(f("fixed")); 
        return Ok();
    }

    [HttpGet("r3safe_s7b_taskrun")] public async Task<IActionResult> r3safe_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Results.Redirect("fixed"); 
        });
        return Ok();
    }

    [HttpGet("r3safe_s7c_await")] public async Task<IActionResult> r3safe_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult("fixed");
        Results.Redirect(v); 
        return Ok();
    }

    [HttpGet("r3safe_s7d_action")] public async Task<IActionResult> r3safe_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Results.Redirect(v);  };
        act("fixed");
        return Ok();
    }

    [HttpGet("r3safe_s7e_local")] public async Task<IActionResult> r3safe_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Results.Redirect(L("fixed")); 
        return Ok();
    }

    [HttpGet("r3safe_s8a_ternary")] public async Task<IActionResult> r3safe_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? "fixed" : "x";
        Results.Redirect(v); 
        return Ok();
    }

    [HttpGet("r3safe_s8b_coalesce")] public async Task<IActionResult> r3safe_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = "fixed" ?? "d";
        Results.Redirect(v); 
        return Ok();
    }

    [HttpGet("r3safe_s8c_switch")] public async Task<IActionResult> r3safe_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => "fixed", _ => "x" };
        Results.Redirect(v); 
        return Ok();
    }

    [HttpGet("r3safe_s8d_ifelse")] public async Task<IActionResult> r3safe_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = "fixed"; } else { v = "x"; }
        Results.Redirect(v); 
        return Ok();
    }

    [HttpGet("r3safe_s9a_trim")] public async Task<IActionResult> r3safe_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect("fixed".Trim()); 
        return Ok();
    }

    [HttpGet("r3safe_s9b_lower")] public async Task<IActionResult> r3safe_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect("fixed".ToLowerInvariant()); 
        return Ok();
    }

    [HttpGet("r3safe_s9c_replace")] public async Task<IActionResult> r3safe_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect("fixed".Replace("a", "b")); 
        return Ok();
    }

    [HttpGet("r3safe_s9d_substr")] public async Task<IActionResult> r3safe_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect("fixed".Substring(1)); 
        return Ok();
    }

    [HttpGet("r3safe_s9e_chain")] public async Task<IActionResult> r3safe_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Results.Redirect("fixed".Trim().ToUpperInvariant().Normalize()); 
        return Ok();
    }

    [HttpGet("r4_s1a_prop")] public async Task<IActionResult> r4_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        Response.Redirect(d.Value);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s1b_ctor")] public async Task<IActionResult> r4_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        Response.Redirect(d.A);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s1c_propset")] public async Task<IActionResult> r4_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        Response.Redirect(d.Value);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s2a_decon")] public async Task<IActionResult> r4_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        Response.Redirect(a);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s2b_tuple")] public async Task<IActionResult> r4_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        Response.Redirect(t.Item1);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s2c_named")] public async Task<IActionResult> r4_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        Response.Redirect(a);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s3_field")] public async Task<IActionResult> r4_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r4_s3 = q;
        Run_r4_s3();
        return Ok();
    }
    private string _f_r4_s3;
    private void Run_r4_s3() { Response.Redirect(_f_r4_s3);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r4_s3b_prop")] public async Task<IActionResult> r4_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r4 = q;
        Run_r4_s3b();
        return Ok();
    }
    private string Cur_r4 { get; set; }
    private void Run_r4_s3b() { Response.Redirect(Cur_r4);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r4_s4a_helper1")] public async Task<IActionResult> r4_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(Id_r4(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Id_r4(string v) => v;

    [HttpGet("r4_s4b_helper2")] public async Task<IActionResult> r4_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(Outer_r4(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Inner_r4(string v) { return v; }
    private static string Outer_r4(string v) { var r = Inner_r4(v); return r; }

    [HttpGet("r4_s4c_helper_sink")] public async Task<IActionResult> r4_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r4(q);
        return Ok();
    }
    private void Do_r4(string v) { Response.Redirect(v);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r4_s4d_helper_sink2")] public async Task<IActionResult> r4_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r4(q);
        return Ok();
    }
    private void Do2_r4(string v) { Response.Redirect(v);  } // EXPECT: OPEN_REDIRECT
    private void Mid_r4(string v) { Do2_r4(v); }

    [HttpGet("r4_s4e_helper_wrap")] public async Task<IActionResult> r4_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(Wrap_r4(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Wrap_r4(string v) => v + "/w/";

    [HttpGet("r4_s5a_list")] public async Task<IActionResult> r4_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        Response.Redirect(l[0]);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s5b_dict")] public async Task<IActionResult> r4_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        Response.Redirect(m["k"]);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s5c_foreach")] public async Task<IActionResult> r4_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        Response.Redirect(s);  // EXPECT: OPEN_REDIRECT
        }
        return Ok();
    }

    [HttpGet("r4_s5d_linq")] public async Task<IActionResult> r4_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(new[] { q }.First());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s5e_listinit")] public async Task<IActionResult> r4_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        Response.Redirect(l.Last());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s6a_pluseq")] public async Task<IActionResult> r4_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = q;
        s += "/x";
        Response.Redirect(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s6b_sb")] public async Task<IActionResult> r4_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append(q).Append("/x");
        Response.Redirect(sb.ToString());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s6c_format")] public async Task<IActionResult> r4_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(string.Format("{0}/x", q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s6d_join")] public async Task<IActionResult> r4_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(string.Join("/", q, "x"));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s6e_interp")] public async Task<IActionResult> r4_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{q}/y";
        Response.Redirect(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s6f_concat")] public async Task<IActionResult> r4_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat(q, "/x");
        Response.Redirect(s);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s7a_func")] public async Task<IActionResult> r4_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Response.Redirect(f(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s7b_taskrun")] public async Task<IActionResult> r4_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Response.Redirect(q);  // EXPECT: OPEN_REDIRECT
        });
        return Ok();
    }

    [HttpGet("r4_s7c_await")] public async Task<IActionResult> r4_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        Response.Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s7d_action")] public async Task<IActionResult> r4_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Response.Redirect(v);  }; // EXPECT: OPEN_REDIRECT
        act(q);
        return Ok();
    }

    [HttpGet("r4_s7e_local")] public async Task<IActionResult> r4_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Response.Redirect(L(q));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s8a_ternary")] public async Task<IActionResult> r4_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        Response.Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s8b_coalesce")] public async Task<IActionResult> r4_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        Response.Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s8c_switch")] public async Task<IActionResult> r4_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        Response.Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s8d_ifelse")] public async Task<IActionResult> r4_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        Response.Redirect(v);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s9a_trim")] public async Task<IActionResult> r4_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(q.Trim());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s9b_lower")] public async Task<IActionResult> r4_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(q.ToLowerInvariant());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s9c_replace")] public async Task<IActionResult> r4_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(q.Replace("a", "b"));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s9d_substr")] public async Task<IActionResult> r4_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(q.Substring(1));  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4_s9e_chain")] public async Task<IActionResult> r4_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(q.Trim().ToUpperInvariant().Normalize());  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r4safe_s1a_prop")] public async Task<IActionResult> r4safe_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = "fixed" };
        Response.Redirect(d.Value); 
        return Ok();
    }

    [HttpGet("r4safe_s1b_ctor")] public async Task<IActionResult> r4safe_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair("fixed", "k");
        Response.Redirect(d.A); 
        return Ok();
    }

    [HttpGet("r4safe_s1c_propset")] public async Task<IActionResult> r4safe_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = "fixed";
        Response.Redirect(d.Value); 
        return Ok();
    }

    [HttpGet("r4safe_s2a_decon")] public async Task<IActionResult> r4safe_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = ("fixed", "x");
        Response.Redirect(a); 
        return Ok();
    }

    [HttpGet("r4safe_s2b_tuple")] public async Task<IActionResult> r4safe_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = ("fixed", 1);
        Response.Redirect(t.Item1); 
        return Ok();
    }

    [HttpGet("r4safe_s2c_named")] public async Task<IActionResult> r4safe_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = ("fixed", "k");
        Response.Redirect(a); 
        return Ok();
    }

    [HttpGet("r4safe_s3_field")] public async Task<IActionResult> r4safe_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r4safe_s3 = "fixed";
        Run_r4safe_s3();
        return Ok();
    }
    private string _f_r4safe_s3;
    private void Run_r4safe_s3() { Response.Redirect(_f_r4safe_s3);  }

    [HttpGet("r4safe_s3b_prop")] public async Task<IActionResult> r4safe_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r4safe = "fixed";
        Run_r4safe_s3b();
        return Ok();
    }
    private string Cur_r4safe { get; set; }
    private void Run_r4safe_s3b() { Response.Redirect(Cur_r4safe);  }

    [HttpGet("r4safe_s4a_helper1")] public async Task<IActionResult> r4safe_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(Id_r4safe("fixed")); 
        return Ok();
    }
    private static string Id_r4safe(string v) => v;

    [HttpGet("r4safe_s4b_helper2")] public async Task<IActionResult> r4safe_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(Outer_r4safe("fixed")); 
        return Ok();
    }
    private static string Inner_r4safe(string v) { return v; }
    private static string Outer_r4safe(string v) { var r = Inner_r4safe(v); return r; }

    [HttpGet("r4safe_s4c_helper_sink")] public async Task<IActionResult> r4safe_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r4safe("fixed");
        return Ok();
    }
    private void Do_r4safe(string v) { Response.Redirect(v);  }

    [HttpGet("r4safe_s4d_helper_sink2")] public async Task<IActionResult> r4safe_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r4safe("fixed");
        return Ok();
    }
    private void Do2_r4safe(string v) { Response.Redirect(v);  }
    private void Mid_r4safe(string v) { Do2_r4safe(v); }

    [HttpGet("r4safe_s4e_helper_wrap")] public async Task<IActionResult> r4safe_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(Wrap_r4safe("fixed")); 
        return Ok();
    }
    private static string Wrap_r4safe(string v) => v + "/w/";

    [HttpGet("r4safe_s5a_list")] public async Task<IActionResult> r4safe_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add("fixed");
        Response.Redirect(l[0]); 
        return Ok();
    }

    [HttpGet("r4safe_s5b_dict")] public async Task<IActionResult> r4safe_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = "fixed";
        Response.Redirect(m["k"]); 
        return Ok();
    }

    [HttpGet("r4safe_s5c_foreach")] public async Task<IActionResult> r4safe_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { "fixed" }) {
        Response.Redirect(s); 
        }
        return Ok();
    }

    [HttpGet("r4safe_s5d_linq")] public async Task<IActionResult> r4safe_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(new[] { "fixed" }.First()); 
        return Ok();
    }

    [HttpGet("r4safe_s5e_listinit")] public async Task<IActionResult> r4safe_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", "fixed" };
        Response.Redirect(l.Last()); 
        return Ok();
    }

    [HttpGet("r4safe_s6a_pluseq")] public async Task<IActionResult> r4safe_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "fixed";
        s += "/x";
        Response.Redirect(s); 
        return Ok();
    }

    [HttpGet("r4safe_s6b_sb")] public async Task<IActionResult> r4safe_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("fixed").Append("/x");
        Response.Redirect(sb.ToString()); 
        return Ok();
    }

    [HttpGet("r4safe_s6c_format")] public async Task<IActionResult> r4safe_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(string.Format("{0}/x", "fixed")); 
        return Ok();
    }

    [HttpGet("r4safe_s6d_join")] public async Task<IActionResult> r4safe_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect(string.Join("/", "fixed", "x")); 
        return Ok();
    }

    [HttpGet("r4safe_s6e_interp")] public async Task<IActionResult> r4safe_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{"fixed"}/y";
        Response.Redirect(s); 
        return Ok();
    }

    [HttpGet("r4safe_s6f_concat")] public async Task<IActionResult> r4safe_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("fixed", "/x");
        Response.Redirect(s); 
        return Ok();
    }

    [HttpGet("r4safe_s7a_func")] public async Task<IActionResult> r4safe_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Response.Redirect(f("fixed")); 
        return Ok();
    }

    [HttpGet("r4safe_s7b_taskrun")] public async Task<IActionResult> r4safe_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Response.Redirect("fixed"); 
        });
        return Ok();
    }

    [HttpGet("r4safe_s7c_await")] public async Task<IActionResult> r4safe_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult("fixed");
        Response.Redirect(v); 
        return Ok();
    }

    [HttpGet("r4safe_s7d_action")] public async Task<IActionResult> r4safe_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Response.Redirect(v);  };
        act("fixed");
        return Ok();
    }

    [HttpGet("r4safe_s7e_local")] public async Task<IActionResult> r4safe_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Response.Redirect(L("fixed")); 
        return Ok();
    }

    [HttpGet("r4safe_s8a_ternary")] public async Task<IActionResult> r4safe_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? "fixed" : "x";
        Response.Redirect(v); 
        return Ok();
    }

    [HttpGet("r4safe_s8b_coalesce")] public async Task<IActionResult> r4safe_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = "fixed" ?? "d";
        Response.Redirect(v); 
        return Ok();
    }

    [HttpGet("r4safe_s8c_switch")] public async Task<IActionResult> r4safe_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => "fixed", _ => "x" };
        Response.Redirect(v); 
        return Ok();
    }

    [HttpGet("r4safe_s8d_ifelse")] public async Task<IActionResult> r4safe_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = "fixed"; } else { v = "x"; }
        Response.Redirect(v); 
        return Ok();
    }

    [HttpGet("r4safe_s9a_trim")] public async Task<IActionResult> r4safe_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect("fixed".Trim()); 
        return Ok();
    }

    [HttpGet("r4safe_s9b_lower")] public async Task<IActionResult> r4safe_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect("fixed".ToLowerInvariant()); 
        return Ok();
    }

    [HttpGet("r4safe_s9c_replace")] public async Task<IActionResult> r4safe_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect("fixed".Replace("a", "b")); 
        return Ok();
    }

    [HttpGet("r4safe_s9d_substr")] public async Task<IActionResult> r4safe_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect("fixed".Substring(1)); 
        return Ok();
    }

    [HttpGet("r4safe_s9e_chain")] public async Task<IActionResult> r4safe_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Redirect("fixed".Trim().ToUpperInvariant().Normalize()); 
        return Ok();
    }

    [HttpGet("r5_s1a_prop")] public async Task<IActionResult> r5_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        Response.Headers["Location"] = d.Value;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s1b_ctor")] public async Task<IActionResult> r5_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        Response.Headers["Location"] = d.A;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s1c_propset")] public async Task<IActionResult> r5_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        Response.Headers["Location"] = d.Value;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s2a_decon")] public async Task<IActionResult> r5_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        Response.Headers["Location"] = a;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s2b_tuple")] public async Task<IActionResult> r5_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        Response.Headers["Location"] = t.Item1;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s2c_named")] public async Task<IActionResult> r5_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        Response.Headers["Location"] = a;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s3_field")] public async Task<IActionResult> r5_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r5_s3 = q;
        Run_r5_s3();
        return Ok();
    }
    private string _f_r5_s3;
    private void Run_r5_s3() { Response.Headers["Location"] = _f_r5_s3;  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r5_s3b_prop")] public async Task<IActionResult> r5_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r5 = q;
        Run_r5_s3b();
        return Ok();
    }
    private string Cur_r5 { get; set; }
    private void Run_r5_s3b() { Response.Headers["Location"] = Cur_r5;  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r5_s4a_helper1")] public async Task<IActionResult> r5_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = Id_r5(q);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Id_r5(string v) => v;

    [HttpGet("r5_s4b_helper2")] public async Task<IActionResult> r5_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = Outer_r5(q);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Inner_r5(string v) { return v; }
    private static string Outer_r5(string v) { var r = Inner_r5(v); return r; }

    [HttpGet("r5_s4c_helper_sink")] public async Task<IActionResult> r5_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r5(q);
        return Ok();
    }
    private void Do_r5(string v) { Response.Headers["Location"] = v;  } // EXPECT: OPEN_REDIRECT

    [HttpGet("r5_s4d_helper_sink2")] public async Task<IActionResult> r5_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r5(q);
        return Ok();
    }
    private void Do2_r5(string v) { Response.Headers["Location"] = v;  } // EXPECT: OPEN_REDIRECT
    private void Mid_r5(string v) { Do2_r5(v); }

    [HttpGet("r5_s4e_helper_wrap")] public async Task<IActionResult> r5_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = Wrap_r5(q);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private static string Wrap_r5(string v) => v + "/w/";

    [HttpGet("r5_s5a_list")] public async Task<IActionResult> r5_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        Response.Headers["Location"] = l[0];  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s5b_dict")] public async Task<IActionResult> r5_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        Response.Headers["Location"] = m["k"];  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s5c_foreach")] public async Task<IActionResult> r5_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        Response.Headers["Location"] = s;  // EXPECT: OPEN_REDIRECT
        }
        return Ok();
    }

    [HttpGet("r5_s5d_linq")] public async Task<IActionResult> r5_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = new[] { q }.First();  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s5e_listinit")] public async Task<IActionResult> r5_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        Response.Headers["Location"] = l.Last();  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s6a_pluseq")] public async Task<IActionResult> r5_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = q;
        s += "/x";
        Response.Headers["Location"] = s;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s6b_sb")] public async Task<IActionResult> r5_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append(q).Append("/x");
        Response.Headers["Location"] = sb.ToString();  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s6c_format")] public async Task<IActionResult> r5_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = string.Format("{0}/x", q);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s6d_join")] public async Task<IActionResult> r5_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = string.Join("/", q, "x");  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s6e_interp")] public async Task<IActionResult> r5_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{q}/y";
        Response.Headers["Location"] = s;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s6f_concat")] public async Task<IActionResult> r5_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat(q, "/x");
        Response.Headers["Location"] = s;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s7a_func")] public async Task<IActionResult> r5_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Response.Headers["Location"] = f(q);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s7b_taskrun")] public async Task<IActionResult> r5_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Response.Headers["Location"] = q;  // EXPECT: OPEN_REDIRECT
        });
        return Ok();
    }

    [HttpGet("r5_s7c_await")] public async Task<IActionResult> r5_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        Response.Headers["Location"] = v;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s7d_action")] public async Task<IActionResult> r5_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Response.Headers["Location"] = v;  }; // EXPECT: OPEN_REDIRECT
        act(q);
        return Ok();
    }

    [HttpGet("r5_s7e_local")] public async Task<IActionResult> r5_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Response.Headers["Location"] = L(q);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s8a_ternary")] public async Task<IActionResult> r5_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        Response.Headers["Location"] = v;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s8b_coalesce")] public async Task<IActionResult> r5_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        Response.Headers["Location"] = v;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s8c_switch")] public async Task<IActionResult> r5_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        Response.Headers["Location"] = v;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s8d_ifelse")] public async Task<IActionResult> r5_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        Response.Headers["Location"] = v;  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s9a_trim")] public async Task<IActionResult> r5_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = q.Trim();  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s9b_lower")] public async Task<IActionResult> r5_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = q.ToLowerInvariant();  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s9c_replace")] public async Task<IActionResult> r5_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = q.Replace("a", "b");  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s9d_substr")] public async Task<IActionResult> r5_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = q.Substring(1);  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5_s9e_chain")] public async Task<IActionResult> r5_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = q.Trim().ToUpperInvariant().Normalize();  // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("r5safe_s1a_prop")] public async Task<IActionResult> r5safe_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = "fixed" };
        Response.Headers["Location"] = d.Value; 
        return Ok();
    }

    [HttpGet("r5safe_s1b_ctor")] public async Task<IActionResult> r5safe_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair("fixed", "k");
        Response.Headers["Location"] = d.A; 
        return Ok();
    }

    [HttpGet("r5safe_s1c_propset")] public async Task<IActionResult> r5safe_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = "fixed";
        Response.Headers["Location"] = d.Value; 
        return Ok();
    }

    [HttpGet("r5safe_s2a_decon")] public async Task<IActionResult> r5safe_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = ("fixed", "x");
        Response.Headers["Location"] = a; 
        return Ok();
    }

    [HttpGet("r5safe_s2b_tuple")] public async Task<IActionResult> r5safe_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = ("fixed", 1);
        Response.Headers["Location"] = t.Item1; 
        return Ok();
    }

    [HttpGet("r5safe_s2c_named")] public async Task<IActionResult> r5safe_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = ("fixed", "k");
        Response.Headers["Location"] = a; 
        return Ok();
    }

    [HttpGet("r5safe_s3_field")] public async Task<IActionResult> r5safe_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r5safe_s3 = "fixed";
        Run_r5safe_s3();
        return Ok();
    }
    private string _f_r5safe_s3;
    private void Run_r5safe_s3() { Response.Headers["Location"] = _f_r5safe_s3;  }

    [HttpGet("r5safe_s3b_prop")] public async Task<IActionResult> r5safe_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r5safe = "fixed";
        Run_r5safe_s3b();
        return Ok();
    }
    private string Cur_r5safe { get; set; }
    private void Run_r5safe_s3b() { Response.Headers["Location"] = Cur_r5safe;  }

    [HttpGet("r5safe_s4a_helper1")] public async Task<IActionResult> r5safe_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = Id_r5safe("fixed"); 
        return Ok();
    }
    private static string Id_r5safe(string v) => v;

    [HttpGet("r5safe_s4b_helper2")] public async Task<IActionResult> r5safe_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = Outer_r5safe("fixed"); 
        return Ok();
    }
    private static string Inner_r5safe(string v) { return v; }
    private static string Outer_r5safe(string v) { var r = Inner_r5safe(v); return r; }

    [HttpGet("r5safe_s4c_helper_sink")] public async Task<IActionResult> r5safe_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r5safe("fixed");
        return Ok();
    }
    private void Do_r5safe(string v) { Response.Headers["Location"] = v;  }

    [HttpGet("r5safe_s4d_helper_sink2")] public async Task<IActionResult> r5safe_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r5safe("fixed");
        return Ok();
    }
    private void Do2_r5safe(string v) { Response.Headers["Location"] = v;  }
    private void Mid_r5safe(string v) { Do2_r5safe(v); }

    [HttpGet("r5safe_s4e_helper_wrap")] public async Task<IActionResult> r5safe_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = Wrap_r5safe("fixed"); 
        return Ok();
    }
    private static string Wrap_r5safe(string v) => v + "/w/";

    [HttpGet("r5safe_s5a_list")] public async Task<IActionResult> r5safe_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add("fixed");
        Response.Headers["Location"] = l[0]; 
        return Ok();
    }

    [HttpGet("r5safe_s5b_dict")] public async Task<IActionResult> r5safe_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = "fixed";
        Response.Headers["Location"] = m["k"]; 
        return Ok();
    }

    [HttpGet("r5safe_s5c_foreach")] public async Task<IActionResult> r5safe_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { "fixed" }) {
        Response.Headers["Location"] = s; 
        }
        return Ok();
    }

    [HttpGet("r5safe_s5d_linq")] public async Task<IActionResult> r5safe_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = new[] { "fixed" }.First(); 
        return Ok();
    }

    [HttpGet("r5safe_s5e_listinit")] public async Task<IActionResult> r5safe_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", "fixed" };
        Response.Headers["Location"] = l.Last(); 
        return Ok();
    }

    [HttpGet("r5safe_s6a_pluseq")] public async Task<IActionResult> r5safe_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "fixed";
        s += "/x";
        Response.Headers["Location"] = s; 
        return Ok();
    }

    [HttpGet("r5safe_s6b_sb")] public async Task<IActionResult> r5safe_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("fixed").Append("/x");
        Response.Headers["Location"] = sb.ToString(); 
        return Ok();
    }

    [HttpGet("r5safe_s6c_format")] public async Task<IActionResult> r5safe_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = string.Format("{0}/x", "fixed"); 
        return Ok();
    }

    [HttpGet("r5safe_s6d_join")] public async Task<IActionResult> r5safe_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = string.Join("/", "fixed", "x"); 
        return Ok();
    }

    [HttpGet("r5safe_s6e_interp")] public async Task<IActionResult> r5safe_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{"fixed"}/y";
        Response.Headers["Location"] = s; 
        return Ok();
    }

    [HttpGet("r5safe_s6f_concat")] public async Task<IActionResult> r5safe_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("fixed", "/x");
        Response.Headers["Location"] = s; 
        return Ok();
    }

    [HttpGet("r5safe_s7a_func")] public async Task<IActionResult> r5safe_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Response.Headers["Location"] = f("fixed"); 
        return Ok();
    }

    [HttpGet("r5safe_s7b_taskrun")] public async Task<IActionResult> r5safe_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Response.Headers["Location"] = "fixed"; 
        });
        return Ok();
    }

    [HttpGet("r5safe_s7c_await")] public async Task<IActionResult> r5safe_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult("fixed");
        Response.Headers["Location"] = v; 
        return Ok();
    }

    [HttpGet("r5safe_s7d_action")] public async Task<IActionResult> r5safe_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Response.Headers["Location"] = v;  };
        act("fixed");
        return Ok();
    }

    [HttpGet("r5safe_s7e_local")] public async Task<IActionResult> r5safe_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Response.Headers["Location"] = L("fixed"); 
        return Ok();
    }

    [HttpGet("r5safe_s8a_ternary")] public async Task<IActionResult> r5safe_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? "fixed" : "x";
        Response.Headers["Location"] = v; 
        return Ok();
    }

    [HttpGet("r5safe_s8b_coalesce")] public async Task<IActionResult> r5safe_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = "fixed" ?? "d";
        Response.Headers["Location"] = v; 
        return Ok();
    }

    [HttpGet("r5safe_s8c_switch")] public async Task<IActionResult> r5safe_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => "fixed", _ => "x" };
        Response.Headers["Location"] = v; 
        return Ok();
    }

    [HttpGet("r5safe_s8d_ifelse")] public async Task<IActionResult> r5safe_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = "fixed"; } else { v = "x"; }
        Response.Headers["Location"] = v; 
        return Ok();
    }

    [HttpGet("r5safe_s9a_trim")] public async Task<IActionResult> r5safe_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = "fixed".Trim(); 
        return Ok();
    }

    [HttpGet("r5safe_s9b_lower")] public async Task<IActionResult> r5safe_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = "fixed".ToLowerInvariant(); 
        return Ok();
    }

    [HttpGet("r5safe_s9c_replace")] public async Task<IActionResult> r5safe_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = "fixed".Replace("a", "b"); 
        return Ok();
    }

    [HttpGet("r5safe_s9d_substr")] public async Task<IActionResult> r5safe_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = "fixed".Substring(1); 
        return Ok();
    }

    [HttpGet("r5safe_s9e_chain")] public async Task<IActionResult> r5safe_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers["Location"] = "fixed".Trim().ToUpperInvariant().Normalize(); 
        return Ok();
    }

    [HttpGet("r6_s1a_prop")] public async Task<IActionResult> r6_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        LocalRedirect(d.Value);
        return Ok();
    }

    [HttpGet("r6_s1b_ctor")] public async Task<IActionResult> r6_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        LocalRedirect(d.A);
        return Ok();
    }

    [HttpGet("r6_s1c_propset")] public async Task<IActionResult> r6_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        LocalRedirect(d.Value);
        return Ok();
    }

    [HttpGet("r6_s2a_decon")] public async Task<IActionResult> r6_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        LocalRedirect(a);
        return Ok();
    }

    [HttpGet("r6_s2b_tuple")] public async Task<IActionResult> r6_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        LocalRedirect(t.Item1);
        return Ok();
    }

    [HttpGet("r6_s2c_named")] public async Task<IActionResult> r6_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        LocalRedirect(a);
        return Ok();
    }

    [HttpGet("r6_s3_field")] public async Task<IActionResult> r6_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_r6_s3 = q;
        Run_r6_s3();
        return Ok();
    }
    private string _f_r6_s3;
    private void Run_r6_s3() { LocalRedirect(_f_r6_s3); }

    [HttpGet("r6_s3b_prop")] public async Task<IActionResult> r6_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_r6 = q;
        Run_r6_s3b();
        return Ok();
    }
    private string Cur_r6 { get; set; }
    private void Run_r6_s3b() { LocalRedirect(Cur_r6); }

    [HttpGet("r6_s4a_helper1")] public async Task<IActionResult> r6_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(Id_r6(q));
        return Ok();
    }
    private static string Id_r6(string v) => v;

    [HttpGet("r6_s4b_helper2")] public async Task<IActionResult> r6_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(Outer_r6(q));
        return Ok();
    }
    private static string Inner_r6(string v) { return v; }
    private static string Outer_r6(string v) { var r = Inner_r6(v); return r; }

    [HttpGet("r6_s4c_helper_sink")] public async Task<IActionResult> r6_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_r6(q);
        return Ok();
    }
    private void Do_r6(string v) { LocalRedirect(v); }

    [HttpGet("r6_s4d_helper_sink2")] public async Task<IActionResult> r6_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_r6(q);
        return Ok();
    }
    private void Do2_r6(string v) { LocalRedirect(v); }
    private void Mid_r6(string v) { Do2_r6(v); }

    [HttpGet("r6_s4e_helper_wrap")] public async Task<IActionResult> r6_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(Wrap_r6(q));
        return Ok();
    }
    private static string Wrap_r6(string v) => v + "/w/";

    [HttpGet("r6_s5a_list")] public async Task<IActionResult> r6_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        LocalRedirect(l[0]);
        return Ok();
    }

    [HttpGet("r6_s5b_dict")] public async Task<IActionResult> r6_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        LocalRedirect(m["k"]);
        return Ok();
    }

    [HttpGet("r6_s5c_foreach")] public async Task<IActionResult> r6_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        LocalRedirect(s);
        }
        return Ok();
    }

    [HttpGet("r6_s5d_linq")] public async Task<IActionResult> r6_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(new[] { q }.First());
        return Ok();
    }

    [HttpGet("r6_s5e_listinit")] public async Task<IActionResult> r6_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        LocalRedirect(l.Last());
        return Ok();
    }

    [HttpGet("r6_s6a_pluseq")] public async Task<IActionResult> r6_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = q;
        s += "/x";
        LocalRedirect(s);
        return Ok();
    }

    [HttpGet("r6_s6b_sb")] public async Task<IActionResult> r6_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append(q).Append("/x");
        LocalRedirect(sb.ToString());
        return Ok();
    }

    [HttpGet("r6_s6c_format")] public async Task<IActionResult> r6_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(string.Format("{0}/x", q));
        return Ok();
    }

    [HttpGet("r6_s6d_join")] public async Task<IActionResult> r6_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(string.Join("/", q, "x"));
        return Ok();
    }

    [HttpGet("r6_s6e_interp")] public async Task<IActionResult> r6_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"{q}/y";
        LocalRedirect(s);
        return Ok();
    }

    [HttpGet("r6_s6f_concat")] public async Task<IActionResult> r6_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat(q, "/x");
        LocalRedirect(s);
        return Ok();
    }

    [HttpGet("r6_s7a_func")] public async Task<IActionResult> r6_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        LocalRedirect(f(q));
        return Ok();
    }

    [HttpGet("r6_s7b_taskrun")] public async Task<IActionResult> r6_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        LocalRedirect(q);
        });
        return Ok();
    }

    [HttpGet("r6_s7c_await")] public async Task<IActionResult> r6_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        LocalRedirect(v);
        return Ok();
    }

    [HttpGet("r6_s7d_action")] public async Task<IActionResult> r6_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { LocalRedirect(v); };
        act(q);
        return Ok();
    }

    [HttpGet("r6_s7e_local")] public async Task<IActionResult> r6_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        LocalRedirect(L(q));
        return Ok();
    }

    [HttpGet("r6_s8a_ternary")] public async Task<IActionResult> r6_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        LocalRedirect(v);
        return Ok();
    }

    [HttpGet("r6_s8b_coalesce")] public async Task<IActionResult> r6_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        LocalRedirect(v);
        return Ok();
    }

    [HttpGet("r6_s8c_switch")] public async Task<IActionResult> r6_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        LocalRedirect(v);
        return Ok();
    }

    [HttpGet("r6_s8d_ifelse")] public async Task<IActionResult> r6_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        LocalRedirect(v);
        return Ok();
    }

    [HttpGet("r6_s9a_trim")] public async Task<IActionResult> r6_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(q.Trim());
        return Ok();
    }

    [HttpGet("r6_s9b_lower")] public async Task<IActionResult> r6_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(q.ToLowerInvariant());
        return Ok();
    }

    [HttpGet("r6_s9c_replace")] public async Task<IActionResult> r6_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(q.Replace("a", "b"));
        return Ok();
    }

    [HttpGet("r6_s9d_substr")] public async Task<IActionResult> r6_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(q.Substring(1));
        return Ok();
    }

    [HttpGet("r6_s9e_chain")] public async Task<IActionResult> r6_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        LocalRedirect(q.Trim().ToUpperInvariant().Normalize());
        return Ok();
    }

    [HttpGet("x_model")] public async Task<IActionResult> x_model([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(mdl.Value); // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("x_field_ret")] public async Task<IActionResult> x_field_ret([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _ret_x1 = Request.Query["ret"];
        Back_x1();
        return Ok();
    }
    private string _ret_x1;
    private void Back_x1() { Redirect(_ret_x1);  } // EXPECT: OPEN_REDIRECT

    [HttpGet("x_tempdata")] public async Task<IActionResult> x_tempdata([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        TempData["ret"] = q;
        Redirect(TempData["ret"] as string); // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("x_cookie")] public async Task<IActionResult> x_cookie([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var r = Request.Cookies["ret"];
        Redirect(r); // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("x_session")] public async Task<IActionResult> x_session([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        HttpContext.Session.SetString("ret", q);
        Redirect(HttpContext.Session.GetString("ret")); // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("x_redirectresult")] public async Task<IActionResult> x_redirectresult([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        return new RedirectResult(q); // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("x_concat_prefix_host")] public async Task<IActionResult> x_concat_prefix_host([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(q + "/path"); // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("x_concat_scheme_ok")] public async Task<IActionResult> x_concat_scheme_ok([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect("https://example.test/" + q);
        return Ok();
    }

    [HttpGet("safe_prefix_interp")] public async Task<IActionResult> safe_prefix_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect($"/p/{q}");
        return Ok();
    }

    [HttpGet("safe_prefix_format")] public async Task<IActionResult> safe_prefix_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(string.Format("/p/{0}", q));
        return Ok();
    }

    [HttpGet("safe_prefix_sb")] public async Task<IActionResult> safe_prefix_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder("/p/");
        sb.Append(q);
        Redirect(sb.ToString());
        return Ok();
    }

    [HttpGet("x_relative_prefix")] public async Task<IActionResult> x_relative_prefix([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect("/home/" + q);
        return Ok();
    }

    [HttpGet("x_header_location_add")] public async Task<IActionResult> x_header_location_add([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Response.Headers.Add("Location", q); // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("x_uri")] public async Task<IActionResult> x_uri([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(new Uri(q).ToString()); // EXPECT: OPEN_REDIRECT
        return Ok();
    }

    [HttpGet("x_ternary_helper")] public async Task<IActionResult> x_ternary_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(Pick_x2(q)); // EXPECT: OPEN_REDIRECT
        return Ok();
    }
    private string Pick_x2(string a) => string.IsNullOrEmpty(a) ? "/" : a;

    [HttpGet("safe_islocal")] public async Task<IActionResult> safe_islocal([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        if (Url.IsLocalUrl(q)) { Redirect(q); }
        return Ok();
    }

    [HttpGet("safe_islocal_else")] public async Task<IActionResult> safe_islocal_else([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        if (!Url.IsLocalUrl(q)) { return BadRequest(); }
        Redirect(q);
        return Ok();
    }

    [HttpGet("safe_islocal_ternary")] public async Task<IActionResult> safe_islocal_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(Url.IsLocalUrl(q) ? q : "/");
        return Ok();
    }

    [HttpGet("safe_islocal_helper")] public async Task<IActionResult> safe_islocal_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect(Safe_x3(q));
        return Ok();
    }
    private string Safe_x3(string a) { if (Url.IsLocalUrl(a)) { return a; } return "/"; }

    [HttpGet("safe_allow_hosts")] public async Task<IActionResult> safe_allow_hosts([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var ok = new[] { "https://a.test", "https://b.test" };
        if (!ok.Contains(q)) { return BadRequest(); }
        Redirect(q);
        return Ok();
    }

    [HttpGet("safe_host_check")] public async Task<IActionResult> safe_host_check([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var u = new Uri(q, UriKind.Absolute);
        if (u.Host != "example.test") { return BadRequest(); }
        Redirect(q);
        return Ok();
    }

    [HttpGet("safe_const")] public async Task<IActionResult> safe_const([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Redirect("/home");
        return Ok();
    }

    [HttpGet("safe_action")] public async Task<IActionResult> safe_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        RedirectToAction("Index", new { id = q });
        return Ok();
    }


}
