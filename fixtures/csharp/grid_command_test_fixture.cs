// FIXTURE-RULES: CMD_INJ
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.GridCmd;

public class Dto { public string Value { get; set; } }
public record Pair(string A, string B);

public class CmdGrid : Controller
{

    [HttpGet("c1_s1a_prop")] public async Task<IActionResult> c1_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        Process.Start(d.Value);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s1b_ctor")] public async Task<IActionResult> c1_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        Process.Start(d.A);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s1c_propset")] public async Task<IActionResult> c1_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        Process.Start(d.Value);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s2a_decon")] public async Task<IActionResult> c1_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        Process.Start(a);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s2b_tuple")] public async Task<IActionResult> c1_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        Process.Start(t.Item1);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s2c_named")] public async Task<IActionResult> c1_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        Process.Start(a);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s3_field")] public async Task<IActionResult> c1_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_c1_s3 = q;
        Run_c1_s3();
        return Ok();
    }
    private string _f_c1_s3;
    private void Run_c1_s3() { Process.Start(_f_c1_s3);  } // EXPECT: CMD_INJ

    [HttpGet("c1_s3b_prop")] public async Task<IActionResult> c1_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_c1 = q;
        Run_c1_s3b();
        return Ok();
    }
    private string Cur_c1 { get; set; }
    private void Run_c1_s3b() { Process.Start(Cur_c1);  } // EXPECT: CMD_INJ

    [HttpGet("c1_s4a_helper1")] public async Task<IActionResult> c1_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(Id_c1(q));  // EXPECT: CMD_INJ
        return Ok();
    }
    private static string Id_c1(string v) => v;

    [HttpGet("c1_s4b_helper2")] public async Task<IActionResult> c1_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(Outer_c1(q));  // EXPECT: CMD_INJ
        return Ok();
    }
    private static string Inner_c1(string v) { return v; }
    private static string Outer_c1(string v) { var r = Inner_c1(v); return r; }

    [HttpGet("c1_s4c_helper_sink")] public async Task<IActionResult> c1_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_c1(q);
        return Ok();
    }
    private void Do_c1(string v) { Process.Start(v);  } // EXPECT: CMD_INJ

    [HttpGet("c1_s4d_helper_sink2")] public async Task<IActionResult> c1_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_c1(q);
        return Ok();
    }
    private void Do2_c1(string v) { Process.Start(v);  } // EXPECT: CMD_INJ
    private void Mid_c1(string v) { Do2_c1(v); }

    [HttpGet("c1_s4e_helper_wrap")] public async Task<IActionResult> c1_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(Wrap_c1(q));  // EXPECT: CMD_INJ
        return Ok();
    }
    private static string Wrap_c1(string v) => "/w/" + v;

    [HttpGet("c1_s5a_list")] public async Task<IActionResult> c1_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        Process.Start(l[0]);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s5b_dict")] public async Task<IActionResult> c1_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        Process.Start(m["k"]);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s5c_foreach")] public async Task<IActionResult> c1_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        Process.Start(s);  // EXPECT: CMD_INJ
        }
        return Ok();
    }

    [HttpGet("c1_s5d_linq")] public async Task<IActionResult> c1_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new[] { q }.First());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s5e_listinit")] public async Task<IActionResult> c1_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        Process.Start(l.Last());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s6a_pluseq")] public async Task<IActionResult> c1_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        Process.Start(s);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s6b_sb")] public async Task<IActionResult> c1_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        Process.Start(sb.ToString());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s6c_format")] public async Task<IActionResult> c1_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(string.Format("x {0}", q));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s6d_join")] public async Task<IActionResult> c1_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(string.Join(" ", "a", q));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s6e_interp")] public async Task<IActionResult> c1_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        Process.Start(s);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s6f_concat")] public async Task<IActionResult> c1_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        Process.Start(s);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s7a_func")] public async Task<IActionResult> c1_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Process.Start(f(q));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s7b_taskrun")] public async Task<IActionResult> c1_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Process.Start(q);  // EXPECT: CMD_INJ
        });
        return Ok();
    }

    [HttpGet("c1_s7c_await")] public async Task<IActionResult> c1_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        Process.Start(v);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s7d_action")] public async Task<IActionResult> c1_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Process.Start(v);  }; // EXPECT: CMD_INJ
        act(q);
        return Ok();
    }

    [HttpGet("c1_s7e_local")] public async Task<IActionResult> c1_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Process.Start(L(q));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s8a_ternary")] public async Task<IActionResult> c1_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        Process.Start(v);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s8b_coalesce")] public async Task<IActionResult> c1_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        Process.Start(v);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s8c_switch")] public async Task<IActionResult> c1_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        Process.Start(v);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s8d_ifelse")] public async Task<IActionResult> c1_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        Process.Start(v);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s9a_trim")] public async Task<IActionResult> c1_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(q.Trim());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s9b_lower")] public async Task<IActionResult> c1_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(q.ToLowerInvariant());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s9c_replace")] public async Task<IActionResult> c1_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(q.Replace("a", "b"));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s9d_substr")] public async Task<IActionResult> c1_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(q.Substring(1));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1_s9e_chain")] public async Task<IActionResult> c1_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(q.Trim().ToUpperInvariant().Normalize());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c1safe_s1a_prop")] public async Task<IActionResult> c1safe_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = "fixed" };
        Process.Start(d.Value); 
        return Ok();
    }

    [HttpGet("c1safe_s1b_ctor")] public async Task<IActionResult> c1safe_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair("fixed", "k");
        Process.Start(d.A); 
        return Ok();
    }

    [HttpGet("c1safe_s1c_propset")] public async Task<IActionResult> c1safe_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = "fixed";
        Process.Start(d.Value); 
        return Ok();
    }

    [HttpGet("c1safe_s2a_decon")] public async Task<IActionResult> c1safe_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = ("fixed", "x");
        Process.Start(a); 
        return Ok();
    }

    [HttpGet("c1safe_s2b_tuple")] public async Task<IActionResult> c1safe_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = ("fixed", 1);
        Process.Start(t.Item1); 
        return Ok();
    }

    [HttpGet("c1safe_s2c_named")] public async Task<IActionResult> c1safe_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = ("fixed", "k");
        Process.Start(a); 
        return Ok();
    }

    [HttpGet("c1safe_s3_field")] public async Task<IActionResult> c1safe_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_c1safe_s3 = "fixed";
        Run_c1safe_s3();
        return Ok();
    }
    private string _f_c1safe_s3;
    private void Run_c1safe_s3() { Process.Start(_f_c1safe_s3);  }

    [HttpGet("c1safe_s3b_prop")] public async Task<IActionResult> c1safe_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_c1safe = "fixed";
        Run_c1safe_s3b();
        return Ok();
    }
    private string Cur_c1safe { get; set; }
    private void Run_c1safe_s3b() { Process.Start(Cur_c1safe);  }

    [HttpGet("c1safe_s4a_helper1")] public async Task<IActionResult> c1safe_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(Id_c1safe("fixed")); 
        return Ok();
    }
    private static string Id_c1safe(string v) => v;

    [HttpGet("c1safe_s4b_helper2")] public async Task<IActionResult> c1safe_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(Outer_c1safe("fixed")); 
        return Ok();
    }
    private static string Inner_c1safe(string v) { return v; }
    private static string Outer_c1safe(string v) { var r = Inner_c1safe(v); return r; }

    [HttpGet("c1safe_s4c_helper_sink")] public async Task<IActionResult> c1safe_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_c1safe("fixed");
        return Ok();
    }
    private void Do_c1safe(string v) { Process.Start(v);  }

    [HttpGet("c1safe_s4d_helper_sink2")] public async Task<IActionResult> c1safe_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_c1safe("fixed");
        return Ok();
    }
    private void Do2_c1safe(string v) { Process.Start(v);  }
    private void Mid_c1safe(string v) { Do2_c1safe(v); }

    [HttpGet("c1safe_s4e_helper_wrap")] public async Task<IActionResult> c1safe_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(Wrap_c1safe("fixed")); 
        return Ok();
    }
    private static string Wrap_c1safe(string v) => "/w/" + v;

    [HttpGet("c1safe_s5a_list")] public async Task<IActionResult> c1safe_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add("fixed");
        Process.Start(l[0]); 
        return Ok();
    }

    [HttpGet("c1safe_s5b_dict")] public async Task<IActionResult> c1safe_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = "fixed";
        Process.Start(m["k"]); 
        return Ok();
    }

    [HttpGet("c1safe_s5c_foreach")] public async Task<IActionResult> c1safe_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { "fixed" }) {
        Process.Start(s); 
        }
        return Ok();
    }

    [HttpGet("c1safe_s5d_linq")] public async Task<IActionResult> c1safe_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new[] { "fixed" }.First()); 
        return Ok();
    }

    [HttpGet("c1safe_s5e_listinit")] public async Task<IActionResult> c1safe_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", "fixed" };
        Process.Start(l.Last()); 
        return Ok();
    }

    [HttpGet("c1safe_s6a_pluseq")] public async Task<IActionResult> c1safe_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += "fixed";
        Process.Start(s); 
        return Ok();
    }

    [HttpGet("c1safe_s6b_sb")] public async Task<IActionResult> c1safe_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append("fixed");
        Process.Start(sb.ToString()); 
        return Ok();
    }

    [HttpGet("c1safe_s6c_format")] public async Task<IActionResult> c1safe_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(string.Format("x {0}", "fixed")); 
        return Ok();
    }

    [HttpGet("c1safe_s6d_join")] public async Task<IActionResult> c1safe_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(string.Join(" ", "a", "fixed")); 
        return Ok();
    }

    [HttpGet("c1safe_s6e_interp")] public async Task<IActionResult> c1safe_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {"fixed"} y";
        Process.Start(s); 
        return Ok();
    }

    [HttpGet("c1safe_s6f_concat")] public async Task<IActionResult> c1safe_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", "fixed");
        Process.Start(s); 
        return Ok();
    }

    [HttpGet("c1safe_s7a_func")] public async Task<IActionResult> c1safe_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Process.Start(f("fixed")); 
        return Ok();
    }

    [HttpGet("c1safe_s7b_taskrun")] public async Task<IActionResult> c1safe_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Process.Start("fixed"); 
        });
        return Ok();
    }

    [HttpGet("c1safe_s7c_await")] public async Task<IActionResult> c1safe_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult("fixed");
        Process.Start(v); 
        return Ok();
    }

    [HttpGet("c1safe_s7d_action")] public async Task<IActionResult> c1safe_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Process.Start(v);  };
        act("fixed");
        return Ok();
    }

    [HttpGet("c1safe_s7e_local")] public async Task<IActionResult> c1safe_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Process.Start(L("fixed")); 
        return Ok();
    }

    [HttpGet("c1safe_s8a_ternary")] public async Task<IActionResult> c1safe_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? "fixed" : "x";
        Process.Start(v); 
        return Ok();
    }

    [HttpGet("c1safe_s8b_coalesce")] public async Task<IActionResult> c1safe_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = "fixed" ?? "d";
        Process.Start(v); 
        return Ok();
    }

    [HttpGet("c1safe_s8c_switch")] public async Task<IActionResult> c1safe_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => "fixed", _ => "x" };
        Process.Start(v); 
        return Ok();
    }

    [HttpGet("c1safe_s8d_ifelse")] public async Task<IActionResult> c1safe_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = "fixed"; } else { v = "x"; }
        Process.Start(v); 
        return Ok();
    }

    [HttpGet("c1safe_s9a_trim")] public async Task<IActionResult> c1safe_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("fixed".Trim()); 
        return Ok();
    }

    [HttpGet("c1safe_s9b_lower")] public async Task<IActionResult> c1safe_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("fixed".ToLowerInvariant()); 
        return Ok();
    }

    [HttpGet("c1safe_s9c_replace")] public async Task<IActionResult> c1safe_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("fixed".Replace("a", "b")); 
        return Ok();
    }

    [HttpGet("c1safe_s9d_substr")] public async Task<IActionResult> c1safe_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("fixed".Substring(1)); 
        return Ok();
    }

    [HttpGet("c1safe_s9e_chain")] public async Task<IActionResult> c1safe_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("fixed".Trim().ToUpperInvariant().Normalize()); 
        return Ok();
    }

    [HttpGet("c2_s1a_prop")] public async Task<IActionResult> c2_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        Process.Start("/bin/sh", "-c " + d.Value);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s1b_ctor")] public async Task<IActionResult> c2_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        Process.Start("/bin/sh", "-c " + d.A);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s1c_propset")] public async Task<IActionResult> c2_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        Process.Start("/bin/sh", "-c " + d.Value);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s2a_decon")] public async Task<IActionResult> c2_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        Process.Start("/bin/sh", "-c " + a);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s2b_tuple")] public async Task<IActionResult> c2_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        Process.Start("/bin/sh", "-c " + t.Item1);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s2c_named")] public async Task<IActionResult> c2_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        Process.Start("/bin/sh", "-c " + a);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s3_field")] public async Task<IActionResult> c2_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_c2_s3 = q;
        Run_c2_s3();
        return Ok();
    }
    private string _f_c2_s3;
    private void Run_c2_s3() { Process.Start("/bin/sh", "-c " + _f_c2_s3);  } // EXPECT: CMD_INJ

    [HttpGet("c2_s3b_prop")] public async Task<IActionResult> c2_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_c2 = q;
        Run_c2_s3b();
        return Ok();
    }
    private string Cur_c2 { get; set; }
    private void Run_c2_s3b() { Process.Start("/bin/sh", "-c " + Cur_c2);  } // EXPECT: CMD_INJ

    [HttpGet("c2_s4a_helper1")] public async Task<IActionResult> c2_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + Id_c2(q));  // EXPECT: CMD_INJ
        return Ok();
    }
    private static string Id_c2(string v) => v;

    [HttpGet("c2_s4b_helper2")] public async Task<IActionResult> c2_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + Outer_c2(q));  // EXPECT: CMD_INJ
        return Ok();
    }
    private static string Inner_c2(string v) { return v; }
    private static string Outer_c2(string v) { var r = Inner_c2(v); return r; }

    [HttpGet("c2_s4c_helper_sink")] public async Task<IActionResult> c2_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_c2(q);
        return Ok();
    }
    private void Do_c2(string v) { Process.Start("/bin/sh", "-c " + v);  } // EXPECT: CMD_INJ

    [HttpGet("c2_s4d_helper_sink2")] public async Task<IActionResult> c2_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_c2(q);
        return Ok();
    }
    private void Do2_c2(string v) { Process.Start("/bin/sh", "-c " + v);  } // EXPECT: CMD_INJ
    private void Mid_c2(string v) { Do2_c2(v); }

    [HttpGet("c2_s4e_helper_wrap")] public async Task<IActionResult> c2_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + Wrap_c2(q));  // EXPECT: CMD_INJ
        return Ok();
    }
    private static string Wrap_c2(string v) => "/w/" + v;

    [HttpGet("c2_s5a_list")] public async Task<IActionResult> c2_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        Process.Start("/bin/sh", "-c " + l[0]);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s5b_dict")] public async Task<IActionResult> c2_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        Process.Start("/bin/sh", "-c " + m["k"]);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s5c_foreach")] public async Task<IActionResult> c2_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        Process.Start("/bin/sh", "-c " + s);  // EXPECT: CMD_INJ
        }
        return Ok();
    }

    [HttpGet("c2_s5d_linq")] public async Task<IActionResult> c2_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + new[] { q }.First());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s5e_listinit")] public async Task<IActionResult> c2_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        Process.Start("/bin/sh", "-c " + l.Last());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s6a_pluseq")] public async Task<IActionResult> c2_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        Process.Start("/bin/sh", "-c " + s);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s6b_sb")] public async Task<IActionResult> c2_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        Process.Start("/bin/sh", "-c " + sb.ToString());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s6c_format")] public async Task<IActionResult> c2_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + string.Format("x {0}", q));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s6d_join")] public async Task<IActionResult> c2_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + string.Join(" ", "a", q));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s6e_interp")] public async Task<IActionResult> c2_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        Process.Start("/bin/sh", "-c " + s);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s6f_concat")] public async Task<IActionResult> c2_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        Process.Start("/bin/sh", "-c " + s);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s7a_func")] public async Task<IActionResult> c2_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Process.Start("/bin/sh", "-c " + f(q));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s7b_taskrun")] public async Task<IActionResult> c2_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Process.Start("/bin/sh", "-c " + q);  // EXPECT: CMD_INJ
        });
        return Ok();
    }

    [HttpGet("c2_s7c_await")] public async Task<IActionResult> c2_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        Process.Start("/bin/sh", "-c " + v);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s7d_action")] public async Task<IActionResult> c2_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Process.Start("/bin/sh", "-c " + v);  }; // EXPECT: CMD_INJ
        act(q);
        return Ok();
    }

    [HttpGet("c2_s7e_local")] public async Task<IActionResult> c2_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Process.Start("/bin/sh", "-c " + L(q));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s8a_ternary")] public async Task<IActionResult> c2_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        Process.Start("/bin/sh", "-c " + v);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s8b_coalesce")] public async Task<IActionResult> c2_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        Process.Start("/bin/sh", "-c " + v);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s8c_switch")] public async Task<IActionResult> c2_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        Process.Start("/bin/sh", "-c " + v);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s8d_ifelse")] public async Task<IActionResult> c2_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        Process.Start("/bin/sh", "-c " + v);  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s9a_trim")] public async Task<IActionResult> c2_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + q.Trim());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s9b_lower")] public async Task<IActionResult> c2_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + q.ToLowerInvariant());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s9c_replace")] public async Task<IActionResult> c2_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + q.Replace("a", "b"));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s9d_substr")] public async Task<IActionResult> c2_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + q.Substring(1));  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c2_s9e_chain")] public async Task<IActionResult> c2_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/sh", "-c " + q.Trim().ToUpperInvariant().Normalize());  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s1a_prop")] public async Task<IActionResult> c3_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + d.Value });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s1b_ctor")] public async Task<IActionResult> c3_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + d.A });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s1c_propset")] public async Task<IActionResult> c3_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + d.Value });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s2a_decon")] public async Task<IActionResult> c3_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + a });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s2b_tuple")] public async Task<IActionResult> c3_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + t.Item1 });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s2c_named")] public async Task<IActionResult> c3_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + a });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s3_field")] public async Task<IActionResult> c3_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_c3_s3 = q;
        Run_c3_s3();
        return Ok();
    }
    private string _f_c3_s3;
    private void Run_c3_s3() { Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + _f_c3_s3 });  } // EXPECT: CMD_INJ

    [HttpGet("c3_s3b_prop")] public async Task<IActionResult> c3_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_c3 = q;
        Run_c3_s3b();
        return Ok();
    }
    private string Cur_c3 { get; set; }
    private void Run_c3_s3b() { Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + Cur_c3 });  } // EXPECT: CMD_INJ

    [HttpGet("c3_s4a_helper1")] public async Task<IActionResult> c3_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + Id_c3(q) });  // EXPECT: CMD_INJ
        return Ok();
    }
    private static string Id_c3(string v) => v;

    [HttpGet("c3_s4b_helper2")] public async Task<IActionResult> c3_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + Outer_c3(q) });  // EXPECT: CMD_INJ
        return Ok();
    }
    private static string Inner_c3(string v) { return v; }
    private static string Outer_c3(string v) { var r = Inner_c3(v); return r; }

    [HttpGet("c3_s4c_helper_sink")] public async Task<IActionResult> c3_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_c3(q);
        return Ok();
    }
    private void Do_c3(string v) { Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + v });  } // EXPECT: CMD_INJ

    [HttpGet("c3_s4d_helper_sink2")] public async Task<IActionResult> c3_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_c3(q);
        return Ok();
    }
    private void Do2_c3(string v) { Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + v });  } // EXPECT: CMD_INJ
    private void Mid_c3(string v) { Do2_c3(v); }

    [HttpGet("c3_s4e_helper_wrap")] public async Task<IActionResult> c3_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + Wrap_c3(q) });  // EXPECT: CMD_INJ
        return Ok();
    }
    private static string Wrap_c3(string v) => "/w/" + v;

    [HttpGet("c3_s5a_list")] public async Task<IActionResult> c3_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + l[0] });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s5b_dict")] public async Task<IActionResult> c3_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + m["k"] });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s5c_foreach")] public async Task<IActionResult> c3_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + s });  // EXPECT: CMD_INJ
        }
        return Ok();
    }

    [HttpGet("c3_s5d_linq")] public async Task<IActionResult> c3_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + new[] { q }.First() });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s5e_listinit")] public async Task<IActionResult> c3_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + l.Last() });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s6a_pluseq")] public async Task<IActionResult> c3_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + s });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s6b_sb")] public async Task<IActionResult> c3_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + sb.ToString() });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s6c_format")] public async Task<IActionResult> c3_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + string.Format("x {0}", q) });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s6d_join")] public async Task<IActionResult> c3_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + string.Join(" ", "a", q) });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s6e_interp")] public async Task<IActionResult> c3_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + s });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s6f_concat")] public async Task<IActionResult> c3_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + s });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s7a_func")] public async Task<IActionResult> c3_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + f(q) });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s7b_taskrun")] public async Task<IActionResult> c3_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + q });  // EXPECT: CMD_INJ
        });
        return Ok();
    }

    [HttpGet("c3_s7c_await")] public async Task<IActionResult> c3_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + v });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s7d_action")] public async Task<IActionResult> c3_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + v });  }; // EXPECT: CMD_INJ
        act(q);
        return Ok();
    }

    [HttpGet("c3_s7e_local")] public async Task<IActionResult> c3_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + L(q) });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s8a_ternary")] public async Task<IActionResult> c3_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + v });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s8b_coalesce")] public async Task<IActionResult> c3_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + v });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s8c_switch")] public async Task<IActionResult> c3_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + v });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s8d_ifelse")] public async Task<IActionResult> c3_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + v });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s9a_trim")] public async Task<IActionResult> c3_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + q.Trim() });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s9b_lower")] public async Task<IActionResult> c3_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + q.ToLowerInvariant() });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s9c_replace")] public async Task<IActionResult> c3_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + q.Replace("a", "b") });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s9d_substr")] public async Task<IActionResult> c3_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + q.Substring(1) });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("c3_s9e_chain")] public async Task<IActionResult> c3_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(new ProcessStartInfo { FileName = "bash", Arguments = "-c " + q.Trim().ToUpperInvariant().Normalize() });  // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("x_psi_steps")] public async Task<IActionResult> x_psi_steps([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var psi = new ProcessStartInfo();
        psi.FileName = "cmd.exe";
        psi.Arguments = "/c " + q; // EXPECT: CMD_INJ
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("x_psi_steps_renamed")] public async Task<IActionResult> x_psi_steps_renamed([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var info = new ProcessStartInfo();
        info.FileName = "cmd.exe";
        info.Arguments = "/c " + q; // EXPECT: CMD_INJ
        Process.Start(info);
        return Ok();
    }

    [HttpGet("x_psi_filename")] public async Task<IActionResult> x_psi_filename([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var psi = new ProcessStartInfo();
        psi.FileName = q; // EXPECT: CMD_INJ
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("x_psi_plusEq")] public async Task<IActionResult> x_psi_plusEq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var psi = new ProcessStartInfo("bash");
        psi.Arguments = "-c ";
        psi.Arguments += q; // EXPECT: CMD_INJ
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("x_psi_ctor2")] public async Task<IActionResult> x_psi_ctor2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var psi = new ProcessStartInfo("bash", "-c " + q); // EXPECT: CMD_INJ
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("x_psi_proc")] public async Task<IActionResult> x_psi_proc([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var psi = new ProcessStartInfo { FileName = "sh", Arguments = $"-c {q}" }; // EXPECT: CMD_INJ
        using var p = new Process { StartInfo = psi };
        p.Start();
        return Ok();
    }

    [HttpGet("x_psi_startinfo")] public async Task<IActionResult> x_psi_startinfo([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var p = new Process();
        p.StartInfo.FileName = "sh";
        p.StartInfo.Arguments = "-c " + q; // EXPECT: CMD_INJ
        p.Start();
        return Ok();
    }

    [HttpGet("x_psi_factory")] public async Task<IActionResult> x_psi_factory([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var p = Build_x1(q);
        Process.Start(p);
        return Ok();
    }
    private static ProcessStartInfo Build_x1(string a) { var i = new ProcessStartInfo("bash"); i.Arguments = "-c " + a;  return i; } // EXPECT: CMD_INJ

    [HttpGet("x_psi_factory_init")] public async Task<IActionResult> x_psi_factory_init([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start(Build_x2(q));
        return Ok();
    }
    private static ProcessStartInfo Build_x2(string a) => new ProcessStartInfo { FileName = "bash", Arguments = a };  // EXPECT: CMD_INJ

    [HttpGet("x_psi_field")] public async Task<IActionResult> x_psi_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _psi.Arguments = "-c " + q; // EXPECT: CMD_INJ
        Launch_x3();
        return Ok();
    }
    private readonly ProcessStartInfo _psi = new ProcessStartInfo("bash");
    private void Launch_x3() { Process.Start(_psi); }

    [HttpGet("x_psi_cond")] public async Task<IActionResult> x_psi_cond([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var psi = new ProcessStartInfo("bash");
        psi.Arguments = flag ? "-c " + q : "-c ls"; // EXPECT: CMD_INJ
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("x_psi_array_join")] public async Task<IActionResult> x_psi_array_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var parts = new List<string> { "-c", q };
        Process.Start("bash", string.Join(" ", parts)); // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("x_psi_lambda")] public async Task<IActionResult> x_psi_lambda([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, Process> go = a => Process.Start("bash", a); // EXPECT: CMD_INJ
        go("-c " + q);
        return Ok();
    }

    [HttpGet("x_cmdc")] public async Task<IActionResult> x_cmdc([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("cmd.exe", "/c ping " + q); // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("x_bashc_interp")] public async Task<IActionResult> x_bashc_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("/bin/bash", $"-c \"grep {q} /var/log/x\""); // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("x_header_src")] public async Task<IActionResult> x_header_src([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var h = Request.Headers["X-Cmd"].ToString();
        Process.Start(h); // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("x_form_src")] public async Task<IActionResult> x_form_src([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var h = Request.Form["cmd"];
        Process.Start("sh", "-c " + h); // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("x_model_src")] public async Task<IActionResult> x_model_src([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("sh", "-c " + mdl.Value); // EXPECT: CMD_INJ
        return Ok();
    }

    [HttpGet("x_arglist_shell")] public async Task<IActionResult> x_arglist_shell([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var psi = new ProcessStartInfo("/bin/sh");
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(q); // EXPECT: CMD_INJ
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("safe_arglist")] public async Task<IActionResult> safe_arglist([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var psi = new ProcessStartInfo("grep");
        psi.ArgumentList.Add(q);
        psi.ArgumentList.Add("/var/log/x");
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("safe_const_args")] public async Task<IActionResult> safe_const_args([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var psi = new ProcessStartInfo { FileName = "ls", Arguments = "-l" };
        Process.Start(psi);
        return Ok();
    }

    [HttpGet("safe_allowlist")] public async Task<IActionResult> safe_allowlist([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var allowed = new[] { "ls", "pwd" };
        if (!allowed.Contains(q)) { return BadRequest(); }
        Process.Start(q);
        return Ok();
    }

    [HttpGet("safe_enum")] public async Task<IActionResult> safe_enum([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        if (!Enum.TryParse<Tool>(q, out var t)) { return BadRequest(); }
        Process.Start(t.ToString());
        return Ok();
    }

    [HttpGet("safe_switch")] public async Task<IActionResult> safe_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var exe = q switch { "a" => "/bin/a", "b" => "/bin/b", _ => "/bin/c" };
        Process.Start(exe);
        return Ok();
    }

    [HttpGet("safe_int")] public async Task<IActionResult> safe_int([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var n = int.Parse(q);
        Process.Start("sleep", n.ToString());
        return Ok();
    }

    [HttpGet("safe_guid")] public async Task<IActionResult> safe_guid([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var g = Guid.Parse(q);
        Process.Start("cat", "/tmp/" + g);
        return Ok();
    }

    [HttpGet("safe_replaced_overwritten")] public async Task<IActionResult> safe_replaced_overwritten([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var a = q;
        a = "ls";
        Process.Start(a);
        return Ok();
    }

    [HttpGet("safe_other_param")] public async Task<IActionResult> safe_other_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Process.Start("ls", q.Length.ToString());
        return Ok();
    }


}
