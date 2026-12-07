// FIXTURE-RULES: NOSQL_INJ
using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Azure.Cosmos;
using MongoDB.Bson;
using MongoDB.Bson.Serialization;
using MongoDB.Driver;

namespace VetGate.Fixtures.GridNoSql;

public class Dto { public string Value { get; set; } }
public record Pair(string A, string B);

public class NoSqlGrid : Controller
{
    private readonly IMongoCollection<BsonDocument> _col = null;
    private readonly Container _container = null;

    [HttpGet("n1_s1a_prop")] public async Task<IActionResult> n1_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        _col.Find(BsonDocument.Parse(d.Value)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s1b_ctor")] public async Task<IActionResult> n1_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        _col.Find(BsonDocument.Parse(d.A)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s1c_propset")] public async Task<IActionResult> n1_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        _col.Find(BsonDocument.Parse(d.Value)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s2a_decon")] public async Task<IActionResult> n1_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        _col.Find(BsonDocument.Parse(a)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s2b_tuple")] public async Task<IActionResult> n1_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        _col.Find(BsonDocument.Parse(t.Item1)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s2c_named")] public async Task<IActionResult> n1_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        _col.Find(BsonDocument.Parse(a)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s3_field")] public async Task<IActionResult> n1_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_n1_s3 = q;
        Run_n1_s3();
        return Ok();
    }
    private string _f_n1_s3;
    private void Run_n1_s3() { _col.Find(BsonDocument.Parse(_f_n1_s3)).ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n1_s3b_prop")] public async Task<IActionResult> n1_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_n1 = q;
        Run_n1_s3b();
        return Ok();
    }
    private string Cur_n1 { get; set; }
    private void Run_n1_s3b() { _col.Find(BsonDocument.Parse(Cur_n1)).ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n1_s4a_helper1")] public async Task<IActionResult> n1_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(Id_n1(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Id_n1(string v) => v;

    [HttpGet("n1_s4b_helper2")] public async Task<IActionResult> n1_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(Outer_n1(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Inner_n1(string v) { return v; }
    private static string Outer_n1(string v) { var r = Inner_n1(v); return r; }

    [HttpGet("n1_s4c_helper_sink")] public async Task<IActionResult> n1_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_n1(q);
        return Ok();
    }
    private void Do_n1(string v) { _col.Find(BsonDocument.Parse(v)).ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n1_s4d_helper_sink2")] public async Task<IActionResult> n1_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_n1(q);
        return Ok();
    }
    private void Do2_n1(string v) { _col.Find(BsonDocument.Parse(v)).ToList();  } // EXPECT: NOSQL_INJ
    private void Mid_n1(string v) { Do2_n1(v); }

    [HttpGet("n1_s4e_helper_wrap")] public async Task<IActionResult> n1_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(Wrap_n1(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Wrap_n1(string v) => "/w/" + v;

    [HttpGet("n1_s5a_list")] public async Task<IActionResult> n1_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        _col.Find(BsonDocument.Parse(l[0])).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s5b_dict")] public async Task<IActionResult> n1_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        _col.Find(BsonDocument.Parse(m["k"])).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s5c_foreach")] public async Task<IActionResult> n1_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        _col.Find(BsonDocument.Parse(s)).ToList();  // EXPECT: NOSQL_INJ
        }
        return Ok();
    }

    [HttpGet("n1_s5d_linq")] public async Task<IActionResult> n1_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(new[] { q }.First())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s5e_listinit")] public async Task<IActionResult> n1_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        _col.Find(BsonDocument.Parse(l.Last())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s6a_pluseq")] public async Task<IActionResult> n1_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        _col.Find(BsonDocument.Parse(s)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s6b_sb")] public async Task<IActionResult> n1_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        _col.Find(BsonDocument.Parse(sb.ToString())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s6c_format")] public async Task<IActionResult> n1_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(string.Format("x {0}", q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s6d_join")] public async Task<IActionResult> n1_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(string.Join(" ", "a", q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s6e_interp")] public async Task<IActionResult> n1_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        _col.Find(BsonDocument.Parse(s)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s6f_concat")] public async Task<IActionResult> n1_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        _col.Find(BsonDocument.Parse(s)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s7a_func")] public async Task<IActionResult> n1_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _col.Find(BsonDocument.Parse(f(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s7b_taskrun")] public async Task<IActionResult> n1_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _col.Find(BsonDocument.Parse(q)).ToList();  // EXPECT: NOSQL_INJ
        });
        return Ok();
    }

    [HttpGet("n1_s7c_await")] public async Task<IActionResult> n1_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        _col.Find(BsonDocument.Parse(v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s7d_action")] public async Task<IActionResult> n1_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _col.Find(BsonDocument.Parse(v)).ToList();  }; // EXPECT: NOSQL_INJ
        act(q);
        return Ok();
    }

    [HttpGet("n1_s7e_local")] public async Task<IActionResult> n1_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _col.Find(BsonDocument.Parse(L(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s8a_ternary")] public async Task<IActionResult> n1_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        _col.Find(BsonDocument.Parse(v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s8b_coalesce")] public async Task<IActionResult> n1_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        _col.Find(BsonDocument.Parse(v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s8c_switch")] public async Task<IActionResult> n1_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        _col.Find(BsonDocument.Parse(v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s8d_ifelse")] public async Task<IActionResult> n1_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        _col.Find(BsonDocument.Parse(v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s9a_trim")] public async Task<IActionResult> n1_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(q.Trim())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s9b_lower")] public async Task<IActionResult> n1_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(q.ToLowerInvariant())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s9c_replace")] public async Task<IActionResult> n1_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(q.Replace("a", "b"))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s9d_substr")] public async Task<IActionResult> n1_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(q.Substring(1))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1_s9e_chain")] public async Task<IActionResult> n1_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(q.Trim().ToUpperInvariant().Normalize())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n1safe_s1a_prop")] public async Task<IActionResult> n1safe_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = "fixed" };
        _col.Find(BsonDocument.Parse(d.Value)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s1b_ctor")] public async Task<IActionResult> n1safe_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair("fixed", "k");
        _col.Find(BsonDocument.Parse(d.A)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s1c_propset")] public async Task<IActionResult> n1safe_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = "fixed";
        _col.Find(BsonDocument.Parse(d.Value)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s2a_decon")] public async Task<IActionResult> n1safe_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = ("fixed", "x");
        _col.Find(BsonDocument.Parse(a)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s2b_tuple")] public async Task<IActionResult> n1safe_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = ("fixed", 1);
        _col.Find(BsonDocument.Parse(t.Item1)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s2c_named")] public async Task<IActionResult> n1safe_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = ("fixed", "k");
        _col.Find(BsonDocument.Parse(a)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s3_field")] public async Task<IActionResult> n1safe_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_n1safe_s3 = "fixed";
        Run_n1safe_s3();
        return Ok();
    }
    private string _f_n1safe_s3;
    private void Run_n1safe_s3() { _col.Find(BsonDocument.Parse(_f_n1safe_s3)).ToList();  }

    [HttpGet("n1safe_s3b_prop")] public async Task<IActionResult> n1safe_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_n1safe = "fixed";
        Run_n1safe_s3b();
        return Ok();
    }
    private string Cur_n1safe { get; set; }
    private void Run_n1safe_s3b() { _col.Find(BsonDocument.Parse(Cur_n1safe)).ToList();  }

    [HttpGet("n1safe_s4a_helper1")] public async Task<IActionResult> n1safe_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(Id_n1safe("fixed"))).ToList(); 
        return Ok();
    }
    private static string Id_n1safe(string v) => v;

    [HttpGet("n1safe_s4b_helper2")] public async Task<IActionResult> n1safe_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(Outer_n1safe("fixed"))).ToList(); 
        return Ok();
    }
    private static string Inner_n1safe(string v) { return v; }
    private static string Outer_n1safe(string v) { var r = Inner_n1safe(v); return r; }

    [HttpGet("n1safe_s4c_helper_sink")] public async Task<IActionResult> n1safe_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_n1safe("fixed");
        return Ok();
    }
    private void Do_n1safe(string v) { _col.Find(BsonDocument.Parse(v)).ToList();  }

    [HttpGet("n1safe_s4d_helper_sink2")] public async Task<IActionResult> n1safe_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_n1safe("fixed");
        return Ok();
    }
    private void Do2_n1safe(string v) { _col.Find(BsonDocument.Parse(v)).ToList();  }
    private void Mid_n1safe(string v) { Do2_n1safe(v); }

    [HttpGet("n1safe_s4e_helper_wrap")] public async Task<IActionResult> n1safe_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(Wrap_n1safe("fixed"))).ToList(); 
        return Ok();
    }
    private static string Wrap_n1safe(string v) => "/w/" + v;

    [HttpGet("n1safe_s5a_list")] public async Task<IActionResult> n1safe_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add("fixed");
        _col.Find(BsonDocument.Parse(l[0])).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s5b_dict")] public async Task<IActionResult> n1safe_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = "fixed";
        _col.Find(BsonDocument.Parse(m["k"])).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s5c_foreach")] public async Task<IActionResult> n1safe_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { "fixed" }) {
        _col.Find(BsonDocument.Parse(s)).ToList(); 
        }
        return Ok();
    }

    [HttpGet("n1safe_s5d_linq")] public async Task<IActionResult> n1safe_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(new[] { "fixed" }.First())).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s5e_listinit")] public async Task<IActionResult> n1safe_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", "fixed" };
        _col.Find(BsonDocument.Parse(l.Last())).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s6a_pluseq")] public async Task<IActionResult> n1safe_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += "fixed";
        _col.Find(BsonDocument.Parse(s)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s6b_sb")] public async Task<IActionResult> n1safe_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append("fixed");
        _col.Find(BsonDocument.Parse(sb.ToString())).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s6c_format")] public async Task<IActionResult> n1safe_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(string.Format("x {0}", "fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s6d_join")] public async Task<IActionResult> n1safe_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(string.Join(" ", "a", "fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s6e_interp")] public async Task<IActionResult> n1safe_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {"fixed"} y";
        _col.Find(BsonDocument.Parse(s)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s6f_concat")] public async Task<IActionResult> n1safe_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", "fixed");
        _col.Find(BsonDocument.Parse(s)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s7a_func")] public async Task<IActionResult> n1safe_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _col.Find(BsonDocument.Parse(f("fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s7b_taskrun")] public async Task<IActionResult> n1safe_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _col.Find(BsonDocument.Parse("fixed")).ToList(); 
        });
        return Ok();
    }

    [HttpGet("n1safe_s7c_await")] public async Task<IActionResult> n1safe_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult("fixed");
        _col.Find(BsonDocument.Parse(v)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s7d_action")] public async Task<IActionResult> n1safe_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _col.Find(BsonDocument.Parse(v)).ToList();  };
        act("fixed");
        return Ok();
    }

    [HttpGet("n1safe_s7e_local")] public async Task<IActionResult> n1safe_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _col.Find(BsonDocument.Parse(L("fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s8a_ternary")] public async Task<IActionResult> n1safe_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? "fixed" : "x";
        _col.Find(BsonDocument.Parse(v)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s8b_coalesce")] public async Task<IActionResult> n1safe_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = "fixed" ?? "d";
        _col.Find(BsonDocument.Parse(v)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s8c_switch")] public async Task<IActionResult> n1safe_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => "fixed", _ => "x" };
        _col.Find(BsonDocument.Parse(v)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s8d_ifelse")] public async Task<IActionResult> n1safe_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = "fixed"; } else { v = "x"; }
        _col.Find(BsonDocument.Parse(v)).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s9a_trim")] public async Task<IActionResult> n1safe_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse("fixed".Trim())).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s9b_lower")] public async Task<IActionResult> n1safe_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse("fixed".ToLowerInvariant())).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s9c_replace")] public async Task<IActionResult> n1safe_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse("fixed".Replace("a", "b"))).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s9d_substr")] public async Task<IActionResult> n1safe_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse("fixed".Substring(1))).ToList(); 
        return Ok();
    }

    [HttpGet("n1safe_s9e_chain")] public async Task<IActionResult> n1safe_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse("fixed".Trim().ToUpperInvariant().Normalize())).ToList(); 
        return Ok();
    }

    [HttpGet("n2_s1a_prop")] public async Task<IActionResult> n2_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        _col.Find(new JsonFilterDefinition<BsonDocument>(d.Value)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s1b_ctor")] public async Task<IActionResult> n2_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        _col.Find(new JsonFilterDefinition<BsonDocument>(d.A)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s1c_propset")] public async Task<IActionResult> n2_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        _col.Find(new JsonFilterDefinition<BsonDocument>(d.Value)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s2a_decon")] public async Task<IActionResult> n2_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        _col.Find(new JsonFilterDefinition<BsonDocument>(a)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s2b_tuple")] public async Task<IActionResult> n2_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        _col.Find(new JsonFilterDefinition<BsonDocument>(t.Item1)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s2c_named")] public async Task<IActionResult> n2_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        _col.Find(new JsonFilterDefinition<BsonDocument>(a)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s3_field")] public async Task<IActionResult> n2_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_n2_s3 = q;
        Run_n2_s3();
        return Ok();
    }
    private string _f_n2_s3;
    private void Run_n2_s3() { _col.Find(new JsonFilterDefinition<BsonDocument>(_f_n2_s3)).ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n2_s3b_prop")] public async Task<IActionResult> n2_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_n2 = q;
        Run_n2_s3b();
        return Ok();
    }
    private string Cur_n2 { get; set; }
    private void Run_n2_s3b() { _col.Find(new JsonFilterDefinition<BsonDocument>(Cur_n2)).ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n2_s4a_helper1")] public async Task<IActionResult> n2_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(Id_n2(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Id_n2(string v) => v;

    [HttpGet("n2_s4b_helper2")] public async Task<IActionResult> n2_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(Outer_n2(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Inner_n2(string v) { return v; }
    private static string Outer_n2(string v) { var r = Inner_n2(v); return r; }

    [HttpGet("n2_s4c_helper_sink")] public async Task<IActionResult> n2_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_n2(q);
        return Ok();
    }
    private void Do_n2(string v) { _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n2_s4d_helper_sink2")] public async Task<IActionResult> n2_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_n2(q);
        return Ok();
    }
    private void Do2_n2(string v) { _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  } // EXPECT: NOSQL_INJ
    private void Mid_n2(string v) { Do2_n2(v); }

    [HttpGet("n2_s4e_helper_wrap")] public async Task<IActionResult> n2_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(Wrap_n2(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Wrap_n2(string v) => "/w/" + v;

    [HttpGet("n2_s5a_list")] public async Task<IActionResult> n2_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        _col.Find(new JsonFilterDefinition<BsonDocument>(l[0])).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s5b_dict")] public async Task<IActionResult> n2_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        _col.Find(new JsonFilterDefinition<BsonDocument>(m["k"])).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s5c_foreach")] public async Task<IActionResult> n2_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        _col.Find(new JsonFilterDefinition<BsonDocument>(s)).ToList();  // EXPECT: NOSQL_INJ
        }
        return Ok();
    }

    [HttpGet("n2_s5d_linq")] public async Task<IActionResult> n2_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(new[] { q }.First())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s5e_listinit")] public async Task<IActionResult> n2_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        _col.Find(new JsonFilterDefinition<BsonDocument>(l.Last())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s6a_pluseq")] public async Task<IActionResult> n2_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        _col.Find(new JsonFilterDefinition<BsonDocument>(s)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s6b_sb")] public async Task<IActionResult> n2_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        _col.Find(new JsonFilterDefinition<BsonDocument>(sb.ToString())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s6c_format")] public async Task<IActionResult> n2_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(string.Format("x {0}", q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s6d_join")] public async Task<IActionResult> n2_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(string.Join(" ", "a", q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s6e_interp")] public async Task<IActionResult> n2_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        _col.Find(new JsonFilterDefinition<BsonDocument>(s)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s6f_concat")] public async Task<IActionResult> n2_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        _col.Find(new JsonFilterDefinition<BsonDocument>(s)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s7a_func")] public async Task<IActionResult> n2_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _col.Find(new JsonFilterDefinition<BsonDocument>(f(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s7b_taskrun")] public async Task<IActionResult> n2_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _col.Find(new JsonFilterDefinition<BsonDocument>(q)).ToList();  // EXPECT: NOSQL_INJ
        });
        return Ok();
    }

    [HttpGet("n2_s7c_await")] public async Task<IActionResult> n2_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s7d_action")] public async Task<IActionResult> n2_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  }; // EXPECT: NOSQL_INJ
        act(q);
        return Ok();
    }

    [HttpGet("n2_s7e_local")] public async Task<IActionResult> n2_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _col.Find(new JsonFilterDefinition<BsonDocument>(L(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s8a_ternary")] public async Task<IActionResult> n2_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s8b_coalesce")] public async Task<IActionResult> n2_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s8c_switch")] public async Task<IActionResult> n2_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s8d_ifelse")] public async Task<IActionResult> n2_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s9a_trim")] public async Task<IActionResult> n2_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(q.Trim())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s9b_lower")] public async Task<IActionResult> n2_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(q.ToLowerInvariant())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s9c_replace")] public async Task<IActionResult> n2_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(q.Replace("a", "b"))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s9d_substr")] public async Task<IActionResult> n2_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(q.Substring(1))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2_s9e_chain")] public async Task<IActionResult> n2_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(q.Trim().ToUpperInvariant().Normalize())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n2safe_s1a_prop")] public async Task<IActionResult> n2safe_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = "fixed" };
        _col.Find(new JsonFilterDefinition<BsonDocument>(d.Value)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s1b_ctor")] public async Task<IActionResult> n2safe_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair("fixed", "k");
        _col.Find(new JsonFilterDefinition<BsonDocument>(d.A)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s1c_propset")] public async Task<IActionResult> n2safe_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = "fixed";
        _col.Find(new JsonFilterDefinition<BsonDocument>(d.Value)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s2a_decon")] public async Task<IActionResult> n2safe_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = ("fixed", "x");
        _col.Find(new JsonFilterDefinition<BsonDocument>(a)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s2b_tuple")] public async Task<IActionResult> n2safe_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = ("fixed", 1);
        _col.Find(new JsonFilterDefinition<BsonDocument>(t.Item1)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s2c_named")] public async Task<IActionResult> n2safe_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = ("fixed", "k");
        _col.Find(new JsonFilterDefinition<BsonDocument>(a)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s3_field")] public async Task<IActionResult> n2safe_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_n2safe_s3 = "fixed";
        Run_n2safe_s3();
        return Ok();
    }
    private string _f_n2safe_s3;
    private void Run_n2safe_s3() { _col.Find(new JsonFilterDefinition<BsonDocument>(_f_n2safe_s3)).ToList();  }

    [HttpGet("n2safe_s3b_prop")] public async Task<IActionResult> n2safe_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_n2safe = "fixed";
        Run_n2safe_s3b();
        return Ok();
    }
    private string Cur_n2safe { get; set; }
    private void Run_n2safe_s3b() { _col.Find(new JsonFilterDefinition<BsonDocument>(Cur_n2safe)).ToList();  }

    [HttpGet("n2safe_s4a_helper1")] public async Task<IActionResult> n2safe_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(Id_n2safe("fixed"))).ToList(); 
        return Ok();
    }
    private static string Id_n2safe(string v) => v;

    [HttpGet("n2safe_s4b_helper2")] public async Task<IActionResult> n2safe_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(Outer_n2safe("fixed"))).ToList(); 
        return Ok();
    }
    private static string Inner_n2safe(string v) { return v; }
    private static string Outer_n2safe(string v) { var r = Inner_n2safe(v); return r; }

    [HttpGet("n2safe_s4c_helper_sink")] public async Task<IActionResult> n2safe_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_n2safe("fixed");
        return Ok();
    }
    private void Do_n2safe(string v) { _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  }

    [HttpGet("n2safe_s4d_helper_sink2")] public async Task<IActionResult> n2safe_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_n2safe("fixed");
        return Ok();
    }
    private void Do2_n2safe(string v) { _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  }
    private void Mid_n2safe(string v) { Do2_n2safe(v); }

    [HttpGet("n2safe_s4e_helper_wrap")] public async Task<IActionResult> n2safe_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(Wrap_n2safe("fixed"))).ToList(); 
        return Ok();
    }
    private static string Wrap_n2safe(string v) => "/w/" + v;

    [HttpGet("n2safe_s5a_list")] public async Task<IActionResult> n2safe_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add("fixed");
        _col.Find(new JsonFilterDefinition<BsonDocument>(l[0])).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s5b_dict")] public async Task<IActionResult> n2safe_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = "fixed";
        _col.Find(new JsonFilterDefinition<BsonDocument>(m["k"])).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s5c_foreach")] public async Task<IActionResult> n2safe_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { "fixed" }) {
        _col.Find(new JsonFilterDefinition<BsonDocument>(s)).ToList(); 
        }
        return Ok();
    }

    [HttpGet("n2safe_s5d_linq")] public async Task<IActionResult> n2safe_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(new[] { "fixed" }.First())).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s5e_listinit")] public async Task<IActionResult> n2safe_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", "fixed" };
        _col.Find(new JsonFilterDefinition<BsonDocument>(l.Last())).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s6a_pluseq")] public async Task<IActionResult> n2safe_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += "fixed";
        _col.Find(new JsonFilterDefinition<BsonDocument>(s)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s6b_sb")] public async Task<IActionResult> n2safe_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append("fixed");
        _col.Find(new JsonFilterDefinition<BsonDocument>(sb.ToString())).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s6c_format")] public async Task<IActionResult> n2safe_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(string.Format("x {0}", "fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s6d_join")] public async Task<IActionResult> n2safe_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>(string.Join(" ", "a", "fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s6e_interp")] public async Task<IActionResult> n2safe_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {"fixed"} y";
        _col.Find(new JsonFilterDefinition<BsonDocument>(s)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s6f_concat")] public async Task<IActionResult> n2safe_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", "fixed");
        _col.Find(new JsonFilterDefinition<BsonDocument>(s)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s7a_func")] public async Task<IActionResult> n2safe_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _col.Find(new JsonFilterDefinition<BsonDocument>(f("fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s7b_taskrun")] public async Task<IActionResult> n2safe_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _col.Find(new JsonFilterDefinition<BsonDocument>("fixed")).ToList(); 
        });
        return Ok();
    }

    [HttpGet("n2safe_s7c_await")] public async Task<IActionResult> n2safe_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult("fixed");
        _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s7d_action")] public async Task<IActionResult> n2safe_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList();  };
        act("fixed");
        return Ok();
    }

    [HttpGet("n2safe_s7e_local")] public async Task<IActionResult> n2safe_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _col.Find(new JsonFilterDefinition<BsonDocument>(L("fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s8a_ternary")] public async Task<IActionResult> n2safe_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? "fixed" : "x";
        _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s8b_coalesce")] public async Task<IActionResult> n2safe_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = "fixed" ?? "d";
        _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s8c_switch")] public async Task<IActionResult> n2safe_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => "fixed", _ => "x" };
        _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s8d_ifelse")] public async Task<IActionResult> n2safe_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = "fixed"; } else { v = "x"; }
        _col.Find(new JsonFilterDefinition<BsonDocument>(v)).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s9a_trim")] public async Task<IActionResult> n2safe_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>("fixed".Trim())).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s9b_lower")] public async Task<IActionResult> n2safe_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>("fixed".ToLowerInvariant())).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s9c_replace")] public async Task<IActionResult> n2safe_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>("fixed".Replace("a", "b"))).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s9d_substr")] public async Task<IActionResult> n2safe_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>("fixed".Substring(1))).ToList(); 
        return Ok();
    }

    [HttpGet("n2safe_s9e_chain")] public async Task<IActionResult> n2safe_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new JsonFilterDefinition<BsonDocument>("fixed".Trim().ToUpperInvariant().Normalize())).ToList(); 
        return Ok();
    }

    [HttpGet("n3_s1a_prop")] public async Task<IActionResult> n3_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        _col.Find(new BsonDocument("$where", d.Value)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s1b_ctor")] public async Task<IActionResult> n3_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        _col.Find(new BsonDocument("$where", d.A)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s1c_propset")] public async Task<IActionResult> n3_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        _col.Find(new BsonDocument("$where", d.Value)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s2a_decon")] public async Task<IActionResult> n3_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        _col.Find(new BsonDocument("$where", a)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s2b_tuple")] public async Task<IActionResult> n3_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        _col.Find(new BsonDocument("$where", t.Item1)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s2c_named")] public async Task<IActionResult> n3_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        _col.Find(new BsonDocument("$where", a)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s3_field")] public async Task<IActionResult> n3_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_n3_s3 = q;
        Run_n3_s3();
        return Ok();
    }
    private string _f_n3_s3;
    private void Run_n3_s3() { _col.Find(new BsonDocument("$where", _f_n3_s3)).ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n3_s3b_prop")] public async Task<IActionResult> n3_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_n3 = q;
        Run_n3_s3b();
        return Ok();
    }
    private string Cur_n3 { get; set; }
    private void Run_n3_s3b() { _col.Find(new BsonDocument("$where", Cur_n3)).ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n3_s4a_helper1")] public async Task<IActionResult> n3_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", Id_n3(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Id_n3(string v) => v;

    [HttpGet("n3_s4b_helper2")] public async Task<IActionResult> n3_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", Outer_n3(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Inner_n3(string v) { return v; }
    private static string Outer_n3(string v) { var r = Inner_n3(v); return r; }

    [HttpGet("n3_s4c_helper_sink")] public async Task<IActionResult> n3_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_n3(q);
        return Ok();
    }
    private void Do_n3(string v) { _col.Find(new BsonDocument("$where", v)).ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n3_s4d_helper_sink2")] public async Task<IActionResult> n3_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_n3(q);
        return Ok();
    }
    private void Do2_n3(string v) { _col.Find(new BsonDocument("$where", v)).ToList();  } // EXPECT: NOSQL_INJ
    private void Mid_n3(string v) { Do2_n3(v); }

    [HttpGet("n3_s4e_helper_wrap")] public async Task<IActionResult> n3_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", Wrap_n3(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Wrap_n3(string v) => "/w/" + v;

    [HttpGet("n3_s5a_list")] public async Task<IActionResult> n3_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        _col.Find(new BsonDocument("$where", l[0])).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s5b_dict")] public async Task<IActionResult> n3_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        _col.Find(new BsonDocument("$where", m["k"])).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s5c_foreach")] public async Task<IActionResult> n3_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        _col.Find(new BsonDocument("$where", s)).ToList();  // EXPECT: NOSQL_INJ
        }
        return Ok();
    }

    [HttpGet("n3_s5d_linq")] public async Task<IActionResult> n3_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", new[] { q }.First())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s5e_listinit")] public async Task<IActionResult> n3_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        _col.Find(new BsonDocument("$where", l.Last())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s6a_pluseq")] public async Task<IActionResult> n3_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        _col.Find(new BsonDocument("$where", s)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s6b_sb")] public async Task<IActionResult> n3_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        _col.Find(new BsonDocument("$where", sb.ToString())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s6c_format")] public async Task<IActionResult> n3_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", string.Format("x {0}", q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s6d_join")] public async Task<IActionResult> n3_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", string.Join(" ", "a", q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s6e_interp")] public async Task<IActionResult> n3_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        _col.Find(new BsonDocument("$where", s)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s6f_concat")] public async Task<IActionResult> n3_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        _col.Find(new BsonDocument("$where", s)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s7a_func")] public async Task<IActionResult> n3_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _col.Find(new BsonDocument("$where", f(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s7b_taskrun")] public async Task<IActionResult> n3_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _col.Find(new BsonDocument("$where", q)).ToList();  // EXPECT: NOSQL_INJ
        });
        return Ok();
    }

    [HttpGet("n3_s7c_await")] public async Task<IActionResult> n3_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        _col.Find(new BsonDocument("$where", v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s7d_action")] public async Task<IActionResult> n3_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _col.Find(new BsonDocument("$where", v)).ToList();  }; // EXPECT: NOSQL_INJ
        act(q);
        return Ok();
    }

    [HttpGet("n3_s7e_local")] public async Task<IActionResult> n3_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _col.Find(new BsonDocument("$where", L(q))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s8a_ternary")] public async Task<IActionResult> n3_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        _col.Find(new BsonDocument("$where", v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s8b_coalesce")] public async Task<IActionResult> n3_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        _col.Find(new BsonDocument("$where", v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s8c_switch")] public async Task<IActionResult> n3_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        _col.Find(new BsonDocument("$where", v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s8d_ifelse")] public async Task<IActionResult> n3_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        _col.Find(new BsonDocument("$where", v)).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s9a_trim")] public async Task<IActionResult> n3_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", q.Trim())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s9b_lower")] public async Task<IActionResult> n3_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", q.ToLowerInvariant())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s9c_replace")] public async Task<IActionResult> n3_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", q.Replace("a", "b"))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s9d_substr")] public async Task<IActionResult> n3_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", q.Substring(1))).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3_s9e_chain")] public async Task<IActionResult> n3_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", q.Trim().ToUpperInvariant().Normalize())).ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n3safe_s1a_prop")] public async Task<IActionResult> n3safe_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = "fixed" };
        _col.Find(new BsonDocument("$where", d.Value)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s1b_ctor")] public async Task<IActionResult> n3safe_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair("fixed", "k");
        _col.Find(new BsonDocument("$where", d.A)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s1c_propset")] public async Task<IActionResult> n3safe_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = "fixed";
        _col.Find(new BsonDocument("$where", d.Value)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s2a_decon")] public async Task<IActionResult> n3safe_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = ("fixed", "x");
        _col.Find(new BsonDocument("$where", a)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s2b_tuple")] public async Task<IActionResult> n3safe_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = ("fixed", 1);
        _col.Find(new BsonDocument("$where", t.Item1)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s2c_named")] public async Task<IActionResult> n3safe_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = ("fixed", "k");
        _col.Find(new BsonDocument("$where", a)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s3_field")] public async Task<IActionResult> n3safe_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_n3safe_s3 = "fixed";
        Run_n3safe_s3();
        return Ok();
    }
    private string _f_n3safe_s3;
    private void Run_n3safe_s3() { _col.Find(new BsonDocument("$where", _f_n3safe_s3)).ToList();  }

    [HttpGet("n3safe_s3b_prop")] public async Task<IActionResult> n3safe_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_n3safe = "fixed";
        Run_n3safe_s3b();
        return Ok();
    }
    private string Cur_n3safe { get; set; }
    private void Run_n3safe_s3b() { _col.Find(new BsonDocument("$where", Cur_n3safe)).ToList();  }

    [HttpGet("n3safe_s4a_helper1")] public async Task<IActionResult> n3safe_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", Id_n3safe("fixed"))).ToList(); 
        return Ok();
    }
    private static string Id_n3safe(string v) => v;

    [HttpGet("n3safe_s4b_helper2")] public async Task<IActionResult> n3safe_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", Outer_n3safe("fixed"))).ToList(); 
        return Ok();
    }
    private static string Inner_n3safe(string v) { return v; }
    private static string Outer_n3safe(string v) { var r = Inner_n3safe(v); return r; }

    [HttpGet("n3safe_s4c_helper_sink")] public async Task<IActionResult> n3safe_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_n3safe("fixed");
        return Ok();
    }
    private void Do_n3safe(string v) { _col.Find(new BsonDocument("$where", v)).ToList();  }

    [HttpGet("n3safe_s4d_helper_sink2")] public async Task<IActionResult> n3safe_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_n3safe("fixed");
        return Ok();
    }
    private void Do2_n3safe(string v) { _col.Find(new BsonDocument("$where", v)).ToList();  }
    private void Mid_n3safe(string v) { Do2_n3safe(v); }

    [HttpGet("n3safe_s4e_helper_wrap")] public async Task<IActionResult> n3safe_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", Wrap_n3safe("fixed"))).ToList(); 
        return Ok();
    }
    private static string Wrap_n3safe(string v) => "/w/" + v;

    [HttpGet("n3safe_s5a_list")] public async Task<IActionResult> n3safe_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add("fixed");
        _col.Find(new BsonDocument("$where", l[0])).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s5b_dict")] public async Task<IActionResult> n3safe_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = "fixed";
        _col.Find(new BsonDocument("$where", m["k"])).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s5c_foreach")] public async Task<IActionResult> n3safe_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { "fixed" }) {
        _col.Find(new BsonDocument("$where", s)).ToList(); 
        }
        return Ok();
    }

    [HttpGet("n3safe_s5d_linq")] public async Task<IActionResult> n3safe_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", new[] { "fixed" }.First())).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s5e_listinit")] public async Task<IActionResult> n3safe_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", "fixed" };
        _col.Find(new BsonDocument("$where", l.Last())).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s6a_pluseq")] public async Task<IActionResult> n3safe_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += "fixed";
        _col.Find(new BsonDocument("$where", s)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s6b_sb")] public async Task<IActionResult> n3safe_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append("fixed");
        _col.Find(new BsonDocument("$where", sb.ToString())).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s6c_format")] public async Task<IActionResult> n3safe_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", string.Format("x {0}", "fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s6d_join")] public async Task<IActionResult> n3safe_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", string.Join(" ", "a", "fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s6e_interp")] public async Task<IActionResult> n3safe_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {"fixed"} y";
        _col.Find(new BsonDocument("$where", s)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s6f_concat")] public async Task<IActionResult> n3safe_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", "fixed");
        _col.Find(new BsonDocument("$where", s)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s7a_func")] public async Task<IActionResult> n3safe_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _col.Find(new BsonDocument("$where", f("fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s7b_taskrun")] public async Task<IActionResult> n3safe_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _col.Find(new BsonDocument("$where", "fixed")).ToList(); 
        });
        return Ok();
    }

    [HttpGet("n3safe_s7c_await")] public async Task<IActionResult> n3safe_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult("fixed");
        _col.Find(new BsonDocument("$where", v)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s7d_action")] public async Task<IActionResult> n3safe_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _col.Find(new BsonDocument("$where", v)).ToList();  };
        act("fixed");
        return Ok();
    }

    [HttpGet("n3safe_s7e_local")] public async Task<IActionResult> n3safe_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _col.Find(new BsonDocument("$where", L("fixed"))).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s8a_ternary")] public async Task<IActionResult> n3safe_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? "fixed" : "x";
        _col.Find(new BsonDocument("$where", v)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s8b_coalesce")] public async Task<IActionResult> n3safe_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = "fixed" ?? "d";
        _col.Find(new BsonDocument("$where", v)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s8c_switch")] public async Task<IActionResult> n3safe_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => "fixed", _ => "x" };
        _col.Find(new BsonDocument("$where", v)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s8d_ifelse")] public async Task<IActionResult> n3safe_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = "fixed"; } else { v = "x"; }
        _col.Find(new BsonDocument("$where", v)).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s9a_trim")] public async Task<IActionResult> n3safe_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", "fixed".Trim())).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s9b_lower")] public async Task<IActionResult> n3safe_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", "fixed".ToLowerInvariant())).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s9c_replace")] public async Task<IActionResult> n3safe_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", "fixed".Replace("a", "b"))).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s9d_substr")] public async Task<IActionResult> n3safe_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", "fixed".Substring(1))).ToList(); 
        return Ok();
    }

    [HttpGet("n3safe_s9e_chain")] public async Task<IActionResult> n3safe_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", "fixed".Trim().ToUpperInvariant().Normalize())).ToList(); 
        return Ok();
    }

    [HttpGet("n4_s1a_prop")] public async Task<IActionResult> n4_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        _col.Find("{ name: '" + d.Value + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s1b_ctor")] public async Task<IActionResult> n4_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        _col.Find("{ name: '" + d.A + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s1c_propset")] public async Task<IActionResult> n4_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        _col.Find("{ name: '" + d.Value + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s2a_decon")] public async Task<IActionResult> n4_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        _col.Find("{ name: '" + a + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s2b_tuple")] public async Task<IActionResult> n4_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        _col.Find("{ name: '" + t.Item1 + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s2c_named")] public async Task<IActionResult> n4_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        _col.Find("{ name: '" + a + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s3_field")] public async Task<IActionResult> n4_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_n4_s3 = q;
        Run_n4_s3();
        return Ok();
    }
    private string _f_n4_s3;
    private void Run_n4_s3() { _col.Find("{ name: '" + _f_n4_s3 + "' }").ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n4_s3b_prop")] public async Task<IActionResult> n4_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_n4 = q;
        Run_n4_s3b();
        return Ok();
    }
    private string Cur_n4 { get; set; }
    private void Run_n4_s3b() { _col.Find("{ name: '" + Cur_n4 + "' }").ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n4_s4a_helper1")] public async Task<IActionResult> n4_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + Id_n4(q) + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Id_n4(string v) => v;

    [HttpGet("n4_s4b_helper2")] public async Task<IActionResult> n4_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + Outer_n4(q) + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Inner_n4(string v) { return v; }
    private static string Outer_n4(string v) { var r = Inner_n4(v); return r; }

    [HttpGet("n4_s4c_helper_sink")] public async Task<IActionResult> n4_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_n4(q);
        return Ok();
    }
    private void Do_n4(string v) { _col.Find("{ name: '" + v + "' }").ToList();  } // EXPECT: NOSQL_INJ

    [HttpGet("n4_s4d_helper_sink2")] public async Task<IActionResult> n4_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_n4(q);
        return Ok();
    }
    private void Do2_n4(string v) { _col.Find("{ name: '" + v + "' }").ToList();  } // EXPECT: NOSQL_INJ
    private void Mid_n4(string v) { Do2_n4(v); }

    [HttpGet("n4_s4e_helper_wrap")] public async Task<IActionResult> n4_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + Wrap_n4(q) + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Wrap_n4(string v) => "/w/" + v;

    [HttpGet("n4_s5a_list")] public async Task<IActionResult> n4_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        _col.Find("{ name: '" + l[0] + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s5b_dict")] public async Task<IActionResult> n4_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        _col.Find("{ name: '" + m["k"] + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s5c_foreach")] public async Task<IActionResult> n4_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        _col.Find("{ name: '" + s + "' }").ToList();  // EXPECT: NOSQL_INJ
        }
        return Ok();
    }

    [HttpGet("n4_s5d_linq")] public async Task<IActionResult> n4_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + new[] { q }.First() + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s5e_listinit")] public async Task<IActionResult> n4_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        _col.Find("{ name: '" + l.Last() + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s6a_pluseq")] public async Task<IActionResult> n4_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        _col.Find("{ name: '" + s + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s6b_sb")] public async Task<IActionResult> n4_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        _col.Find("{ name: '" + sb.ToString() + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s6c_format")] public async Task<IActionResult> n4_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + string.Format("x {0}", q) + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s6d_join")] public async Task<IActionResult> n4_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + string.Join(" ", "a", q) + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s6e_interp")] public async Task<IActionResult> n4_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        _col.Find("{ name: '" + s + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s6f_concat")] public async Task<IActionResult> n4_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        _col.Find("{ name: '" + s + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s7a_func")] public async Task<IActionResult> n4_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _col.Find("{ name: '" + f(q) + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s7b_taskrun")] public async Task<IActionResult> n4_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _col.Find("{ name: '" + q + "' }").ToList();  // EXPECT: NOSQL_INJ
        });
        return Ok();
    }

    [HttpGet("n4_s7c_await")] public async Task<IActionResult> n4_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        _col.Find("{ name: '" + v + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s7d_action")] public async Task<IActionResult> n4_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _col.Find("{ name: '" + v + "' }").ToList();  }; // EXPECT: NOSQL_INJ
        act(q);
        return Ok();
    }

    [HttpGet("n4_s7e_local")] public async Task<IActionResult> n4_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _col.Find("{ name: '" + L(q) + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s8a_ternary")] public async Task<IActionResult> n4_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        _col.Find("{ name: '" + v + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s8b_coalesce")] public async Task<IActionResult> n4_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        _col.Find("{ name: '" + v + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s8c_switch")] public async Task<IActionResult> n4_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        _col.Find("{ name: '" + v + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s8d_ifelse")] public async Task<IActionResult> n4_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        _col.Find("{ name: '" + v + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s9a_trim")] public async Task<IActionResult> n4_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + q.Trim() + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s9b_lower")] public async Task<IActionResult> n4_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + q.ToLowerInvariant() + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s9c_replace")] public async Task<IActionResult> n4_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + q.Replace("a", "b") + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s9d_substr")] public async Task<IActionResult> n4_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + q.Substring(1) + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n4_s9e_chain")] public async Task<IActionResult> n4_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find("{ name: '" + q.Trim().ToUpperInvariant().Normalize() + "' }").ToList();  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s1a_prop")] public async Task<IActionResult> n5_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + d.Value + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s1b_ctor")] public async Task<IActionResult> n5_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + d.A + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s1c_propset")] public async Task<IActionResult> n5_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + d.Value + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s2a_decon")] public async Task<IActionResult> n5_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + a + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s2b_tuple")] public async Task<IActionResult> n5_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + t.Item1 + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s2c_named")] public async Task<IActionResult> n5_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + a + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s3_field")] public async Task<IActionResult> n5_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_n5_s3 = q;
        Run_n5_s3();
        return Ok();
    }
    private string _f_n5_s3;
    private void Run_n5_s3() { _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + _f_n5_s3 + "'"));  } // EXPECT: NOSQL_INJ

    [HttpGet("n5_s3b_prop")] public async Task<IActionResult> n5_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_n5 = q;
        Run_n5_s3b();
        return Ok();
    }
    private string Cur_n5 { get; set; }
    private void Run_n5_s3b() { _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + Cur_n5 + "'"));  } // EXPECT: NOSQL_INJ

    [HttpGet("n5_s4a_helper1")] public async Task<IActionResult> n5_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + Id_n5(q) + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Id_n5(string v) => v;

    [HttpGet("n5_s4b_helper2")] public async Task<IActionResult> n5_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + Outer_n5(q) + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Inner_n5(string v) { return v; }
    private static string Outer_n5(string v) { var r = Inner_n5(v); return r; }

    [HttpGet("n5_s4c_helper_sink")] public async Task<IActionResult> n5_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_n5(q);
        return Ok();
    }
    private void Do_n5(string v) { _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + v + "'"));  } // EXPECT: NOSQL_INJ

    [HttpGet("n5_s4d_helper_sink2")] public async Task<IActionResult> n5_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_n5(q);
        return Ok();
    }
    private void Do2_n5(string v) { _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + v + "'"));  } // EXPECT: NOSQL_INJ
    private void Mid_n5(string v) { Do2_n5(v); }

    [HttpGet("n5_s4e_helper_wrap")] public async Task<IActionResult> n5_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + Wrap_n5(q) + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static string Wrap_n5(string v) => "/w/" + v;

    [HttpGet("n5_s5a_list")] public async Task<IActionResult> n5_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + l[0] + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s5b_dict")] public async Task<IActionResult> n5_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + m["k"] + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s5c_foreach")] public async Task<IActionResult> n5_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + s + "'"));  // EXPECT: NOSQL_INJ
        }
        return Ok();
    }

    [HttpGet("n5_s5d_linq")] public async Task<IActionResult> n5_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + new[] { q }.First() + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s5e_listinit")] public async Task<IActionResult> n5_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + l.Last() + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s6a_pluseq")] public async Task<IActionResult> n5_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + s + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s6b_sb")] public async Task<IActionResult> n5_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + sb.ToString() + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s6c_format")] public async Task<IActionResult> n5_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + string.Format("x {0}", q) + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s6d_join")] public async Task<IActionResult> n5_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + string.Join(" ", "a", q) + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s6e_interp")] public async Task<IActionResult> n5_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + s + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s6f_concat")] public async Task<IActionResult> n5_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + s + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s7a_func")] public async Task<IActionResult> n5_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + f(q) + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s7b_taskrun")] public async Task<IActionResult> n5_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + q + "'"));  // EXPECT: NOSQL_INJ
        });
        return Ok();
    }

    [HttpGet("n5_s7c_await")] public async Task<IActionResult> n5_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + v + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s7d_action")] public async Task<IActionResult> n5_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + v + "'"));  }; // EXPECT: NOSQL_INJ
        act(q);
        return Ok();
    }

    [HttpGet("n5_s7e_local")] public async Task<IActionResult> n5_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + L(q) + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s8a_ternary")] public async Task<IActionResult> n5_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + v + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s8b_coalesce")] public async Task<IActionResult> n5_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + v + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s8c_switch")] public async Task<IActionResult> n5_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + v + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s8d_ifelse")] public async Task<IActionResult> n5_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + v + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s9a_trim")] public async Task<IActionResult> n5_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + q.Trim() + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s9b_lower")] public async Task<IActionResult> n5_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + q.ToLowerInvariant() + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s9c_replace")] public async Task<IActionResult> n5_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + q.Replace("a", "b") + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s9d_substr")] public async Task<IActionResult> n5_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + q.Substring(1) + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("n5_s9e_chain")] public async Task<IActionResult> n5_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = '" + q.Trim().ToUpperInvariant().Normalize() + "'"));  // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("x_where_concat")] public async Task<IActionResult> x_where_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var f = new BsonDocument("$where", "this.name == '" + q + "'"); // EXPECT: NOSQL_INJ
        _col.Find(f).ToList();
        return Ok();
    }

    [HttpGet("x_filter_json")] public async Task<IActionResult> x_filter_json([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var json = "{ name: \"" + q + "\" }";
        _col.Find(json).ToList(); // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("x_json_deserialize")] public async Task<IActionResult> x_json_deserialize([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = BsonSerializer.Deserialize<BsonDocument>(q);
        _col.Find(d).ToList(); // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("x_filter_object_body")] public async Task<IActionResult> x_filter_object_body([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = BsonDocument.Parse(Request.Form["filter"]);
        _col.DeleteMany(d); // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("x_find_one")] public async Task<IActionResult> x_find_one([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.FindSync(BsonDocument.Parse(q)).FirstOrDefault(); // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("x_updateone")] public async Task<IActionResult> x_updateone([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.UpdateOne(BsonDocument.Parse(q), new BsonDocument("$set", new BsonDocument("a", 1))); // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("x_model")] public async Task<IActionResult> x_model([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse(mdl.Value)).ToList(); // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("x_body")] public async Task<IActionResult> x_body([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var body = await new System.IO.StreamReader(Request.Body).ReadToEndAsync();
        _col.Find(BsonDocument.Parse(body)).ToList(); // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("x_cosmos_text_steps")] public async Task<IActionResult> x_cosmos_text_steps([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var text = "select * from c where c.n = '";
        text += q;
        text += "'";
        _container.GetItemQueryIterator<Item>(new QueryDefinition(text)); // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("x_cosmos_str")] public async Task<IActionResult> x_cosmos_str([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>($"select * from c where c.n = '{q}'"); // EXPECT: NOSQL_INJ
        return Ok();
    }

    [HttpGet("x_filter_helper")] public async Task<IActionResult> x_filter_helper([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(Mk_x1(q)).ToList(); // EXPECT: NOSQL_INJ
        return Ok();
    }
    private static FilterDefinition<BsonDocument> Mk_x1(string a) => new JsonFilterDefinition<BsonDocument>("{ n: '" + a + "' }");

    [HttpGet("safe_builder_eq")] public async Task<IActionResult> safe_builder_eq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(Builders<BsonDocument>.Filter.Eq("name", q)).ToList();
        return Ok();
    }

    [HttpGet("safe_bson_value")] public async Task<IActionResult> safe_bson_value([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("name", q)).ToList();
        return Ok();
    }

    [HttpGet("safe_linq")] public async Task<IActionResult> safe_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.AsQueryable().Where(d => d["name"] == q).ToList();
        return Ok();
    }

    [HttpGet("safe_cosmos_param")] public async Task<IActionResult> safe_cosmos_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _container.GetItemQueryIterator<Item>(new QueryDefinition("select * from c where c.n = @n").WithParameter("@n", q));
        return Ok();
    }

    [HttpGet("safe_objectid")] public async Task<IActionResult> safe_objectid([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var id = ObjectId.Parse(q);
        _col.Find(new BsonDocument("_id", id)).ToList();
        return Ok();
    }

    [HttpGet("safe_const_where")] public async Task<IActionResult> safe_const_where([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(new BsonDocument("$where", "this.a == 1")).ToList();
        return Ok();
    }

    [HttpGet("safe_parse_const")] public async Task<IActionResult> safe_parse_const([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _col.Find(BsonDocument.Parse("{ a: 1 }")).ToList();
        return Ok();
    }


}
