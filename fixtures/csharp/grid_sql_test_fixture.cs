// FIXTURE-RULES: SQL_INJ
using System;
using System.Collections.Generic;
using System.Data;
using System.Data.SqlClient;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using Dapper;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using MySqlConnector;
using Npgsql;
using NHibernate;
using Oracle.ManagedDataAccess.Client;
using Microsoft.Data.Sqlite;

namespace VetGate.Fixtures.GridSql;

public class Dto { public string Value { get; set; } }
public record Pair(string A, string B);

public class SqlGrid : Controller
{
    private readonly SqlConnection _conn = null;
    private readonly NpgsqlConnection _pg = null;
    private readonly MySqlConnection _my = null;
    private readonly SqliteConnection _lite = null;
    private readonly OracleConnection _ora = null;
    private readonly DbContext _db = null;
    private readonly ISession _session = null;

    [HttpGet("q1_s1a_prop")] public async Task<IActionResult> q1_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        { var c = new SqlCommand("select * from t where n='" + d.Value + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s1b_ctor")] public async Task<IActionResult> q1_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        { var c = new SqlCommand("select * from t where n='" + d.A + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s1c_propset")] public async Task<IActionResult> q1_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        { var c = new SqlCommand("select * from t where n='" + d.Value + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s2a_decon")] public async Task<IActionResult> q1_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        { var c = new SqlCommand("select * from t where n='" + a + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s2b_tuple")] public async Task<IActionResult> q1_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        { var c = new SqlCommand("select * from t where n='" + t.Item1 + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s2c_named")] public async Task<IActionResult> q1_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        { var c = new SqlCommand("select * from t where n='" + a + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s3_field")] public async Task<IActionResult> q1_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_q1_s3 = q;
        Run_q1_s3();
        return Ok();
    }
    private string _f_q1_s3;
    private void Run_q1_s3() { { var c = new SqlCommand("select * from t where n='" + _f_q1_s3 + "'", _conn); c.ExecuteReader(); }  } // EXPECT: SQL_INJ

    [HttpGet("q1_s3b_prop")] public async Task<IActionResult> q1_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_q1 = q;
        Run_q1_s3b();
        return Ok();
    }
    private string Cur_q1 { get; set; }
    private void Run_q1_s3b() { { var c = new SqlCommand("select * from t where n='" + Cur_q1 + "'", _conn); c.ExecuteReader(); }  } // EXPECT: SQL_INJ

    [HttpGet("q1_s4a_helper1")] public async Task<IActionResult> q1_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + Id_q1(q) + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Id_q1(string v) => v;

    [HttpGet("q1_s4b_helper2")] public async Task<IActionResult> q1_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + Outer_q1(q) + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Inner_q1(string v) { return v; }
    private static string Outer_q1(string v) { var r = Inner_q1(v); return r; }

    [HttpGet("q1_s4c_helper_sink")] public async Task<IActionResult> q1_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_q1(q);
        return Ok();
    }
    private void Do_q1(string v) { { var c = new SqlCommand("select * from t where n='" + v + "'", _conn); c.ExecuteReader(); }  } // EXPECT: SQL_INJ

    [HttpGet("q1_s4d_helper_sink2")] public async Task<IActionResult> q1_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_q1(q);
        return Ok();
    }
    private void Do2_q1(string v) { { var c = new SqlCommand("select * from t where n='" + v + "'", _conn); c.ExecuteReader(); }  } // EXPECT: SQL_INJ
    private void Mid_q1(string v) { Do2_q1(v); }

    [HttpGet("q1_s4e_helper_wrap")] public async Task<IActionResult> q1_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + Wrap_q1(q) + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Wrap_q1(string v) => "/w/" + v;

    [HttpGet("q1_s5a_list")] public async Task<IActionResult> q1_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        { var c = new SqlCommand("select * from t where n='" + l[0] + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s5b_dict")] public async Task<IActionResult> q1_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        { var c = new SqlCommand("select * from t where n='" + m["k"] + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s5c_foreach")] public async Task<IActionResult> q1_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        { var c = new SqlCommand("select * from t where n='" + s + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        }
        return Ok();
    }

    [HttpGet("q1_s5d_linq")] public async Task<IActionResult> q1_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + new[] { q }.First() + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s5e_listinit")] public async Task<IActionResult> q1_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        { var c = new SqlCommand("select * from t where n='" + l.Last() + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s6a_pluseq")] public async Task<IActionResult> q1_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        { var c = new SqlCommand("select * from t where n='" + s + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s6b_sb")] public async Task<IActionResult> q1_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        { var c = new SqlCommand("select * from t where n='" + sb.ToString() + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s6c_format")] public async Task<IActionResult> q1_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + string.Format("x {0}", q) + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s6d_join")] public async Task<IActionResult> q1_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + string.Join(" ", "a", q) + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s6e_interp")] public async Task<IActionResult> q1_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        { var c = new SqlCommand("select * from t where n='" + s + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s6f_concat")] public async Task<IActionResult> q1_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        { var c = new SqlCommand("select * from t where n='" + s + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s7a_func")] public async Task<IActionResult> q1_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        { var c = new SqlCommand("select * from t where n='" + f(q) + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s7b_taskrun")] public async Task<IActionResult> q1_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        { var c = new SqlCommand("select * from t where n='" + q + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        });
        return Ok();
    }

    [HttpGet("q1_s7c_await")] public async Task<IActionResult> q1_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        { var c = new SqlCommand("select * from t where n='" + v + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s7d_action")] public async Task<IActionResult> q1_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { { var c = new SqlCommand("select * from t where n='" + v + "'", _conn); c.ExecuteReader(); }  }; // EXPECT: SQL_INJ
        act(q);
        return Ok();
    }

    [HttpGet("q1_s7e_local")] public async Task<IActionResult> q1_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        { var c = new SqlCommand("select * from t where n='" + L(q) + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s8a_ternary")] public async Task<IActionResult> q1_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        { var c = new SqlCommand("select * from t where n='" + v + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s8b_coalesce")] public async Task<IActionResult> q1_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        { var c = new SqlCommand("select * from t where n='" + v + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s8c_switch")] public async Task<IActionResult> q1_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        { var c = new SqlCommand("select * from t where n='" + v + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s8d_ifelse")] public async Task<IActionResult> q1_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        { var c = new SqlCommand("select * from t where n='" + v + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s9a_trim")] public async Task<IActionResult> q1_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + q.Trim() + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s9b_lower")] public async Task<IActionResult> q1_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + q.ToLowerInvariant() + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s9c_replace")] public async Task<IActionResult> q1_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + q.Replace("a", "b") + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s9d_substr")] public async Task<IActionResult> q1_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + q.Substring(1) + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q1_s9e_chain")] public async Task<IActionResult> q1_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { var c = new SqlCommand("select * from t where n='" + q.Trim().ToUpperInvariant().Normalize() + "'", _conn); c.ExecuteReader(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s1a_prop")] public async Task<IActionResult> q2_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        _conn.Query("select * from t where n='" + d.Value + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s1b_ctor")] public async Task<IActionResult> q2_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        _conn.Query("select * from t where n='" + d.A + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s1c_propset")] public async Task<IActionResult> q2_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        _conn.Query("select * from t where n='" + d.Value + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s2a_decon")] public async Task<IActionResult> q2_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        _conn.Query("select * from t where n='" + a + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s2b_tuple")] public async Task<IActionResult> q2_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        _conn.Query("select * from t where n='" + t.Item1 + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s2c_named")] public async Task<IActionResult> q2_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        _conn.Query("select * from t where n='" + a + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s3_field")] public async Task<IActionResult> q2_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_q2_s3 = q;
        Run_q2_s3();
        return Ok();
    }
    private string _f_q2_s3;
    private void Run_q2_s3() { _conn.Query("select * from t where n='" + _f_q2_s3 + "'");  } // EXPECT: SQL_INJ

    [HttpGet("q2_s3b_prop")] public async Task<IActionResult> q2_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_q2 = q;
        Run_q2_s3b();
        return Ok();
    }
    private string Cur_q2 { get; set; }
    private void Run_q2_s3b() { _conn.Query("select * from t where n='" + Cur_q2 + "'");  } // EXPECT: SQL_INJ

    [HttpGet("q2_s4a_helper1")] public async Task<IActionResult> q2_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + Id_q2(q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Id_q2(string v) => v;

    [HttpGet("q2_s4b_helper2")] public async Task<IActionResult> q2_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + Outer_q2(q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Inner_q2(string v) { return v; }
    private static string Outer_q2(string v) { var r = Inner_q2(v); return r; }

    [HttpGet("q2_s4c_helper_sink")] public async Task<IActionResult> q2_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_q2(q);
        return Ok();
    }
    private void Do_q2(string v) { _conn.Query("select * from t where n='" + v + "'");  } // EXPECT: SQL_INJ

    [HttpGet("q2_s4d_helper_sink2")] public async Task<IActionResult> q2_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_q2(q);
        return Ok();
    }
    private void Do2_q2(string v) { _conn.Query("select * from t where n='" + v + "'");  } // EXPECT: SQL_INJ
    private void Mid_q2(string v) { Do2_q2(v); }

    [HttpGet("q2_s4e_helper_wrap")] public async Task<IActionResult> q2_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + Wrap_q2(q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Wrap_q2(string v) => "/w/" + v;

    [HttpGet("q2_s5a_list")] public async Task<IActionResult> q2_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        _conn.Query("select * from t where n='" + l[0] + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s5b_dict")] public async Task<IActionResult> q2_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        _conn.Query("select * from t where n='" + m["k"] + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s5c_foreach")] public async Task<IActionResult> q2_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        _conn.Query("select * from t where n='" + s + "'");  // EXPECT: SQL_INJ
        }
        return Ok();
    }

    [HttpGet("q2_s5d_linq")] public async Task<IActionResult> q2_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + new[] { q }.First() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s5e_listinit")] public async Task<IActionResult> q2_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        _conn.Query("select * from t where n='" + l.Last() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s6a_pluseq")] public async Task<IActionResult> q2_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        _conn.Query("select * from t where n='" + s + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s6b_sb")] public async Task<IActionResult> q2_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        _conn.Query("select * from t where n='" + sb.ToString() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s6c_format")] public async Task<IActionResult> q2_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + string.Format("x {0}", q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s6d_join")] public async Task<IActionResult> q2_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + string.Join(" ", "a", q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s6e_interp")] public async Task<IActionResult> q2_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        _conn.Query("select * from t where n='" + s + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s6f_concat")] public async Task<IActionResult> q2_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        _conn.Query("select * from t where n='" + s + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s7a_func")] public async Task<IActionResult> q2_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _conn.Query("select * from t where n='" + f(q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s7b_taskrun")] public async Task<IActionResult> q2_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _conn.Query("select * from t where n='" + q + "'");  // EXPECT: SQL_INJ
        });
        return Ok();
    }

    [HttpGet("q2_s7c_await")] public async Task<IActionResult> q2_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        _conn.Query("select * from t where n='" + v + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s7d_action")] public async Task<IActionResult> q2_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _conn.Query("select * from t where n='" + v + "'");  }; // EXPECT: SQL_INJ
        act(q);
        return Ok();
    }

    [HttpGet("q2_s7e_local")] public async Task<IActionResult> q2_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _conn.Query("select * from t where n='" + L(q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s8a_ternary")] public async Task<IActionResult> q2_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        _conn.Query("select * from t where n='" + v + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s8b_coalesce")] public async Task<IActionResult> q2_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        _conn.Query("select * from t where n='" + v + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s8c_switch")] public async Task<IActionResult> q2_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        _conn.Query("select * from t where n='" + v + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s8d_ifelse")] public async Task<IActionResult> q2_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        _conn.Query("select * from t where n='" + v + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s9a_trim")] public async Task<IActionResult> q2_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + q.Trim() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s9b_lower")] public async Task<IActionResult> q2_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + q.ToLowerInvariant() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s9c_replace")] public async Task<IActionResult> q2_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + q.Replace("a", "b") + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s9d_substr")] public async Task<IActionResult> q2_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + q.Substring(1) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q2_s9e_chain")] public async Task<IActionResult> q2_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='" + q.Trim().ToUpperInvariant().Normalize() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s1a_prop")] public async Task<IActionResult> q3_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        _db.Database.ExecuteSqlRaw("delete from t where n='" + d.Value + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s1b_ctor")] public async Task<IActionResult> q3_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        _db.Database.ExecuteSqlRaw("delete from t where n='" + d.A + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s1c_propset")] public async Task<IActionResult> q3_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        _db.Database.ExecuteSqlRaw("delete from t where n='" + d.Value + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s2a_decon")] public async Task<IActionResult> q3_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        _db.Database.ExecuteSqlRaw("delete from t where n='" + a + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s2b_tuple")] public async Task<IActionResult> q3_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        _db.Database.ExecuteSqlRaw("delete from t where n='" + t.Item1 + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s2c_named")] public async Task<IActionResult> q3_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        _db.Database.ExecuteSqlRaw("delete from t where n='" + a + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s3_field")] public async Task<IActionResult> q3_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_q3_s3 = q;
        Run_q3_s3();
        return Ok();
    }
    private string _f_q3_s3;
    private void Run_q3_s3() { _db.Database.ExecuteSqlRaw("delete from t where n='" + _f_q3_s3 + "'");  } // EXPECT: SQL_INJ

    [HttpGet("q3_s3b_prop")] public async Task<IActionResult> q3_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_q3 = q;
        Run_q3_s3b();
        return Ok();
    }
    private string Cur_q3 { get; set; }
    private void Run_q3_s3b() { _db.Database.ExecuteSqlRaw("delete from t where n='" + Cur_q3 + "'");  } // EXPECT: SQL_INJ

    [HttpGet("q3_s4a_helper1")] public async Task<IActionResult> q3_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + Id_q3(q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Id_q3(string v) => v;

    [HttpGet("q3_s4b_helper2")] public async Task<IActionResult> q3_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + Outer_q3(q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Inner_q3(string v) { return v; }
    private static string Outer_q3(string v) { var r = Inner_q3(v); return r; }

    [HttpGet("q3_s4c_helper_sink")] public async Task<IActionResult> q3_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_q3(q);
        return Ok();
    }
    private void Do_q3(string v) { _db.Database.ExecuteSqlRaw("delete from t where n='" + v + "'");  } // EXPECT: SQL_INJ

    [HttpGet("q3_s4d_helper_sink2")] public async Task<IActionResult> q3_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_q3(q);
        return Ok();
    }
    private void Do2_q3(string v) { _db.Database.ExecuteSqlRaw("delete from t where n='" + v + "'");  } // EXPECT: SQL_INJ
    private void Mid_q3(string v) { Do2_q3(v); }

    [HttpGet("q3_s4e_helper_wrap")] public async Task<IActionResult> q3_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + Wrap_q3(q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Wrap_q3(string v) => "/w/" + v;

    [HttpGet("q3_s5a_list")] public async Task<IActionResult> q3_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        _db.Database.ExecuteSqlRaw("delete from t where n='" + l[0] + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s5b_dict")] public async Task<IActionResult> q3_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        _db.Database.ExecuteSqlRaw("delete from t where n='" + m["k"] + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s5c_foreach")] public async Task<IActionResult> q3_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + s + "'");  // EXPECT: SQL_INJ
        }
        return Ok();
    }

    [HttpGet("q3_s5d_linq")] public async Task<IActionResult> q3_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + new[] { q }.First() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s5e_listinit")] public async Task<IActionResult> q3_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        _db.Database.ExecuteSqlRaw("delete from t where n='" + l.Last() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s6a_pluseq")] public async Task<IActionResult> q3_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        _db.Database.ExecuteSqlRaw("delete from t where n='" + s + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s6b_sb")] public async Task<IActionResult> q3_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        _db.Database.ExecuteSqlRaw("delete from t where n='" + sb.ToString() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s6c_format")] public async Task<IActionResult> q3_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + string.Format("x {0}", q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s6d_join")] public async Task<IActionResult> q3_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + string.Join(" ", "a", q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s6e_interp")] public async Task<IActionResult> q3_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        _db.Database.ExecuteSqlRaw("delete from t where n='" + s + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s6f_concat")] public async Task<IActionResult> q3_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        _db.Database.ExecuteSqlRaw("delete from t where n='" + s + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s7a_func")] public async Task<IActionResult> q3_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _db.Database.ExecuteSqlRaw("delete from t where n='" + f(q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s7b_taskrun")] public async Task<IActionResult> q3_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + q + "'");  // EXPECT: SQL_INJ
        });
        return Ok();
    }

    [HttpGet("q3_s7c_await")] public async Task<IActionResult> q3_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        _db.Database.ExecuteSqlRaw("delete from t where n='" + v + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s7d_action")] public async Task<IActionResult> q3_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _db.Database.ExecuteSqlRaw("delete from t where n='" + v + "'");  }; // EXPECT: SQL_INJ
        act(q);
        return Ok();
    }

    [HttpGet("q3_s7e_local")] public async Task<IActionResult> q3_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _db.Database.ExecuteSqlRaw("delete from t where n='" + L(q) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s8a_ternary")] public async Task<IActionResult> q3_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        _db.Database.ExecuteSqlRaw("delete from t where n='" + v + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s8b_coalesce")] public async Task<IActionResult> q3_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        _db.Database.ExecuteSqlRaw("delete from t where n='" + v + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s8c_switch")] public async Task<IActionResult> q3_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        _db.Database.ExecuteSqlRaw("delete from t where n='" + v + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s8d_ifelse")] public async Task<IActionResult> q3_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        _db.Database.ExecuteSqlRaw("delete from t where n='" + v + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s9a_trim")] public async Task<IActionResult> q3_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + q.Trim() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s9b_lower")] public async Task<IActionResult> q3_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + q.ToLowerInvariant() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s9c_replace")] public async Task<IActionResult> q3_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + q.Replace("a", "b") + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s9d_substr")] public async Task<IActionResult> q3_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + q.Substring(1) + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q3_s9e_chain")] public async Task<IActionResult> q3_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw("delete from t where n='" + q.Trim().ToUpperInvariant().Normalize() + "'");  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s1a_prop")] public async Task<IActionResult> q4_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        _session.CreateSQLQuery("select * from t where n='" + d.Value + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s1b_ctor")] public async Task<IActionResult> q4_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        _session.CreateSQLQuery("select * from t where n='" + d.A + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s1c_propset")] public async Task<IActionResult> q4_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        _session.CreateSQLQuery("select * from t where n='" + d.Value + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s2a_decon")] public async Task<IActionResult> q4_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        _session.CreateSQLQuery("select * from t where n='" + a + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s2b_tuple")] public async Task<IActionResult> q4_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        _session.CreateSQLQuery("select * from t where n='" + t.Item1 + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s2c_named")] public async Task<IActionResult> q4_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        _session.CreateSQLQuery("select * from t where n='" + a + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s3_field")] public async Task<IActionResult> q4_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_q4_s3 = q;
        Run_q4_s3();
        return Ok();
    }
    private string _f_q4_s3;
    private void Run_q4_s3() { _session.CreateSQLQuery("select * from t where n='" + _f_q4_s3 + "'").List();  } // EXPECT: SQL_INJ

    [HttpGet("q4_s3b_prop")] public async Task<IActionResult> q4_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_q4 = q;
        Run_q4_s3b();
        return Ok();
    }
    private string Cur_q4 { get; set; }
    private void Run_q4_s3b() { _session.CreateSQLQuery("select * from t where n='" + Cur_q4 + "'").List();  } // EXPECT: SQL_INJ

    [HttpGet("q4_s4a_helper1")] public async Task<IActionResult> q4_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + Id_q4(q) + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Id_q4(string v) => v;

    [HttpGet("q4_s4b_helper2")] public async Task<IActionResult> q4_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + Outer_q4(q) + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Inner_q4(string v) { return v; }
    private static string Outer_q4(string v) { var r = Inner_q4(v); return r; }

    [HttpGet("q4_s4c_helper_sink")] public async Task<IActionResult> q4_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_q4(q);
        return Ok();
    }
    private void Do_q4(string v) { _session.CreateSQLQuery("select * from t where n='" + v + "'").List();  } // EXPECT: SQL_INJ

    [HttpGet("q4_s4d_helper_sink2")] public async Task<IActionResult> q4_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_q4(q);
        return Ok();
    }
    private void Do2_q4(string v) { _session.CreateSQLQuery("select * from t where n='" + v + "'").List();  } // EXPECT: SQL_INJ
    private void Mid_q4(string v) { Do2_q4(v); }

    [HttpGet("q4_s4e_helper_wrap")] public async Task<IActionResult> q4_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + Wrap_q4(q) + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Wrap_q4(string v) => "/w/" + v;

    [HttpGet("q4_s5a_list")] public async Task<IActionResult> q4_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        _session.CreateSQLQuery("select * from t where n='" + l[0] + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s5b_dict")] public async Task<IActionResult> q4_s5b_dict([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var m = new Dictionary<string, string>();
        m["k"] = q;
        _session.CreateSQLQuery("select * from t where n='" + m["k"] + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s5c_foreach")] public async Task<IActionResult> q4_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        _session.CreateSQLQuery("select * from t where n='" + s + "'").List();  // EXPECT: SQL_INJ
        }
        return Ok();
    }

    [HttpGet("q4_s5d_linq")] public async Task<IActionResult> q4_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + new[] { q }.First() + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s5e_listinit")] public async Task<IActionResult> q4_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        _session.CreateSQLQuery("select * from t where n='" + l.Last() + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s6a_pluseq")] public async Task<IActionResult> q4_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        _session.CreateSQLQuery("select * from t where n='" + s + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s6b_sb")] public async Task<IActionResult> q4_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        _session.CreateSQLQuery("select * from t where n='" + sb.ToString() + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s6c_format")] public async Task<IActionResult> q4_s6c_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + string.Format("x {0}", q) + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s6d_join")] public async Task<IActionResult> q4_s6d_join([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + string.Join(" ", "a", q) + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s6e_interp")] public async Task<IActionResult> q4_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        _session.CreateSQLQuery("select * from t where n='" + s + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s6f_concat")] public async Task<IActionResult> q4_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        _session.CreateSQLQuery("select * from t where n='" + s + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s7a_func")] public async Task<IActionResult> q4_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        _session.CreateSQLQuery("select * from t where n='" + f(q) + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s7b_taskrun")] public async Task<IActionResult> q4_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        _session.CreateSQLQuery("select * from t where n='" + q + "'").List();  // EXPECT: SQL_INJ
        });
        return Ok();
    }

    [HttpGet("q4_s7c_await")] public async Task<IActionResult> q4_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        _session.CreateSQLQuery("select * from t where n='" + v + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s7d_action")] public async Task<IActionResult> q4_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { _session.CreateSQLQuery("select * from t where n='" + v + "'").List();  }; // EXPECT: SQL_INJ
        act(q);
        return Ok();
    }

    [HttpGet("q4_s7e_local")] public async Task<IActionResult> q4_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        _session.CreateSQLQuery("select * from t where n='" + L(q) + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s8a_ternary")] public async Task<IActionResult> q4_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        _session.CreateSQLQuery("select * from t where n='" + v + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s8b_coalesce")] public async Task<IActionResult> q4_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        _session.CreateSQLQuery("select * from t where n='" + v + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s8c_switch")] public async Task<IActionResult> q4_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        _session.CreateSQLQuery("select * from t where n='" + v + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s8d_ifelse")] public async Task<IActionResult> q4_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        _session.CreateSQLQuery("select * from t where n='" + v + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s9a_trim")] public async Task<IActionResult> q4_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + q.Trim() + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s9b_lower")] public async Task<IActionResult> q4_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + q.ToLowerInvariant() + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s9c_replace")] public async Task<IActionResult> q4_s9c_replace([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + q.Replace("a", "b") + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s9d_substr")] public async Task<IActionResult> q4_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + q.Substring(1) + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q4_s9e_chain")] public async Task<IActionResult> q4_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n='" + q.Trim().ToUpperInvariant().Normalize() + "'").List();  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s1a_prop")] public async Task<IActionResult> q5_s1a_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto { Value = q };
        { using var c = new NpgsqlCommand($"select * from t where n='{d.Value}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s1b_ctor")] public async Task<IActionResult> q5_s1b_ctor([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Pair(q, "k");
        { using var c = new NpgsqlCommand($"select * from t where n='{d.A}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s1c_propset")] public async Task<IActionResult> q5_s1c_propset([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var d = new Dto();
        d.Value = q;
        { using var c = new NpgsqlCommand($"select * from t where n='{d.Value}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s2a_decon")] public async Task<IActionResult> q5_s2a_decon([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var (a, b) = (q, "x");
        { using var c = new NpgsqlCommand($"select * from t where n='{a}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s2b_tuple")] public async Task<IActionResult> q5_s2b_tuple([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var t = (q, 1);
        { using var c = new NpgsqlCommand($"select * from t where n='{t.Item1}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s2c_named")] public async Task<IActionResult> q5_s2c_named([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        (string a, string b) = (q, "k");
        { using var c = new NpgsqlCommand($"select * from t where n='{a}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s3_field")] public async Task<IActionResult> q5_s3_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _f_q5_s3 = q;
        Run_q5_s3();
        return Ok();
    }
    private string _f_q5_s3;
    private void Run_q5_s3() { { using var c = new NpgsqlCommand($"select * from t where n='{_f_q5_s3}'", _pg); c.ExecuteNonQuery(); }  } // EXPECT: SQL_INJ

    [HttpGet("q5_s3b_prop")] public async Task<IActionResult> q5_s3b_prop([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Cur_q5 = q;
        Run_q5_s3b();
        return Ok();
    }
    private string Cur_q5 { get; set; }
    private void Run_q5_s3b() { { using var c = new NpgsqlCommand($"select * from t where n='{Cur_q5}'", _pg); c.ExecuteNonQuery(); }  } // EXPECT: SQL_INJ

    [HttpGet("q5_s4a_helper1")] public async Task<IActionResult> q5_s4a_helper1([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { using var c = new NpgsqlCommand($"select * from t where n='{Id_q5(q)}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Id_q5(string v) => v;

    [HttpGet("q5_s4b_helper2")] public async Task<IActionResult> q5_s4b_helper2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { using var c = new NpgsqlCommand($"select * from t where n='{Outer_q5(q)}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Inner_q5(string v) { return v; }
    private static string Outer_q5(string v) { var r = Inner_q5(v); return r; }

    [HttpGet("q5_s4c_helper_sink")] public async Task<IActionResult> q5_s4c_helper_sink([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Do_q5(q);
        return Ok();
    }
    private void Do_q5(string v) { { using var c = new NpgsqlCommand($"select * from t where n='{v}'", _pg); c.ExecuteNonQuery(); }  } // EXPECT: SQL_INJ

    [HttpGet("q5_s4d_helper_sink2")] public async Task<IActionResult> q5_s4d_helper_sink2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Mid_q5(q);
        return Ok();
    }
    private void Do2_q5(string v) { { using var c = new NpgsqlCommand($"select * from t where n='{v}'", _pg); c.ExecuteNonQuery(); }  } // EXPECT: SQL_INJ
    private void Mid_q5(string v) { Do2_q5(v); }

    [HttpGet("q5_s4e_helper_wrap")] public async Task<IActionResult> q5_s4e_helper_wrap([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { using var c = new NpgsqlCommand($"select * from t where n='{Wrap_q5(q)}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Wrap_q5(string v) => "/w/" + v;

    [HttpGet("q5_s5a_list")] public async Task<IActionResult> q5_s5a_list([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string>();
        l.Add(q);
        { using var c = new NpgsqlCommand($"select * from t where n='{l[0]}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s5c_foreach")] public async Task<IActionResult> q5_s5c_foreach([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        foreach (var s in new[] { q }) {
        { using var c = new NpgsqlCommand($"select * from t where n='{s}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        }
        return Ok();
    }

    [HttpGet("q5_s5d_linq")] public async Task<IActionResult> q5_s5d_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { using var c = new NpgsqlCommand($"select * from t where n='{new[] { q }.First()}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s5e_listinit")] public async Task<IActionResult> q5_s5e_listinit([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var l = new List<string> { "a", q };
        { using var c = new NpgsqlCommand($"select * from t where n='{l.Last()}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s6a_pluseq")] public async Task<IActionResult> q5_s6a_pluseq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = "a";
        s += q;
        { using var c = new NpgsqlCommand($"select * from t where n='{s}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s6b_sb")] public async Task<IActionResult> q5_s6b_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.Append("a ").Append(q);
        { using var c = new NpgsqlCommand($"select * from t where n='{sb.ToString()}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s6e_interp")] public async Task<IActionResult> q5_s6e_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = $"x {q} y";
        { using var c = new NpgsqlCommand($"select * from t where n='{s}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s6f_concat")] public async Task<IActionResult> q5_s6f_concat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var s = string.Concat("a", q);
        { using var c = new NpgsqlCommand($"select * from t where n='{s}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s7a_func")] public async Task<IActionResult> q5_s7a_func([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Func<string, string> f = x => x + "z";
        { using var c = new NpgsqlCommand($"select * from t where n='{f(q)}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s7b_taskrun")] public async Task<IActionResult> q5_s7b_taskrun([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Task.Run(() => {
        { using var c = new NpgsqlCommand($"select * from t where n='{q}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        });
        return Ok();
    }

    [HttpGet("q5_s7c_await")] public async Task<IActionResult> q5_s7c_await([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = await Task.FromResult(q);
        { using var c = new NpgsqlCommand($"select * from t where n='{v}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s7d_action")] public async Task<IActionResult> q5_s7d_action([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        Action<string> act = v => { { using var c = new NpgsqlCommand($"select * from t where n='{v}'", _pg); c.ExecuteNonQuery(); }  }; // EXPECT: SQL_INJ
        act(q);
        return Ok();
    }

    [HttpGet("q5_s7e_local")] public async Task<IActionResult> q5_s7e_local([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string L(string v) => v;
        { using var c = new NpgsqlCommand($"select * from t where n='{L(q)}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s8a_ternary")] public async Task<IActionResult> q5_s8a_ternary([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = flag ? q : "x";
        { using var c = new NpgsqlCommand($"select * from t where n='{v}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s8b_coalesce")] public async Task<IActionResult> q5_s8b_coalesce([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = q ?? "d";
        { using var c = new NpgsqlCommand($"select * from t where n='{v}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s8c_switch")] public async Task<IActionResult> q5_s8c_switch([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var v = k switch { 1 => q, _ => "x" };
        { using var c = new NpgsqlCommand($"select * from t where n='{v}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s8d_ifelse")] public async Task<IActionResult> q5_s8d_ifelse([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        string v;
        if (flag) { v = q; } else { v = "x"; }
        { using var c = new NpgsqlCommand($"select * from t where n='{v}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s9a_trim")] public async Task<IActionResult> q5_s9a_trim([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { using var c = new NpgsqlCommand($"select * from t where n='{q.Trim()}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s9b_lower")] public async Task<IActionResult> q5_s9b_lower([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { using var c = new NpgsqlCommand($"select * from t where n='{q.ToLowerInvariant()}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s9d_substr")] public async Task<IActionResult> q5_s9d_substr([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { using var c = new NpgsqlCommand($"select * from t where n='{q.Substring(1)}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("q5_s9e_chain")] public async Task<IActionResult> q5_s9e_chain([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        { using var c = new NpgsqlCommand($"select * from t where n='{q.Trim().ToUpperInvariant().Normalize()}'", _pg); c.ExecuteNonQuery(); }  // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_text_steps")] public async Task<IActionResult> x_text_steps([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var c = _conn.CreateCommand();
        c.CommandText = "select * from t where n='" + q + "'"; // EXPECT: SQL_INJ
        c.ExecuteReader();
        return Ok();
    }

    [HttpGet("x_text_steps2")] public async Task<IActionResult> x_text_steps2([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var c = new SqlCommand();
        c.Connection = _conn;
        c.CommandText = "select * from t";
        c.CommandText += " where n='" + q + "'"; // EXPECT: SQL_INJ
        c.ExecuteReader();
        return Ok();
    }

    [HttpGet("x_sb")] public async Task<IActionResult> x_sb([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder("select * from t where 1=1");
        sb.Append(" and n='").Append(q).Append("'");
        var c = new SqlCommand(sb.ToString(), _conn); // EXPECT: SQL_INJ
        c.ExecuteReader();
        return Ok();
    }

    [HttpGet("x_sb_appendformat")] public async Task<IActionResult> x_sb_appendformat([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder();
        sb.AppendFormat("select * from t where n='{0}'", q);
        new SqlCommand(sb.ToString(), _conn).ExecuteReader(); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_orderby")] public async Task<IActionResult> x_orderby([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sql = "select * from t order by " + q;
        _conn.Query(sql); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_table")] public async Task<IActionResult> x_table([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sql = $"select * from {q}";
        new SqlCommand(sql, _conn).ExecuteReader(); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_fromsqlraw")] public async Task<IActionResult> x_fromsqlraw([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Items.FromSqlRaw("select * from t where n='" + q + "'").ToList(); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_fromsqlraw_interp")] public async Task<IActionResult> x_fromsqlraw_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Items.FromSqlRaw($"select * from t where n='{q}'").ToList(); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_executesqlraw_interp")] public async Task<IActionResult> x_executesqlraw_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Database.ExecuteSqlRaw($"delete from t where n='{q}'"); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_dapper_execute")] public async Task<IActionResult> x_dapper_execute([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Execute("update t set n='" + q + "'"); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_dapper_queryfirst")] public async Task<IActionResult> x_dapper_queryfirst([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.QueryFirstOrDefault<string>($"select n from t where id={q}"); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_nhibernate_hql")] public async Task<IActionResult> x_nhibernate_hql([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateQuery("from T where n='" + q + "'").List(); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_sqlite")] public async Task<IActionResult> x_sqlite([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        using var c = new SqliteCommand("select * from t where n='" + q + "'", _lite); // EXPECT: SQL_INJ
        c.ExecuteReader();
        return Ok();
    }

    [HttpGet("x_mysql")] public async Task<IActionResult> x_mysql([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        using var c = new MySqlCommand("select * from t where n='" + q + "'", _my); // EXPECT: SQL_INJ
        c.ExecuteReader();
        return Ok();
    }

    [HttpGet("x_oracle")] public async Task<IActionResult> x_oracle([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        using var c = new OracleCommand("select * from t where n='" + q + "'", _ora); // EXPECT: SQL_INJ
        c.ExecuteReader();
        return Ok();
    }

    [HttpGet("x_adapter")] public async Task<IActionResult> x_adapter([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var a = new SqlDataAdapter("select * from t where n='" + q + "'", _conn); // EXPECT: SQL_INJ
        a.Fill(new DataSet());
        return Ok();
    }

    [HttpGet("x_cmd_factory")] public async Task<IActionResult> x_cmd_factory([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var c = Make_x1(q);
        c.ExecuteReader();
        return Ok();
    }
    private SqlCommand Make_x1(string a) { var c = new SqlCommand(); c.Connection = _conn; c.CommandText = "select " + a;  return c; } // EXPECT: SQL_INJ

    [HttpGet("x_sql_helper_build")] public async Task<IActionResult> x_sql_helper_build([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sql = Where_x2(q);
        _conn.Query(sql); // EXPECT: SQL_INJ
        return Ok();
    }
    private static string Where_x2(string a) { return "select * from t where n='" + a + "'"; }

    [HttpGet("x_sql_field")] public async Task<IActionResult> x_sql_field([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _sql_x3 = "select * from t where n='" + q + "'";
        Go_x3();
        return Ok();
    }
    private string _sql_x3;
    private void Go_x3() { _conn.Query(_sql_x3);  } // EXPECT: SQL_INJ

    [HttpGet("x_header")] public async Task<IActionResult> x_header([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var h = Request.Headers["X-Name"].ToString();
        _conn.Query("select * from t where n='" + h + "'"); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_cookie")] public async Task<IActionResult> x_cookie([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var h = Request.Cookies["n"];
        _conn.Query($"select * from t where n='{h}'"); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_model")] public async Task<IActionResult> x_model([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query($"select * from t where n='{mdl.Value}'"); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("x_string_format")] public async Task<IActionResult> x_string_format([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query(string.Format("select * from t where n='{0}'", q)); // EXPECT: SQL_INJ
        return Ok();
    }

    [HttpGet("safe_params")] public async Task<IActionResult> safe_params([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var c = new SqlCommand("select * from t where n=@n", _conn);
        c.Parameters.AddWithValue("@n", q);
        c.ExecuteReader();
        return Ok();
    }

    [HttpGet("safe_dapper_params")] public async Task<IActionResult> safe_dapper_params([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n=@n", new { n = q });
        return Ok();
    }

    [HttpGet("safe_ef_interp")] public async Task<IActionResult> safe_ef_interp([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Items.FromSqlInterpolated($"select * from t where n={q}").ToList();
        return Ok();
    }

    [HttpGet("safe_ef_raw_params")] public async Task<IActionResult> safe_ef_raw_params([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Items.FromSqlRaw("select * from t where n={0}", q).ToList();
        return Ok();
    }

    [HttpGet("safe_ef_linq")] public async Task<IActionResult> safe_ef_linq([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _db.Items.Where(i => i.Name == q).ToList();
        return Ok();
    }

    [HttpGet("safe_const")] public async Task<IActionResult> safe_const([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _conn.Query("select * from t where n='x'");
        return Ok();
    }

    [HttpGet("safe_sb_params")] public async Task<IActionResult> safe_sb_params([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        var sb = new StringBuilder("select * from t where 1=1");
        var args = new DynamicParameters();
        if (!string.IsNullOrEmpty(q)) { sb.Append(" and n=@n"); args.Add("n", q); }
        _conn.Query(sb.ToString(), args);
        return Ok();
    }

    [HttpGet("safe_nh_param")] public async Task<IActionResult> safe_nh_param([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        _session.CreateSQLQuery("select * from t where n=:n").SetParameter("n", q).List();
        return Ok();
    }

    [HttpGet("x_dummy_model")] public async Task<IActionResult> x_dummy_model([FromQuery] string q, [FromQuery] bool flag, [FromQuery] int k, [FromBody] Dto mdl)
    {
        return Ok();
    }


}
