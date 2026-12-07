// FIXTURE-RULES: CMD_INJ, PATH_TRAVERSAL
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.Variants;

// Syntactic variants of the same flows. Sink: Process.Start / File.ReadAllText.
public sealed class Job { public string Tool { get; set; } = ""; public string Args { get; set; } = ""; public string Label { get; set; } = ""; }
public record Ticket(string Command, string Note);
public sealed class Spare { public string Tool { get; set; } = "ls"; public string Label { get; set; } = ""; }
public sealed class Holder { public Job Current = new(); public Job Cached { get; set; } = new(); }

[ApiController]
public class FlowVariants : ControllerBase
{
    private readonly Holder _holder = new();
    private Job _job = new();
    private Spare _other = new();
    private string _remember = "";
    private static readonly Dictionary<string, string> Table = new();

    // ---- field / property model
    [HttpPost("fp1")] public void Fp1([FromQuery] string q) { _job.Tool = q; Run(); }
    private void Run() { Process.Start(_job.Tool); } // EXPECT: CMD_INJ

    [HttpPost("fp2")] public void Fp2([FromQuery] string q) { _remember = q; Go(); }
    private void Go() { Process.Start(this._remember); } // EXPECT: CMD_INJ

    [HttpPost("fp3")] public void Fp3([FromQuery] string q) { _holder.Cached.Tool = q; Process.Start(_holder.Cached.Tool); } // EXPECT: CMD_INJ

    [HttpPost("fp4")] public void Fp4([FromBody] Ticket t) { var j = new Job { Tool = t.Command }; Process.Start(j.Tool); } // EXPECT: CMD_INJ

    [HttpPost("fp5")] public void Fp5([FromQuery] string q) { _other.Label = q; Process.Start(_other.Tool); }

    // ---- helper summaries
    private static string Wrap(string s) => s.Trim();
    private static string Twice(string s) { var t = Wrap(s); return Wrap(t); }
    private static string Pick(string a, string b, bool first) => first ? a : b;
    private static string Fixed(string ignored) => "ls";

    [HttpGet("h1")] public void H1([FromQuery] string q) { Process.Start(Twice(q)); } // EXPECT: CMD_INJ
    [HttpGet("h2")] public void H2([FromQuery] string q) { Process.Start(Pick("ls", q, q.Length > 2)); } // EXPECT: CMD_INJ
    [HttpGet("h3")] public void H3([FromQuery] string q) { var f = Wrap; Process.Start(Wrap(q) + "x"); } // EXPECT: CMD_INJ
    [HttpGet("h4")] public void H4([FromQuery] string q) { Process.Start(Fixed(q)); }
    [HttpGet("h5")] public void H5([FromQuery] string q) { Process.Start(Pick("ls", "dir", q.Length > 2)); }

    // ---- collections / LINQ
    [HttpGet("c1")] public void C1([FromQuery] string[] q) { Process.Start(q.First()); } // EXPECT: CMD_INJ
    [HttpGet("c2")] public void C2([FromQuery] string q) { var l = new List<string>(); l.Add(q); Process.Start(l[0]); } // EXPECT: CMD_INJ
    [HttpGet("c3")] public void C3([FromQuery] string q) { var d = new Dictionary<string, string> { ["k"] = q }; Process.Start(d["k"]); } // EXPECT: CMD_INJ
    [HttpGet("c4")] public void C4([FromQuery] string q) { var parts = q.Split(',').Select(p => p.Trim()).Where(p => p.Length > 0).ToList(); Process.Start(parts.Last()); } // EXPECT: CMD_INJ
    [HttpGet("c5")] public void C5([FromQuery] string q) { Table["a"] = q; foreach (var kv in Table) { Process.Start(kv.Value); } } // EXPECT: CMD_INJ
    [HttpGet("c6")] public void C6([FromQuery] string q) { var l = new List<string> { "ls" }; l.Add("dir"); Process.Start(l[0]); }
    [HttpGet("c7")] public void C7([FromQuery] string q) { var n = q.Split(',').Select(int.Parse).Sum(); Process.Start(n > 3 ? "ls" : "dir"); }

    // ---- strings built in steps
    [HttpGet("s1")] public void S1([FromQuery] string q) { var sb = new StringBuilder(); sb.Append("run "); sb.Append(q); Process.Start(sb.ToString()); } // EXPECT: CMD_INJ
    [HttpGet("s2")] public void S2([FromQuery] string q) { var cmd = "run"; cmd += " " + q; Process.Start(cmd); } // EXPECT: CMD_INJ
    [HttpGet("s3")] public void S3([FromQuery] string q) { var cmd = string.Format("{0} --x", q); Process.Start(cmd); } // EXPECT: CMD_INJ
    [HttpGet("s4")] public void S4([FromQuery] string q) { var cmd = string.Join(" ", new[] { "run", q }); Process.Start(cmd); } // EXPECT: CMD_INJ
    [HttpGet("s5")] public void S5([FromQuery] string q) { var cmd = $"run {q.ToUpperInvariant()}"; Process.Start(cmd); } // EXPECT: CMD_INJ
    [HttpGet("s6")] public void S6([FromQuery] string q) { var cmd = "run"; cmd += " " + q.Length; Process.Start(cmd); }

    // ---- lambdas / local functions
    [HttpGet("l1")] public void L1([FromQuery] string q) { Func<string, string> f = x => x + "!"; Process.Start(f(q)); } // EXPECT: CMD_INJ
    [HttpGet("l2")] public void L2([FromQuery] string q) { string Local(string x) { return x.Trim(); } Process.Start(Local(q)); } // EXPECT: CMD_INJ
    [HttpGet("l3")] public void L3([FromQuery] string q) { Action go = () => Process.Start(q); go(); } // EXPECT: CMD_INJ
    [HttpGet("l4")] public async Task L4([FromQuery] string q) { await Task.Run(() => Process.Start(q)); } // EXPECT: CMD_INJ
    [HttpGet("l5")] public void L5([FromQuery] string q) { Func<string, string> f = x => "ls"; Process.Start(f(q)); }

    // ---- conditional carriers
    [HttpGet("k1")] public void K1([FromQuery] string q) { var v = q.Length > 1 ? q : "ls"; Process.Start(v); } // EXPECT: CMD_INJ
    [HttpGet("k2")] public void K2([FromQuery] string q) { var v = q ?? "ls"; Process.Start(v); } // EXPECT: CMD_INJ
    [HttpGet("k3")] public void K3([FromQuery] string q) { var v = "ls"; if (q.Length > 3) { v = q; } Process.Start(v); } // EXPECT: CMD_INJ
    [HttpGet("k4")] public void K4([FromQuery] string q) { var v = q switch { "a" => "ls", _ => q }; Process.Start(v); } // EXPECT: CMD_INJ
    [HttpGet("k5")] public void K5([FromQuery] string q) { var v = q switch { "a" => "ls", _ => "dir" }; Process.Start(v); }
    [HttpGet("k6")] public void K6([FromQuery] string q) { var v = q; v = "ls"; Process.Start(v); }

    // ---- decoders / out-carry / delegate invocation
    [HttpPost("d1")] public void D1([FromQuery] string q) { var t = JsonSerializer.Deserialize<Ticket>(q); Process.Start(t!.Command); } // EXPECT: CMD_INJ
    [HttpPost("d2")] public void D2([FromQuery] string q) { using var doc = JsonDocument.Parse(q); Process.Start(doc.RootElement.GetProperty("c").GetString()!); } // EXPECT: CMD_INJ
    [HttpPost("d3")] public void D3([FromQuery] string q) { var bag = new Dictionary<string, string> { ["a"] = q }; if (bag.TryGetValue("a", out var got)) Process.Start(got); } // EXPECT: CMD_INJ
    [HttpPost("d4")] public void D4([FromQuery] string q) { Func<string, string> mk = Maker("run "); Process.Start(mk(q)); } // EXPECT: CMD_INJ
    [HttpPost("d5")] public void D5([FromQuery] string q) { var back = Uri.UnescapeDataString(Uri.EscapeDataString(q)); Process.Start(back); } // EXPECT: CMD_INJ
    [HttpPost("d6")] public void D6([FromQuery] string q) { Process.Start(Uri.EscapeDataString(q)); }
    [HttpPost("d7")] public void D7([FromQuery] string q) { var bag = new Dictionary<string, string> { ["a"] = "ls" }; if (bag.TryGetValue(q, out var got)) Process.Start(got); }
    private static Func<string, string> Maker(string prefix) => v => prefix + v;

    // ---- value resolver / options object
    private static ProcessStartInfo Info(string file) => new ProcessStartInfo { FileName = file }; // EXPECT: CMD_INJ
    [HttpGet("o1")] public void O1([FromQuery] string q) { var i = new ProcessStartInfo(); i.FileName = q; Process.Start(i); } // EXPECT: CMD_INJ
    [HttpGet("o2")] public void O2([FromQuery] string q) { Process.Start(Info(q)); }
    [HttpGet("o3")] public void O3([FromQuery] string q) { var i = new ProcessStartInfo { FileName = "ls", Arguments = q }; Process.Start(i); } // EXPECT: CMD_INJ
    [HttpGet("o4")] public void O4([FromQuery] string q) { Process.Start(new ProcessStartInfo { FileName = q }); } // EXPECT: CMD_INJ

    // ---- position: a value rewritten after the sink does not matter, a clean one rewritten before does
    [HttpGet("p1")] public void P1([FromQuery] string q) { var v = "ls"; Process.Start(v); v = q; }
    [HttpGet("p3")] public void P3([FromQuery] string q) { var v = q; Process.Start(v); v = "ls"; } // EXPECT: CMD_INJ
    [HttpGet("p4")] public void P4([FromQuery] string q) { var v = "ls"; for (var i = 0; i < 2; i++) { Process.Start(v); v = q; } } // EXPECT: CMD_INJ
    [HttpGet("p5")] public void P5([FromQuery] string q) { var v = "ls"; Action run = () => Process.Start(v); v = q; run(); } // EXPECT: CMD_INJ
    [HttpGet("p6")] public void P6([FromQuery] string q) { var v = "ls"; if (q.Length > 1) { Process.Start(v); } else { v = q; } }
    [HttpGet("p7")] public void P7([FromQuery] string q) { string v; v = q; v = "ls"; Process.Start(v); }
    [HttpGet("p2")] public void P2([FromQuery] string q) { var v = q; Process.Start(v); } // EXPECT: CMD_INJ
}
