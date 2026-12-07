// FIXTURE-RULES: PATH_TRAVERSAL
using System;
using System.IO;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.Resolve;

// Two classes with a method of the same name: a call is resolved by class, so the sink inside one of them is
// not blamed on a caller of the other.
public sealed class ReaderA
{
    public string Read(string p) { return File.ReadAllText(p); } // EXPECT: PATH_TRAVERSAL
}

public sealed class ReaderB
{
    public string Read(string p) { return p.ToUpperInvariant(); }
}

public interface IStore
{
    void Save(string name);
}

public sealed class DiskStore : IStore
{
    public void Save(string name) { File.WriteAllText(name, "x"); } // EXPECT: PATH_TRAVERSAL
}

public sealed class MemoryStore
{
    public void Save(string name) { File.WriteAllText("fixed.txt", name); }
}

public sealed class Archiver
{
    public Archiver(string target)
    {
        File.Delete(target); // EXPECT: PATH_TRAVERSAL
    }

    public string Pick<T>(string p) { return File.ReadAllText(p); } // EXPECT: PATH_TRAVERSAL
}

[ApiController]
public sealed class ResolveController : ControllerBase
{
    private readonly IStore _store;
    private readonly MemoryStore _memory;
    private readonly ReaderB _readerB = new ReaderB();
    private readonly Archiver _archiver = new Archiver("fixed.bin");

    public ResolveController(IStore store, MemoryStore memory)
    {
        _store = store;
        _memory = memory;
    }

    // ReaderB.Read does not touch the filesystem; ReaderA.Read (same name) must not be seeded from this call.
    [HttpGet("same-name-safe")]
    public IActionResult SameNameSafe([FromQuery] string name)
    {
        return Ok(_readerB.Read(name));
    }

    [HttpGet("same-name-bad")]
    public IActionResult SameNameBad([FromQuery] string name)
    {
        var a = new ReaderA();
        return Ok(a.Read("fixed.txt") + a.Read(name));
    }

    // Field typed with an interface: the implementing class of this file is the callee.
    [HttpPost("iface")]
    public IActionResult ViaInterface([FromQuery] string name)
    {
        _store.Save(name);
        return Ok();
    }

    [HttpPost("concrete-safe")]
    public IActionResult ViaConcrete([FromQuery] string name)
    {
        _memory.Save(name);
        return Ok();
    }

    // Constructor arguments seed the constructor parameters.
    [HttpPost("ctor")]
    public IActionResult ViaCtor([FromQuery] string name)
    {
        var arch = new Archiver(name);
        return Ok();
    }

    // Generic method call and conditional access.
    [HttpGet("generic")]
    public IActionResult Generic([FromQuery] string name)
    {
        return Ok(_archiver?.Pick<int>(name));
    }

    // A local function is only visible in its own method.
    [HttpGet("local-a")]
    public IActionResult LocalA([FromQuery] string name)
    {
        string Go(string v) => v.Trim();
        return Ok(Go(name));
    }

    [HttpGet("local-b")]
    public IActionResult LocalB()
    {
        string Go(string v) => File.ReadAllText(v);
        return Ok(Go("fixed.txt"));
    }
}

public static class Endpoints
{
    public static void Map(WebApplication app)
    {
        app.MapGet("/lambda", (string file, ReaderA reader) =>
        {
            return reader.Read(file);
        });
    }
}

// A helper that validates before it returns: its result is not request data. A check that does not validate does not help.
[ApiController]
public sealed class GuardedHelperController : ControllerBase
{
    private const string Root = "/srv/data";

    private string? Resolve(string name)
    {
        var full = Path.GetFullPath(Path.Combine(Root, name));
        return full.StartsWith(Root, StringComparison.Ordinal) ? full : null;
    }

    private string ResolveEarly(string name)
    {
        var full = Path.GetFullPath(Path.Combine(Root, name));
        if (!full.StartsWith(Root, StringComparison.Ordinal))
        {
            throw new InvalidOperationException();
        }
        return full;
    }

    private string? ResolveLoose(string name)
    {
        var full = Path.Combine(Root, name);
        return full.Length > 0 ? full : null;
    }

    [HttpGet("guarded")]
    public IActionResult Guarded([FromQuery] string name)
    {
        var a = Resolve(name);
        var b = ResolveEarly(name);
        return Ok(System.IO.File.ReadAllText(a!) + System.IO.File.ReadAllText(b));
    }

    [HttpGet("loose")]
    public IActionResult Loose([FromQuery] string name)
    {
        var c = ResolveLoose(name);
        return Ok(System.IO.File.ReadAllText(c!)); // EXPECT: PATH_TRAVERSAL
    }
}

// Checks that only inspect the value do not validate it: length, suffix and substring tests keep the flow.
[ApiController]
public sealed class WeakChecksController : ControllerBase
{
    private string LengthOnly(string p)
    {
        if (p.Length > 4096) throw new InvalidOperationException();
        return p;
    }

    private string SuffixOnly(string n)
    {
        if (!n.EndsWith(".pdf")) return "none";
        return n;
    }

    private string Probe(string q)
    {
        if (q.Contains('%')) return q.Replace("%", "");
        return q;
    }

    [HttpGet("weak")]
    public IActionResult Weak([FromQuery] string p, [FromQuery] string n, [FromQuery] string q)
    {
        var a = System.IO.File.ReadAllText(LengthOnly(p)); // EXPECT: PATH_TRAVERSAL
        var b = System.IO.File.ReadAllText(SuffixOnly(n)); // EXPECT: PATH_TRAVERSAL
        var c = System.IO.File.ReadAllText(Probe(q)); // EXPECT: PATH_TRAVERSAL
        return Ok(a + b + c);
    }
}
