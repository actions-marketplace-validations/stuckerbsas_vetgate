// FIXTURE-RULES: PATH_TRAVERSAL
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.Closures;

public sealed class Pending
{
    private readonly List<string> _paths = new();

    public void Queue(string path)
    {
        _paths.Add(path);
    }

    public bool AnyMissing()
    {
        return _paths.Any(p => !File.Exists(p)); // EXPECT: PATH_TRAVERSAL
    }
}

[ApiController]
public sealed class ClosureController : ControllerBase
{
    private readonly Pending _pending = new();

    // Lambda parameters take the taint of the collection they iterate.
    [HttpPost("many")]
    public IActionResult Many([FromQuery] List<string> names)
    {
        var texts = names.Select(n => File.ReadAllText(n)).ToList(); // EXPECT: PATH_TRAVERSAL
        return Ok(texts);
    }

    // A projection that reduces to a leaf name ends the flow.
    [HttpPost("leaf")]
    public IActionResult Leaf([FromQuery] List<string> names)
    {
        var leaves = names.Select(n => Path.GetFileName(n)).ToList();
        foreach (var leaf in leaves)
        {
            File.ReadAllText(leaf);
        }
        return Ok(names.Select(n => File.ReadAllText(Path.GetFileName(n))).ToList());
    }

    [HttpPost("each")]
    public IActionResult Each([FromQuery] string[] names)
    {
        names.ToList().ForEach(n => File.Delete(n)); // EXPECT: PATH_TRAVERSAL
        return Ok();
    }

    // A closure sees the locals of the method that created it.
    [HttpGet("closure")]
    public IActionResult Closure([FromQuery] string name)
    {
        Func<string> read = () => File.ReadAllText(name); // EXPECT: PATH_TRAVERSAL
        return Ok(read());
    }

    [HttpGet("closure-safe")]
    public IActionResult ClosureSafe([FromQuery] string name)
    {
        var leaf = Path.GetFileName(name);
        Func<string> read = () => File.ReadAllText(leaf);
        return Ok(read());
    }

    [HttpGet("task")]
    public async Task<IActionResult> InTask([FromQuery] string name)
    {
        await Task.Run(() => File.Delete(name)); // EXPECT: PATH_TRAVERSAL
        return Ok();
    }

    [HttpGet("continuation")]
    public async Task<IActionResult> Continuation([FromQuery] string name)
    {
        var task = Task.FromResult(name);
        await task.ContinueWith(t => File.Delete(t.Result)); // EXPECT: PATH_TRAVERSAL
        return Ok();
    }

    [HttpGet("optional")]
    public IActionResult Optional([FromQuery] string? name)
    {
        var trimmed = name?.Trim();
        return Ok(File.ReadAllText(trimmed!)); // EXPECT: PATH_TRAVERSAL
    }

    [HttpGet("queue")]
    public IActionResult Queue([FromQuery] string name)
    {
        _pending.Queue(name);
        return Ok(_pending.AnyMissing());
    }
}
