// FIXTURE-RULES: PATH_TRAVERSAL
using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace VetGate.Fixtures.Members;

public sealed class ReadOptions
{
    public string Path { get; set; } = "";
    public string Mode { get; set; } = "r";
}

public sealed record FileRef(string Name, int Version);

// Request data stored in a field by one method and used by another method of the same class.
public sealed class StatefulReader
{
    private string _path = "";
    private readonly string _root;
    private readonly List<string> _names = new();

    public StatefulReader(IOptions<ReadOptions> options)
    {
        _root = options.Value.Path;
    }

    public void Configure(string path)
    {
        _path = path;
    }

    public void ConfigureSafe(string path)
    {
        _path = Path.GetFileName(path);
    }

    public string Load()
    {
        return File.ReadAllText(_path); // EXPECT: PATH_TRAVERSAL
    }

    public string LoadRoot()
    {
        return File.ReadAllText(_root);
    }

    public void Remember(string name)
    {
        this._names.Add(name);
    }

    public string LoadAll()
    {
        var joined = string.Join(",", _names);
        return File.ReadAllText(joined); // EXPECT: PATH_TRAVERSAL
    }
}

// The same pattern, but the stored value is checked / reduced to a leaf name before it is stored: stays clean.
public sealed class CarefulReader
{
    private string _path = "";

    public void Configure(string path)
    {
        _path = Path.GetFileName(path);
    }

    public string Load()
    {
        return File.ReadAllText(_path);
    }
}

public sealed class CtorReader
{
    private readonly string _target;

    public CtorReader(string target)
    {
        _target = target;
    }

    public string Read() => File.ReadAllText(_target); // EXPECT: PATH_TRAVERSAL
}

public sealed class FixedReader
{
    private readonly string _target;

    public FixedReader(string target)
    {
        _target = target;
    }

    public string Read() => File.ReadAllText(_target);
}

public sealed class Job
{
    public string Target { get; set; } = "";
    public string Run() => File.ReadAllText(Target); // EXPECT: PATH_TRAVERSAL
}

public sealed class SafeJob
{
    public string Target { get; set; } = "";
    public string Run() => File.ReadAllText(Target);
}

[ApiController]
public sealed class MembersController : ControllerBase
{
    private readonly StatefulReader _reader;
    private readonly CarefulReader _careful;
    private readonly IOptions<ReadOptions> _options;

    public MembersController(StatefulReader reader, CarefulReader careful, IOptions<ReadOptions> options)
    {
        _reader = reader;
        _careful = careful;
        _options = options;
    }

    [HttpGet("init")]
    public IActionResult Init([FromQuery] string name)
    {
        var opts = new ReadOptions { Path = name, Mode = "r" };
        var a = System.IO.File.ReadAllText(opts.Path); // EXPECT: PATH_TRAVERSAL
        var b = System.IO.File.ReadAllText(opts.Mode);
        return Ok(a + b);
    }

    [HttpGet("assign")]
    public IActionResult Assign([FromQuery] string name)
    {
        var opts = new ReadOptions();
        opts.Path = name;
        opts.Mode = "w";
        var a = System.IO.File.ReadAllText(opts.Path); // EXPECT: PATH_TRAVERSAL
        return Ok(a + System.IO.File.ReadAllText(opts.Mode));
    }

    [HttpGet("assign-clean")]
    public IActionResult AssignClean([FromQuery] string name)
    {
        var opts = new ReadOptions { Path = name };
        opts.Path = "fixed.txt";
        return Ok(System.IO.File.ReadAllText(opts.Path));
    }

    [HttpGet("record")]
    public IActionResult Record([FromQuery] string name)
    {
        var r = new FileRef(name, 2);
        var a = System.IO.File.ReadAllText(r.Name); // EXPECT: PATH_TRAVERSAL
        var b = System.IO.File.ReadAllText("v" + r.Version);
        return Ok(a + b);
    }

    [HttpGet("stateful")]
    public IActionResult Stateful([FromQuery] string name)
    {
        _reader.Configure(name);
        _reader.Remember(name);
        return Ok(_reader.Load() + _reader.LoadAll());
    }

    [HttpGet("careful")]
    public IActionResult Careful([FromQuery] string name)
    {
        _careful.Configure(name);
        return Ok(_careful.Load() + _reader.LoadRoot());
    }

    [HttpGet("ctor")]
    public IActionResult Ctor([FromQuery] string name)
    {
        var reader = new CtorReader(name);
        var fixedReader = new FixedReader("fixed.txt");
        return Ok(reader.Read() + fixedReader.Read());
    }

    [HttpGet("job")]
    public IActionResult RunJob([FromQuery] string name)
    {
        var job = new Job { Target = name };
        var safe = new SafeJob { Target = "fixed.txt" };
        return Ok(job.Run() + safe.Run());
    }

    [HttpGet("options")]
    public IActionResult FromConfig()
    {
        return Ok(System.IO.File.ReadAllText(_options.Value.Path));
    }
}
