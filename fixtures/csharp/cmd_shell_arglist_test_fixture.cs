// FIXTURE-RULES: CMD_INJ
using System.Collections.Generic;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace VetGate.Fixtures.CmdShell;

[ApiController]
public sealed class ShellController : ControllerBase
{
    // A shell started with `-c <script>`: ArgumentList entries are not re-parsed by the runtime, but the shell
    // parses the script argument.
    [HttpGet("script")]
    public IActionResult Script([FromQuery] string folder)
    {
        var parts = new List<string> { "tar", "-czf", "out.tgz", folder };
        var psi = new ProcessStartInfo { FileName = "/bin/sh", UseShellExecute = false };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add(string.Join(' ', parts)); // EXPECT: CMD_INJ
        Process.Start(psi);
        return Ok();
    }

    // A fixed script that only reads its positional parameters is not injectable.
    [HttpGet("positional")]
    public IActionResult Positional([FromQuery] string folder)
    {
        var psi = new ProcessStartInfo { FileName = "/bin/sh", UseShellExecute = false };
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("tar -czf out.tgz \"$1\"");
        Process.Start(psi);
        return Ok();
    }

    // No shell: each ArgumentList entry reaches the program as one argument.
    [HttpGet("direct")]
    public IActionResult Direct([FromQuery] string folder)
    {
        var psi = new ProcessStartInfo { FileName = "tar", UseShellExecute = false };
        psi.ArgumentList.Add("-czf");
        psi.ArgumentList.Add(folder);
        Process.Start(psi);
        return Ok();
    }
}
