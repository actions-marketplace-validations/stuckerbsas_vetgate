using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Deploy;

public class GitController : Controller
{
    private static string Run(string args)
    {
        var psi = new ProcessStartInfo("git")
        {
            RedirectStandardOutput = true,
            UseShellExecute = false
        };
        psi.Arguments = args;
        using var p = Process.Start(psi);
        return p!.StandardOutput.ReadToEnd();
    }

    [HttpPost]
    public IActionResult Checkout([FromForm] string branch)
    {
        var output = Run($"checkout {branch}");
        return Content(output);
    }
}
