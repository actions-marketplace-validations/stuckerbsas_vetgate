// FIXTURE-RULES: OPEN_REDIRECT
using System;
using Microsoft.AspNetCore.Mvc;

[ApiController]
[Route("flow")]
public sealed class RedirectFlowController : ControllerBase
{
    [HttpGet("go")]
    public IActionResult Go([FromQuery] string returnUrl)
    {
        if (Url.IsLocalUrl(returnUrl))
        {
            return Redirect(returnUrl);  // guarded here
        }
        Response.Headers.Append("Location", returnUrl); // EXPECT: OPEN_REDIRECT
        Response.Redirect(string.Format("{0}/done", returnUrl)); // EXPECT: OPEN_REDIRECT
        Response.Redirect(string.Format("/done?next={0}", returnUrl));
        return Redirect(returnUrl); // EXPECT: OPEN_REDIRECT
    }

    [HttpGet("ternary")]
    public IActionResult Ternary([FromQuery] string u)
        => Url.IsLocalUrl(u) ? Redirect(u) : Redirect("/");

    [HttpGet("failing-branch")]
    public IActionResult FailingBranch([FromQuery] string u)
    {
        if (Url.IsLocalUrl(u)) return Redirect("/home");
        else return Redirect(u); // EXPECT: OPEN_REDIRECT
    }

    [HttpGet("stored")]
    public IActionResult Stored([FromQuery] string u)
    {
        var ok = Url.IsLocalUrl(u);
        if (!ok) return BadRequest();
        return Redirect(u);
    }

    [HttpGet("invalid-list")]
    public IActionResult InvalidList([FromQuery] string u)
    {
        if (InvalidTargets.Contains(u)) return BadRequest();
        return Redirect(u); // EXPECT: OPEN_REDIRECT
    }
    private static readonly string[] InvalidTargets = { "//evil" };

    [HttpGet("checked")]
    public IActionResult Checked([FromQuery] string next)
    {
        if (!Url.IsLocalUrl(next)) return BadRequest();
        return Redirect(next);
    }
}
