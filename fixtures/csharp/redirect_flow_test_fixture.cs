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

    [HttpGet("or-cond")]
    public IActionResult OrCond([FromQuery] string u, [FromQuery] bool force)
    {
        if (Url.IsLocalUrl(u) || force) return Redirect(u); // EXPECT: OPEN_REDIRECT
        return Redirect("/");
    }

    [HttpGet("and-exit")]
    public IActionResult AndExit([FromQuery] string u, [FromQuery] bool strict)
    {
        if (!Url.IsLocalUrl(u) && strict) return BadRequest();
        return Redirect(u); // EXPECT: OPEN_REDIRECT
    }

    [HttpGet("debug-assert")]
    public IActionResult DebugAssert([FromQuery] string u)
    {
        System.Diagnostics.Debug.Assert(Url.IsLocalUrl(u));
        return Redirect(u); // EXPECT: OPEN_REDIRECT
    }

    [HttpGet("stale-bool")]
    public IActionResult StaleBool([FromQuery] string u, [FromQuery] string v)
    {
        var ok = Url.IsLocalUrl(u);
        if (!ok) return BadRequest();
        u = v;
        return Redirect(u); // EXPECT: OPEN_REDIRECT
    }

    [HttpGet("eq-false")]
    public IActionResult EqFalse([FromQuery] string u)
    {
        if (Url.IsLocalUrl(u) == false) return BadRequest();
        return Redirect(u);
    }

    [HttpGet("wrapped")]
    public IActionResult Wrapped([FromQuery] string u, [FromQuery] bool force)
    {
        if (force ? true : Url.IsLocalUrl(u)) return Redirect(u); // EXPECT: OPEN_REDIRECT
        if (Equals(Url.IsLocalUrl(u), false)) return Redirect(u); // EXPECT: OPEN_REDIRECT
        if (Log(Url.IsLocalUrl(u))) return Redirect(u); // EXPECT: OPEN_REDIRECT
        return Redirect("/");
    }
    private static bool Log(bool b) => true;

    [HttpGet("loop-reassign")]
    public IActionResult LoopReassign([FromQuery] string u, [FromQuery] string[] next)
    {
        foreach (var n in next)
        {
            if (Url.IsLocalUrl(u)) Response.Redirect(u); // EXPECT: OPEN_REDIRECT
            u = n;
        }
        return Ok();
    }

    public sealed class Model { public string ReturnUrl { get; set; } }

    [HttpPost("member-reassign")]
    public IActionResult MemberReassign([FromBody] Model m, [FromQuery] string evil)
    {
        if (Url.IsLocalUrl(m.ReturnUrl))
        {
            m.ReturnUrl = evil;
            return Redirect(m.ReturnUrl); // EXPECT: OPEN_REDIRECT
        }
        return Ok();
    }

    [HttpGet("guard-variant")]
    public IActionResult GuardVariant([FromQuery] string u)
    {
        Guard.Against(Url.IsLocalUrl(u), "x");
        return Redirect(u); // EXPECT: OPEN_REDIRECT
    }

    [HttpGet("checked")]
    public IActionResult Checked([FromQuery] string next)
    {
        if (!Url.IsLocalUrl(next)) return BadRequest();
        return Redirect(next);
    }
}
