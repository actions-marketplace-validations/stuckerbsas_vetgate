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

    [HttpGet("checked")]
    public IActionResult Checked([FromQuery] string next)
    {
        if (!Url.IsLocalUrl(next)) return BadRequest();
        return Redirect(next);
    }
}
