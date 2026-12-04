using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Site.Controllers;

public class PublicController : Controller
{
    [AllowAnonymous]
    [HttpGet("/status")]
    public IActionResult Status() => Json(new { ok = true });

    [AllowAnonymous]
    [HttpPost("/contact")]
    public IActionResult Contact(ContactForm form) => Ok();
}

public class ContactForm { public string Email { get; set; } = ""; }
