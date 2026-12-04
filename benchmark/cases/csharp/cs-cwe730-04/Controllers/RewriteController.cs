using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace Web.Controllers;

public class RewriteController : Controller
{
    public IActionResult Clean()
    {
        var banned = Request.Query["banned"].ToString();
        var text = Request.Query["text"].ToString();
        var result = Regex.Replace(text, banned, "***");
        return Content(result);
    }
}
