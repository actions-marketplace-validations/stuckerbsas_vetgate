using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace Logs.Controllers;

public class EscapedSearchController : Controller
{
    [HttpGet]
    public IActionResult Grep(string term)
    {
        var rx = new Regex(Regex.Escape(term), RegexOptions.None, TimeSpan.FromMilliseconds(100));
        return Json(System.IO.File.ReadLines("app.log").Where(l => rx.IsMatch(l)).Take(100));
    }
}
