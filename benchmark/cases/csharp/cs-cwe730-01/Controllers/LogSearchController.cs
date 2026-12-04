using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace Logs.Controllers;

public class LogSearchController : Controller
{
    [HttpGet]
    public IActionResult Grep(string pattern)
    {
        var rx = new Regex(pattern);
        var hits = System.IO.File.ReadLines("app.log").Where(l => rx.IsMatch(l)).Take(100);
        return Json(hits);
    }
}
