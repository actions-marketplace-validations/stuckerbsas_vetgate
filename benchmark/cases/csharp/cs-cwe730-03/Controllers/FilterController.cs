using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace Web.Controllers;

public class FilterController : Controller
{
    private static bool Matches(string text, string expr) => Regex.IsMatch(text, "^" + expr + "$", RegexOptions.IgnoreCase);

    [HttpPost]
    public IActionResult Apply([FromForm] string filter)
    {
        var items = new[] { "alpha", "beta", "gamma" };
        return Json(items.Where(i => Matches(i, filter)));
    }
}
