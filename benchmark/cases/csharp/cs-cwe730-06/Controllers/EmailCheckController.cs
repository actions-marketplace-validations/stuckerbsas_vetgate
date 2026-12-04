using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Mvc;

namespace Web.Controllers;

public class EmailCheckController : Controller
{
    private static readonly Regex EmailRx = new(@"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", RegexOptions.Compiled | RegexOptions.IgnoreCase);

    [HttpGet]
    public IActionResult Check(string email) => Json(EmailRx.IsMatch(email));
}
