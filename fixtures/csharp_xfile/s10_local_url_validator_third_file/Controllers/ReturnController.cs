using Microsoft.AspNetCore.Mvc;
using Shop.Navigation;

namespace Shop.Controllers;

public class ReturnController : Controller
{
    private readonly UrlRules _rules;

    public ReturnController(UrlRules rules)
    {
        _rules = rules;
    }

    [HttpGet("return")]
    public IActionResult Back([FromQuery] string url)
    {
        if (!_rules.IsLocal(url))
        {
            return BadRequest();
        }
        return Redirect(url);
    }
}
