using Microsoft.AspNetCore.Mvc;
using Shop.Validation;

namespace Shop.Controllers;

[ApiController]
public class DocsController : ControllerBase
{
    private readonly IDocStore _docs;
    private readonly NameRules _rules;

    public DocsController(IDocStore docs, NameRules rules)
    {
        _docs = docs;
        _rules = rules;
    }

    [HttpGet("docs")]
    public IActionResult Get([FromQuery] string name)
    {
        if (!_rules.IsPlainName(name))
        {
            return BadRequest();
        }
        return Ok(_docs.Read(name));
    }
}
