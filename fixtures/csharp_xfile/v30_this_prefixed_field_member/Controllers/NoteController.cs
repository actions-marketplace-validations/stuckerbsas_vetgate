using Microsoft.AspNetCore.Mvc;
using Shop.Services;

namespace Shop.Controllers;

public class NoteController : Controller
{
    private readonly NoteStore _store = new();

    [BindProperty(SupportsGet = true)]
    public string Name { get; set; } = "";

    [HttpGet("note")]
    public IActionResult Show()
    {
        return Ok(_store.Read(this.Name));
    }
}
