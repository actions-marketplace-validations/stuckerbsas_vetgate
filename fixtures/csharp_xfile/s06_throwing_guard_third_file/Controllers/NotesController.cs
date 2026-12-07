using Microsoft.AspNetCore.Mvc;
using Shop.Validation;

namespace Shop.Controllers;

[ApiController]
public class NotesController : ControllerBase
{
    private readonly NoteStore _notes;
    private readonly InputGuard _guard;

    public NotesController(NoteStore notes, InputGuard guard)
    {
        _notes = notes;
        _guard = guard;
    }

    [HttpGet("notes")]
    public IActionResult Get([FromQuery] string title)
    {
        _guard.RequireSlug(title);
        return Ok(_notes.Load(title));
    }
}
