using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Docs.Controllers;

[Authorize]
public class OwnedDocsController : Controller
{
    private readonly DocDb _db;
    public OwnedDocsController(DocDb db) => _db = db;

    [HttpGet]
    public async Task<IActionResult> Show(int id)
    {
        var doc = await _db.Documents.FindAsync(id);
        if (doc == null) return NotFound();
        if (doc.OwnerId != User.FindFirstValue(ClaimTypes.NameIdentifier)) return Forbid();
        return View(doc);
    }
}
