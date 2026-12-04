using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace Docs.Controllers;

[Authorize]
public class DocumentsController : Controller
{
    private readonly DocDb _db;
    public DocumentsController(DocDb db) => _db = db;

    [HttpPost]
    public async Task<IActionResult> Delete(int id)
    {
        var doc = await _db.Documents.FindAsync(id);
        if (doc == null) return NotFound();
        _db.Documents.Remove(doc);
        await _db.SaveChangesAsync();
        return RedirectToAction("Index");
    }
}
