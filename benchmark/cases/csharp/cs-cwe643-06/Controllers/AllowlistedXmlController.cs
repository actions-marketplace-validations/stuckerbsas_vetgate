using System.Xml;
using System.Xml.XPath;
using Microsoft.AspNetCore.Mvc;

namespace Catalog.Controllers;

public class AllowlistedXmlController : Controller
{
    private static readonly HashSet<string> Fields = new() { "title", "author", "isbn" };

    [HttpGet]
    public IActionResult Find(string field)
    {
        if (!Fields.Contains(field)) return BadRequest();
        var doc = new XmlDocument();
        doc.Load("books.xml");
        var expr = field switch
        {
            "title" => "//book/title",
            "author" => "//book/author",
            _ => "//book/isbn"
        };
        return Json(doc.SelectNodes(expr)!.Count);
    }
}
