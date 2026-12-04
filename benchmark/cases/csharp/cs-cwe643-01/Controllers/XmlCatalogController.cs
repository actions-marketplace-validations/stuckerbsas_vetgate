using System.Xml;
using Microsoft.AspNetCore.Mvc;

namespace Catalog.Controllers;

public class XmlCatalogController : Controller
{
    private readonly XmlDocument _doc;
    public XmlCatalogController(XmlDocument doc) { _doc = doc; }

    [HttpGet]
    public IActionResult Find(string title)
    {
        var nodes = _doc.SelectNodes($"//book[title='{title}']");
        return Json(nodes?.Count ?? 0);
    }
}
