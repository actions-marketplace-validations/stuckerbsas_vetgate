using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Catalog.Api;

public class ProductsController : Controller
{
    private readonly CatalogContext _ctx;
    public ProductsController(CatalogContext ctx) { _ctx = ctx; }

    private static string BuildQuery(string term, string category)
    {
        var sb = new StringBuilder("SELECT * FROM Products WHERE 1=1");
        if (!string.IsNullOrEmpty(term))
            sb.Append(" AND Title LIKE '%" + term + "%'");
        if (!string.IsNullOrEmpty(category))
            sb.Append($" AND Category = '{category}'");
        return sb.ToString();
    }

    [HttpGet]
    public IActionResult Find([FromQuery] string q, [FromQuery] string cat)
    {
        var sql = BuildQuery(q, cat);
        var list = _ctx.Products.FromSqlRaw(sql).ToList();
        return View(list);
    }
}
