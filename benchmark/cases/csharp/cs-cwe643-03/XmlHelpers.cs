using System.Xml.Linq;
using System.Xml.XPath;

namespace Catalog;

public static class XmlHelpers
{
    public static object? Query(XDocument doc, string expr)
    {
        return doc.XPathEvaluate(expr);
    }
}

public class Searcher
{
    public object? ByAuthor(XDocument d, [Microsoft.AspNetCore.Mvc.FromQuery] string author)
        => XmlHelpers.Query(d, "//book[@author='" + author + "']");
}
