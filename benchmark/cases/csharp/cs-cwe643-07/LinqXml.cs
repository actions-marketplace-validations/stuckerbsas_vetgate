using System.Xml.Linq;
using System.Xml.XPath;

namespace Catalog;

public class LinqXml
{
    public IEnumerable<string> Titles(XDocument doc, string author)
    {
        return doc.Descendants("book")
                  .Where(b => (string?)b.Attribute("author") == author)
                  .Select(b => b.Element("title")!.Value);
    }

    public int Total(XDocument doc) => (int)(double)doc.XPathEvaluate("count(//book)");
}
