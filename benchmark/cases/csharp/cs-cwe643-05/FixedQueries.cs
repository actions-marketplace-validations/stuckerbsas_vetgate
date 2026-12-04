using System.Xml;

namespace Catalog;

public class FixedQueries
{
    public int CountBooks(XmlDocument doc)
    {
        var nodes = doc.SelectNodes("//book[@available='true']");
        return nodes?.Count ?? 0;
    }

    public string? FirstTitle(XmlDocument doc) => doc.SelectSingleNode("/catalog/book[1]/title")?.InnerText;
}
