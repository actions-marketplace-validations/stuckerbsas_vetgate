using System.Xml;

namespace Shop.Services;

public interface ICatalogReader
{
    string? Title(string sku);
}

public class CatalogReader : ICatalogReader
{
    private readonly XmlDocument _document = new();

    public string? Title(string sku)
    {
        var node = _document.SelectSingleNode("//item[@sku='" + sku + "']/title"); // EXPECT: XPATH_INJ
        return node?.InnerText;
    }
}
