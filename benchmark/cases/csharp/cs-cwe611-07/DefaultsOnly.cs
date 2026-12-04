using System.Xml.Linq;

namespace Import;

public class DefaultsOnly
{
    public int CountItems(string xml)
    {
        var x = XDocument.Parse(xml);
        return x.Descendants("item").Count();
    }
}
