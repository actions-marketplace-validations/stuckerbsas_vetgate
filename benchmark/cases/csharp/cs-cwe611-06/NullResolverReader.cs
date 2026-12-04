using System.Xml;

namespace Import;

public class NullResolverReader
{
    public string ReadTitle(string xml)
    {
        var doc = new XmlDocument { XmlResolver = null };
        doc.LoadXml(xml);
        return doc.DocumentElement?.GetAttribute("title") ?? "";
    }
}
