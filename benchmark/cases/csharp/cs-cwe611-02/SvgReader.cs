using System.Xml;

namespace Import;

public class SvgReader
{
    public string ReadTitle(string xml)
    {
        var doc = new XmlDocument();
        doc.XmlResolver = new XmlUrlResolver();
        doc.LoadXml(xml);
        return doc.DocumentElement?.GetAttribute("title") ?? "";
    }
}
