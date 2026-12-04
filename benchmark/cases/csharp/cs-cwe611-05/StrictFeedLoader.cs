using System.Xml;

namespace Import;

public class StrictFeedLoader
{
    public XmlDocument Load(Stream s)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
        using var reader = XmlReader.Create(s, settings);
        var doc = new XmlDocument();
        doc.Load(reader);
        return doc;
    }
}
