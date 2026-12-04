using System.Xml;

namespace Import;

public class FeedLoader
{
    public XmlDocument Load(Stream s)
    {
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        using var reader = XmlReader.Create(s, settings);
        var doc = new XmlDocument();
        doc.Load(reader);
        return doc;
    }
}
