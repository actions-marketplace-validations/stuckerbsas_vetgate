using System.Xml;

namespace Legacy;

public class OldParser
{
    public void Parse(TextReader tr)
    {
        var xr = new XmlTextReader(tr);
        xr.ProhibitDtd = false;
        while (xr.Read())
        {
            if (xr.NodeType == XmlNodeType.Element) Console.Out.Flush();
        }
    }
}
