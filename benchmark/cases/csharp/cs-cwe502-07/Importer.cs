using System.Runtime.Serialization;
using System.Xml.Serialization;

namespace Export;

public class Importer
{
    public Customer? ReadXml(Stream s)
    {
        var xs = new XmlSerializer(typeof(Customer));
        return (Customer?)xs.Deserialize(s);
    }

    public Customer? ReadContract(Stream s)
    {
        var dc = new DataContractSerializer(typeof(Customer));
        return dc.ReadObject(s) as Customer;
    }
}

[DataContract]
public class Customer
{
    [DataMember] public string Name { get; set; } = "";
}
