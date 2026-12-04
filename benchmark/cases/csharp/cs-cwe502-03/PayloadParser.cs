using System.Web.Script.Serialization;

namespace Legacy;

public class PayloadParser
{
    public T Parse<T>(string body)
    {
        var ser = new JavaScriptSerializer(new SimpleTypeResolver());
        return ser.Deserialize<T>(body);
    }
}
