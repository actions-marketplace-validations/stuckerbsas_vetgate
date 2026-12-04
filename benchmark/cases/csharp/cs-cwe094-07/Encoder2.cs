using System.Text;

namespace Util;

public class Encoder2
{
    public string Pack(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s));
    public string Unpack(string s) => Encoding.UTF8.GetString(Convert.FromBase64String(s));

    public Type? Resolve() => Type.GetType("System.String");
}
