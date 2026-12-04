using System.Runtime.Serialization.Formatters.Binary;

namespace Sessions;

public class SessionStore
{
    public object Restore(byte[] blob)
    {
        using var ms = new MemoryStream(blob);
        var bf = new BinaryFormatter();
        return bf.Deserialize(ms);
    }
}
