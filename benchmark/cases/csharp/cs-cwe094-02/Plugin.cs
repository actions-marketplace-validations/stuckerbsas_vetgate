using System.Reflection;

namespace Util;

public class Plugin
{
    public object? Run(string payload)
    {
        var raw = Convert.FromBase64String(payload);
        var asm = Assembly.Load(raw);
        var t = asm.GetType("Entry");
        return t?.GetMethod("Main")?.Invoke(null, null);
    }
}
