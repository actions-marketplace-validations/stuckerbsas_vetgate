using System.Reflection;

namespace Util;

public class Plugins
{
    public Assembly LoadKnown() => Assembly.Load("Company.Reports, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null");

    public Assembly LoadFromDisk(string dir) => Assembly.LoadFrom(Path.Combine(dir, "Company.Extras.dll"));
}
