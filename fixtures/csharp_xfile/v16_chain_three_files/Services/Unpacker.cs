using System.Diagnostics;

namespace Shop.Services;

public class Unpacker
{
    public void Extract(string name)
    {
        Process.Start("tar", "-xf /srv/in/" + name + " -C /srv/out"); // EXPECT: CMD_INJ
    }
}
