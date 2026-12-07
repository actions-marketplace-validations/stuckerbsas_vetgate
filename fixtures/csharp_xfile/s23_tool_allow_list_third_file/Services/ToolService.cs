using System.Diagnostics;

namespace Shop.Services;

public class ToolService
{
    public void Launch(string executable)
    {
        var info = new ProcessStartInfo(executable);
        Process.Start(info);
    }
}
