using System.Diagnostics;

namespace Maintenance;

public static class Cleanup
{
    public static void Run()
    {
        var p = Process.Start("/usr/bin/logrotate", "-f /etc/logrotate.d/app");
        p?.WaitForExit();
        var q = new ProcessStartInfo
        {
            FileName = "/usr/bin/df",
            Arguments = "-h /var/data",
            UseShellExecute = false
        };
        Process.Start(q)?.WaitForExit();
    }
}
