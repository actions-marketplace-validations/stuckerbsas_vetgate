using System.Diagnostics;

namespace Shop.Infrastructure;

public static class ShellRunner
{
    public static string Run(string commandLine)
    {
        var psi = new ProcessStartInfo("/bin/sh", "-c \"" + commandLine + "\"") // EXPECT: CMD_INJ
        {
            RedirectStandardOutput = true,
            UseShellExecute = false
        };
        using var proc = Process.Start(psi);
        return proc!.StandardOutput.ReadToEnd();
    }
}
