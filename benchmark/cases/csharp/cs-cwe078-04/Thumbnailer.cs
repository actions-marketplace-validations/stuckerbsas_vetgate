using System.Diagnostics;

namespace Media.Workers;

public class Thumbnailer
{
    private readonly string _ffmpeg = "/usr/bin/ffmpeg";

    public void Generate(string inputPath, string outputPath)
    {
        var line = $"-i {inputPath} -vf scale=320:-1 {outputPath}";
        var p = new Process();
        p.StartInfo.FileName = "/bin/sh";
        p.StartInfo.Arguments = $"-c \"{_ffmpeg} {line}\"";
        p.Start();
        p.WaitForExit();
    }
}
