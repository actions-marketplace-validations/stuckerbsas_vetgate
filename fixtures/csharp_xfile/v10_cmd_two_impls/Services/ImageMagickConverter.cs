using System.Diagnostics;

namespace Shop.Services;

public class ImageMagickConverter : IConverter
{
    public void Convert(string source)
    {
        var info = new ProcessStartInfo("sh", "-c \"convert " + source + " out.png\""); // EXPECT: CMD_INJ
        Process.Start(info);
    }
}
