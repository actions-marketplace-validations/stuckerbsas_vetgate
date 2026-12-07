using Shop.Models;

namespace Shop.Services;

public class ExportService
{
    public void Write(ExportRequest request)
    {
        var target = Path.Combine("/srv/exports", request.FileName + "." + request.Format);
        File.WriteAllText(target, "export"); // EXPECT: PATH_TRAVERSAL
    }
}
