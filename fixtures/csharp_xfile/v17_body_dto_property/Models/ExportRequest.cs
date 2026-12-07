namespace Shop.Models;

public class ExportRequest
{
    public string FileName { get; set; } = "";
    public string Format { get; set; } = "csv";
}
