namespace Shop.Services;

public interface IReportStore
{
    string Read(string kind);
}

public class ReportStore : IReportStore
{
    public string Read(string kind)
    {
        return File.ReadAllText("/srv/reports/" + kind + ".txt");
    }
}
