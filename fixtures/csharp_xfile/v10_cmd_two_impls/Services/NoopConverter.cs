namespace Shop.Services;

public class NoopConverter : IConverter
{
    public void Convert(string source)
    {
        Console.WriteLine("skipped");
    }
}
