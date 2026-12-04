namespace Data;

public static class SampleConfig
{
    public const string Template = "Server=localhost;Database=Orders;User Id=sa;Password=required;";
    public const string Other = "Server=db;Database=x;Uid=app;Pwd=<set-me>;";

    public static string Resolve() =>
        Environment.GetEnvironmentVariable("ORDERS_CS") ?? Template;
}
