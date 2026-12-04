using Serilog;

namespace Data;

public static class Bootstrap
{
    public static void Start(IConfiguration cfg)
    {
        var connectionString = cfg.GetConnectionString("Main");
        Log.Information("Opening database using {ConnectionString}", connectionString);
    }
}
