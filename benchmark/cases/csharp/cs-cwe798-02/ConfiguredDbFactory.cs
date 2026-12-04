using Microsoft.Data.SqlClient;
using Microsoft.Extensions.Configuration;

namespace Data;

public class ConfiguredDbFactory
{
    private readonly IConfiguration _cfg;
    public ConfiguredDbFactory(IConfiguration cfg) { _cfg = cfg; }

    public SqlConnection Create()
    {
        var cs = _cfg.GetConnectionString("Orders") ?? throw new InvalidOperationException("missing connection string");
        return new SqlConnection(cs);
    }
}
