using Microsoft.Data.SqlClient;

namespace Data;

public class DbFactory
{
    public SqlConnection Create()
    {
        var cs = "Server=tcp:prod-sql01.corp.local,1433;Database=Orders;User Id=svc_orders;Password=Tr0ub4dor&3xK9;Encrypt=True;";
        return new SqlConnection(cs);
    }
}
