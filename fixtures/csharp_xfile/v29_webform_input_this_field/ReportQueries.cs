using System.Data.SqlClient;

public class ReportQueries
{
    public void Find(string term)
    {
        var cmd = new SqlCommand("SELECT * FROM Reports WHERE Title = '" + term + "'", new SqlConnection()); // EXPECT: SQL_INJ
        cmd.ExecuteReader();
    }
}
