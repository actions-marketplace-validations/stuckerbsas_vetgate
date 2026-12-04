// FIXTURE-RULES: SQL_INJ
using System.Data.SQLite;
using System.Web.UI.WebControls;

public class SearchPage : System.Web.UI.Page
{
    protected TextBox searchBox;
    private string connectionString;

    public void Search(NHibernate.ISession session)
    {
        session.CreateSQLQuery(searchBox.Text); // EXPECT: SQL_INJ
        var cmd = new SQLiteCommand("SELECT * FROM item WHERE name = '" + searchBox.Text + "'"); // EXPECT: SQL_INJ
        var safe = new SQLiteCommand("SELECT * FROM item WHERE name = @name");
        safe.Parameters.AddWithValue("@name", searchBox.Text);
    }

    public void Legacy(System.Data.Entity.DbContext context)
    {
        context.Database.ExecuteSqlCommand("DELETE FROM item WHERE name = '" + searchBox.Text + "'"); // EXPECT: SQL_INJ
        context.Database.SqlQuery<string>($"SELECT name FROM item WHERE id = {searchBox.Text}"); // EXPECT: SQL_INJ
        context.Database.ExecuteSqlCommand($"DELETE FROM item WHERE name = '{searchBox.Text}'"); // EXPECT: SQL_INJ
    }
}
