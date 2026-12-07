// FIXTURE-RULES: XSS_RAW_HTML, LDAP_INJ, XPATH_INJ
using System.Data.SqlClient;
using System.DirectoryServices;
using System.Web;
using System.Xml;

namespace VetGate.Fixtures;

// Second-order flows: a value read back from the database is written unencoded / spliced into a query.
// Reported as low (the data was stored earlier, the caller may trust it), reflected request data stays high.
public class StoredDataHandler : IHttpHandler
{
    public void ProcessRequest(HttpContext context)
    {
        using (var connection = new SqlConnection(""))
        {
            connection.Open();
            var command = new SqlCommand("SELECT name, age FROM customers", connection);
            SqlDataReader reader = command.ExecuteReader();
            while (reader.Read())
            {
                context.Response.Write("Customer " + reader.GetString(0)); // EXPECT: XSS_RAW_HTML
                context.Response.Write("Customer " + HttpUtility.HtmlEncode(reader.GetString(0)));
                context.Response.Write("Age " + reader.GetInt32(1));

                string name = reader.GetString(0);
                var searcher = new DirectorySearcher("(cn=" + name + ")"); // EXPECT: LDAP_INJ
                var escaped = new DirectorySearcher("(cn=" + EscapeLdap(name) + ")"); // EXPECT: LDAP_INJ (low: escape helper body not visible)

                XmlNode node = null;
                node.SelectNodes("//users/user[name='" + name + "']"); // EXPECT: XPATH_INJ
                node.SelectNodes("//users/user[name='fixed']");
            }
            reader.Close();
        }
    }

    // reflected request data keeps its severity (the high / low split is checked by the severity of the finding)
    public void Reflected(HttpContext context)
    {
        context.Response.Write(context.Request.QueryString["q"]); // EXPECT: XSS_RAW_HTML
    }

    private static string EscapeLdap(string value) => value;

    public bool IsReusable => true;
}
