// FIXTURE-RULES: HARDCODED_SECRET
using System.Data.SqlClient;
using System.Net;
using System.Security.Cryptography;

public class LiteralCreds
{
    public bool Check(string password, string input)
    {
        using var aes = Aes.Create();
        aes.Key = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }; // EXPECT: HARDCODED_SECRET
        var conn = new SqlConnection("Server=db;User Id=app;Password=S3cr3t!x;"); // EXPECT: HARDCODED_SECRET
        var cred = new NetworkCredential("svc", "Pa55word!"); // EXPECT: HARDCODED_SECRET
        var ok = new SqlConnection("Server=db;Integrated Security=true;");
        var fromCfg = new NetworkCredential("svc", input);
        if (string.IsNullOrEmpty(password)) return false;
        return password == "letmein"; // EXPECT: HARDCODED_SECRET
    }

    public void Provision()
    {
        System.Web.Security.Membership.CreateUser("svc-user", "Pa55word!x"); // EXPECT: HARDCODED_SECRET
    }
}

[TestClass]
public class LiteralCredsTest
{
    [TestMethod]
    public void SeedsATestUser()
    {
        // test setup data, not a credential
        System.Web.Security.Membership.CreateUser("myusername", "mypassword");
    }
}
