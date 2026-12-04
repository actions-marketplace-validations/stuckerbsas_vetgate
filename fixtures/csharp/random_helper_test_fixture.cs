// FIXTURE-RULES: INSECURE_RANDOM
using System;
using System.Security.Cryptography;
using System.Text;

public class Accounts
{
    public void Reset()
    {
        string password = MakeString(12); // EXPECT: INSECURE_RANDOM
        string label = MakeString(4);
        var resetToken = MakeString(32); // EXPECT: INSECURE_RANDOM
        string sessionKey = SecureString(32);
        string fileSuffix = MakeString(6);
    }

    private static string MakeString(int n)
    {
        var r = new Random();
        var sb = new StringBuilder();
        for (int i = 0; i < n; i++) sb.Append((char)r.Next('a', 'z'));
        return sb.ToString();
    }

    private static string SecureString(int n)
    {
        return Convert.ToHexString(RandomNumberGenerator.GetBytes(n));
    }
}
