using System.Text;

namespace Accounts;

public static class PasswordReset
{
    private static readonly Random _random = new Random();

    public static string CreateResetToken()
    {
        var sb = new StringBuilder();
        for (int i = 0; i < 24; i++) sb.Append((char)_random.Next('a', 'z'));
        return sb.ToString();
    }
}
