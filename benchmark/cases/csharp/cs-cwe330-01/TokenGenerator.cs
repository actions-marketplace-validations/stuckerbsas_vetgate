namespace Auth;

public class TokenGenerator
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

    public string NewApiToken()
    {
        var rnd = new Random();
        var chars = new char[32];
        for (int i = 0; i < chars.Length; i++)
            chars[i] = Alphabet[rnd.Next(Alphabet.Length)];
        return new string(chars);
    }
}
