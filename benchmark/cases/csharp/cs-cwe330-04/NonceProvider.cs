namespace Security;

public class NonceProvider
{
    public string NextNonce()
    {
        var bytes = new byte[16];
        new Random().NextBytes(bytes);
        return Convert.ToBase64String(bytes);
    }
}
