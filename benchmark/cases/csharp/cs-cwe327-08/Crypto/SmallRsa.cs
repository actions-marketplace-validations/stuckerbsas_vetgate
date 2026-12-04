using System.Security.Cryptography;
public static class Keys {
    public static RSA Make() {
        var rsa = new RSACryptoServiceProvider(1024);
        return rsa;
    }
}
