using System.Security.Cryptography;
public static class Wrap {
    public static byte[] Seal(byte[] k) {
        using var rsa = RSA.Create(3072);
        return rsa.Encrypt(k, RSAEncryptionPadding.OaepSHA256);
    }
}
