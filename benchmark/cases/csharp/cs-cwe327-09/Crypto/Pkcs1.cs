using System.Security.Cryptography;
public static class Wrap {
    public static byte[] Seal(RSA rsa, byte[] k) {
        return rsa.Encrypt(k, RSAEncryptionPadding.Pkcs1);
    }
}
