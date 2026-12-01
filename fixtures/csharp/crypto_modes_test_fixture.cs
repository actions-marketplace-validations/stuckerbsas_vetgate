// FIXTURE-RULES: WEAK_CRYPTO
using System;
using System.Security.Cryptography;
using System.Text;

namespace VetGate.Fixtures;

public sealed class CryptoModes
{
    private static readonly byte[] StaticIv = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    private static readonly byte[] FilledIv = new byte[16];

    public byte[] Ecb(byte[] key, byte[] data)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.ECB; // EXPECT: WEAK_CRYPTO
        return aes.CreateEncryptor().TransformFinalBlock(data, 0, data.Length);
    }

    public byte[] EcbApi(byte[] key, byte[] data)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        return aes.EncryptEcb(data, PaddingMode.PKCS7); // EXPECT: WEAK_CRYPTO
    }

    public byte[] Cbc(byte[] key, byte[] data)
    {
        using var aes = Aes.Create();
        aes.Key = key;
        aes.Mode = CipherMode.CBC;
        aes.GenerateIV();
        return aes.EncryptCbc(data, aes.IV);
    }

    public void ZeroIv(Aes aes)
    {
        aes.IV = new byte[16]; // EXPECT: WEAK_CRYPTO
    }

    public void LiteralIv(Aes aes)
    {
        aes.IV = Encoding.UTF8.GetBytes("0123456789abcdef"); // EXPECT: WEAK_CRYPTO
    }

    public void FieldIv(Aes aes)
    {
        aes.IV = StaticIv; // EXPECT: WEAK_CRYPTO
    }

    public ICryptoTransform EncryptorIv(Aes aes, byte[] key)
    {
        return aes.CreateEncryptor(key, StaticIv); // EXPECT: WEAK_CRYPTO
    }

    public void RandomIv(Aes aes)
    {
        var iv = new byte[16];
        RandomNumberGenerator.Fill(iv);
        aes.IV = iv;
    }

    public void ReadIv(Aes aes, System.IO.Stream input)
    {
        var iv = new byte[16];
        input.Read(iv, 0, iv.Length);
        aes.IV = iv;
    }

    public void ParamIv(Aes aes, byte[] iv)
    {
        aes.IV = iv;
    }

    public RSA ShortKey()
    {
        return RSA.Create(1024); // EXPECT: WEAK_CRYPTO
    }

    public RSACryptoServiceProvider ShortKey2()
    {
        return new RSACryptoServiceProvider(1024); // EXPECT: WEAK_CRYPTO
    }

    public RSA GoodKey()
    {
        return RSA.Create(3072);
    }

    public byte[] Pkcs1(RSA rsa, byte[] data)
    {
        return rsa.Encrypt(data, RSAEncryptionPadding.Pkcs1); // EXPECT: WEAK_CRYPTO
    }

    public byte[] Pkcs1Legacy(RSACryptoServiceProvider rsaProvider, byte[] data)
    {
        return rsaProvider.Encrypt(data, false); // EXPECT: WEAK_CRYPTO
    }

    public byte[] Oaep(RSA rsa, byte[] data)
    {
        return rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256);
    }

    public byte[] OaepLegacy(RSACryptoServiceProvider rsaProvider, byte[] data)
    {
        return rsaProvider.Encrypt(data, true);
    }

    public byte[] Sign(RSA rsa, byte[] hash)
    {
        return rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);  // SAFE: PKCS#1 signatures are fine
    }
}
