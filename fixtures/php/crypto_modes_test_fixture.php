<?php
// FIXTURE-RULES: WEAK_CRYPTO

class Crypto
{
    const IV = '1234567890123456';

    public function ecb($data, $key)
    {
        return openssl_encrypt($data, 'aes-128-ecb', $key); // EXPECT: WEAK_CRYPTO
    }

    public function mcryptEcb($data, $key)
    {
        return mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_ECB); // EXPECT: WEAK_CRYPTO
    }

    public function literalIv($data, $key)
    {
        return openssl_encrypt($data, 'aes-256-cbc', $key, 0, '1234567890123456'); // EXPECT: WEAK_CRYPTO
    }

    public function variableIv($data, $key)
    {
        $iv = str_repeat("\0", 16);
        return openssl_encrypt($data, 'aes-256-cbc', $key, 0, $iv); // EXPECT: WEAK_CRYPTO
    }

    public function constantIv($data, $key)
    {
        return openssl_decrypt($data, 'aes-256-cbc', $key, 0, self::IV); // EXPECT: WEAK_CRYPTO
    }

    public function noIv($data, $key)
    {
        return openssl_encrypt($data, 'aes-256-cbc', $key); // EXPECT: WEAK_CRYPTO
    }

    public function randomIv($data, $key)
    {
        $iv = random_bytes(openssl_cipher_iv_length('aes-256-cbc'));
        return $iv . openssl_encrypt($data, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv);
    }

    public function ivFromInput($data, $key, $iv)
    {
        return openssl_decrypt($data, 'aes-256-cbc', $key, 0, $iv);
    }

    public function gcmShortTag($data, $key, $iv)
    {
        return openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag, '', 4); // EXPECT: WEAK_CRYPTO
    }

    public function gcm($data, $key, $iv)
    {
        return openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag, '', 16);
    }

    public function shortKey()
    {
        return openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]); // EXPECT: WEAK_CRYPTO
    }

    public function goodKey()
    {
        return openssl_pkey_new(['private_key_bits' => 4096, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    }

    public function pkcs1($data, $pub)
    {
        openssl_public_encrypt($data, $out, $pub, OPENSSL_PKCS1_PADDING); // EXPECT: WEAK_CRYPTO
        return $out;
    }

    public function implicitPkcs1($data, $pub)
    {
        openssl_public_encrypt($data, $out, $pub); // EXPECT: WEAK_CRYPTO
        return $out;
    }

    public function oaep($data, $pub)
    {
        openssl_public_encrypt($data, $out, $pub, OPENSSL_PKCS1_OAEP_PADDING);
        return $out;
    }

    public function signing($data, $priv)
    {
        openssl_private_encrypt($data, $out, $priv);
        return $out;
    }
}
