using System.Security.Authentication;
using System.Security.Cryptography;

public static class Crypto
{
    // RSA.Create() in a comment must not match.
    public static byte[] Wrap(byte[] key)
    {
        using var rsa = RSA.Create(2048); // EXPECT: cs-rsa
        using var ecdh = ECDiffieHellman.Create(); // EXPECT: cs-ecdh
        var protocols = SslProtocols.Tls12; // EXPECT: cs-tls12-only
        return rsa.Encrypt(key, RSAEncryptionPadding.OaepSHA256); // EXPECT: cs-rsa-encryption
    }
}
