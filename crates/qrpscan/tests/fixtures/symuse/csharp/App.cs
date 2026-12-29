using System;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;
using Microsoft.AspNetCore.Identity;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using BC = BCrypt.Net.BCrypt;

/* SHA256.Create() in a comment */
class App {
    private readonly SHA256 _sha;
    void F(HashAlgorithmName name, SHA1 old) {
        using var a = SHA256.Create(); //~ SHA-256
        var b = MD5.HashData(x); //~ MD5
        var c = new SHA512Managed(); //~ SHA-512
        var d = new HMACSHA256(key); //~ HMAC;digest=SHA-256
        var e = HMACSHA1.HashData(key, x); //~ HMAC;digest=SHA1
        using (Aes f = Aes.Create()) { } //~ AES
        var g = new AesGcm(key, 16); //~ AES;mode=gcm
        var h = new ChaCha20Poly1305(key); //~ ChaCha20-Poly1305
        var i = new Rfc2898DeriveBytes(p, s, 9, HashAlgorithmName.SHA256); //~ PBKDF2;digest=SHA-256
        var j = Rfc2898DeriveBytes.Pbkdf2(p, s, 9, HashAlgorithmName.SHA512, 32); //~ PBKDF2;digest=SHA-512
        var k = HKDF.DeriveKey(HashAlgorithmName.SHA384, x, 32); //~ HKDF;digest=SHA-384
        var l = KeyDerivation.Pbkdf2(p, s, KeyDerivationPrf.HMACSHA256, 9, 32); //~ PBKDF2;digest=SHA-256
        var m = new PasswordHasher<User>(); //~ PBKDF2;role=password storage
        var n = BC.HashPassword(p); //~ bcrypt;role=password storage
        var o = rsa.SignData(x, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); //~ SHA-256;role=signature
        var q = new Sha3Digest(256); //~ SHA-3
        var r = new GcmBlockCipher(new AesEngine()); //~ AES;mode=gcm
        var s = HashAlgorithm.Create("SHA384"); //~ SHA-384
        var t = IncrementalHash.CreateHash(name); //~ hash
        var u = RandomNumberGenerator.GetBytes(16); //~ CSPRNG
        var v = TripleDES.Create(); //~ 3DES
        var w = new RC2CryptoServiceProvider(); //~ RC2
        var y = $"{Convert.ToHexString(SHA1.HashData(x))}"; //~ SHA1
        Console.WriteLine("SHA256.Create() failed");
        var cr = new CertificateRequest("CN=a", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1); //~ SHA-256;role=signature
        if (name == HashAlgorithmName.SHA256) { }
        var z = (SHA256)a;
        var type = typeof(MD5);
    }
}
