using System.Security.Cryptography;

class Seal
{
    ECDsa Stamp() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    byte[] Sign(RSA key, byte[] body) => key.SignData(body, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);

    ECDiffieHellman Agree() => ECDiffieHellman.Create();

    MD5 Old() => MD5.Create();
}
