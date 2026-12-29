using System.Security.Cryptography;

class Quiet
{
    // ECDsa.Create() is not called here.
    string Note => "Oversabundance is a word";

    SHA256 Digest() => SHA256.Create();
}
