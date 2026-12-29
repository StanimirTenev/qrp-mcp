#include <openssl/evp.h>
#define MD EVP_sha256()
/* EVP_sha256() in a comment */
unsigned char *SHA256(const unsigned char *d, size_t n, unsigned char *md);
static const struct { const char *name; int id; } names[] = { { "SHA1", CALG_SHA1 }, };
static int f(void) {
  SHA256_CTX c;
  EVP_DigestInit_ex(ctx, EVP_sha256(), NULL); /*~ SHA-256 */
  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv); /*~ AES;mode=gcm;bits=256 */
  EVP_DigestSignInit(ctx, NULL, EVP_sha384(), NULL, pkey); /*~ SHA-384;role=signature */
  md = EVP_get_digestbyname("sha512"); /*~ SHA-512 */
  md = EVP_get_digestbyname(name); /*~ hash */
  cipher = EVP_CIPHER_fetch(NULL, "AES-128-CTR", NULL); /*~ AES;mode=ctr;bits=128 */
  mac = EVP_MAC_fetch(NULL, "CMAC", NULL); /*~ CMAC */
  kdf = EVP_KDF_fetch(NULL, "HKDF", NULL); /*~ HKDF */
  HMAC(EVP_sha1(), k, kl, d, dl, out, &ol); /*~ HMAC;digest=SHA1 */
  PKCS5_PBKDF2_HMAC(p, pl, s, sl, 9, EVP_sha256(), 32, out); /*~ PBKDF2;digest=SHA-256 */
  EVP_PBE_scrypt(p, pl, s, sl, 1, 8, 1, 0, out, 32); /*~ scrypt */
  SHA1_Init(&c); /*~ SHA1 */
  unsigned char *h = SHA512(d, n, out); /*~ SHA-512 */
  AES_set_encrypt_key(k, 256, &key); /*~ AES;bits=256 */
  DES_ede3_cbc_encrypt(in, out, n, &a, &b, &c, &iv, DES_ENCRYPT);
  RC4_set_key(&key, 16, data); /*~ RC4 */
  RAND_bytes(buf, 16); /*~ CSPRNG */
  if (PKCS5_PBKDF2_HMAC(p, (int)strlen(p), s, sl, 9, md, 32, out) != 1) return 0; /*~ PBKDF2 */
  if (HMAC(EVP_sha256(), k, kl, d, dl, out, &ol) == NULL) return 0; /*~ HMAC;digest=SHA-256 */
  if (1 != RAND_priv_bytes(buf, 16)) return 0; /*~ CSPRNG */
  if (argon2id_verify(encoded, p, pl) == ARGON2_OK) return 1; /*~ Argon2 */
  if (EVP_sha256( ) != md) return 1;
  size = EVP_MD_size(EVP_sha256());
  if (md == EVP_sha256()) return 1;
  EVP_MD_CTX_free(ctx);
  EVP_DigestUpdate(ctx, d, n);
  printf("EVP_sha256() failed");
#ifdef EVP_sha512
#endif
  return 0;
}
