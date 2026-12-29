#include "mbedtls/md.h"
#include <wolfssl/wolfcrypt/aes.h>
#include <sodium.h>
int f(int type) {
  mbedtls_sha256(d, n, out, 0); /*~ SHA-256 */
  mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), k, kl, d, n, out); /*~ HMAC;digest=SHA-256 */
  info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512); /*~ SHA-512 */
  mbedtls_aes_setkey_enc(&aes, k, 128); /*~ AES;bits=128 */
  mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, k, 256); /*~ AES;mode=gcm;bits=256 */
  mbedtls_chachapoly_encrypt_and_tag(&c, n, iv, a, al, in, out, tag); /*~ ChaCha20-Poly1305 */
  mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA384), s, sl, k, kl, i, il, o, ol); /*~ HKDF;digest=SHA-384 */
  mbedtls_ctr_drbg_random(&drbg, out, 16); /*~ CSPRNG */
  alg = PSA_ALG_SHA_256; /*~ SHA-256 */
  wc_InitSha256(&sha); /*~ SHA-256 */
  wc_Sha3_256Hash(d, n, out); /*~ SHA3-256 */
  wc_AesGcmSetKey(&aes, k, 32); /*~ AES;mode=gcm */
  wc_AesSetKey(&aes, k, 16, iv, AES_ENCRYPTION); /*~ AES */
  wc_HmacSetKey(&hmac, WC_SHA256, k, kl); /*~ HMAC;digest=SHA-256 */
  wc_PBKDF2(out, p, pl, s, sl, 9, 32, WC_SHA512); /*~ PBKDF2;digest=SHA-512 */
  wc_ChaCha20Poly1305_Encrypt(k, iv, a, al, in, n, out, tag); /*~ ChaCha20-Poly1305 */
  wc_RNG_GenerateBlock(&rng, out, 16); /*~ CSPRNG */
  crypto_generichash(h, sizeof h, d, n, NULL, 0); /*~ BLAKE2b */
  crypto_secretbox_easy(c, m, n, nonce, k); /*~ XSalsa20-Poly1305 */
  crypto_aead_xchacha20poly1305_ietf_encrypt(c, &cl, m, ml, a, al, NULL, n, k); /*~ ChaCha20-Poly1305 */
  crypto_aead_aes256gcm_encrypt(c, &cl, m, ml, a, al, NULL, n, k); /*~ AES;mode=gcm;bits=256 */
  crypto_pwhash_str(s, p, pl, 3, 1 << 26); /*~ Argon2;role=password storage */
  crypto_auth(t, m, ml, k); /*~ HMAC;digest=SHA-512 */
  randombytes_buf(k, 32); /*~ CSPRNG */
  switch (type) { case MBEDTLS_MD_SHA1: break; }
  if (type == MBEDTLS_MD_SHA1) return 0;
  unsigned char buf[crypto_secretbox_KEYBYTES];
  return 1;
}
