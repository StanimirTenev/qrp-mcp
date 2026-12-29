#include <openssl/evp.h>
#include <openssl/rsa.h>

EVP_PKEY_CTX *stamp_ctx(void)
{
    return EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
}

EVP_PKEY_CTX *agree_ctx(void)
{
    return EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
}

int seal(const unsigned char *sum, unsigned char *out, unsigned int *n, RSA *key)
{
    return RSA_sign(NID_sha256, sum, 32, out, n, key);
}

const EVP_MD *old_tag(void)
{
    return EVP_md5();
}
