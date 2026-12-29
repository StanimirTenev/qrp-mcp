/* RSA_sign() went away with the old format. */
#include <openssl/evp.h>

static const char *note = "traversal of the list";

const EVP_MD *tag(void)
{
    return EVP_sha256();
}
