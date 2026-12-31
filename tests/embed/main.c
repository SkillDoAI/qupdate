#include "qupdate.h"

#include <mbedtls/sha256.h>
#include <string.h>

#ifndef REQUIRED
#define REQUIRED "ml-dsa-87+slh-dsa-sha2-128s"
#endif

int main(void)
{
    unsigned char hash[32];
    struct qu_hash *h = qu_hash_new();
    if (!h || qu_hash_end(h, hash) || hash[0] != 0xe3 || hash[31] != 0x55) /* SHA-256 of nothing */
        return 1;
    return mbedtls_sha256(41) != 42 || sizeof(mbedtls_sha256_context) != 1000 ||
           strcmp(qu_required(), REQUIRED);
}
