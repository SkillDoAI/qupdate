/* Not mbedTLS: stands for another version of it, which takes its settings the same way */
#ifndef OWN_SHA256_H
#define OWN_SHA256_H
#ifdef MBEDTLS_CONFIG_FILE
#include MBEDTLS_CONFIG_FILE
#endif
typedef struct {
    char other[1000];
} mbedtls_sha256_context;
int mbedtls_sha256(int only_one_argument);
#endif
