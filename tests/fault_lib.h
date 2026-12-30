/* fault_lib.h - fault.h for the library's own sources: the steps in mbedTLS, mldsa-native and the C
 * library that they rely on fail too, with "lib:" before their names. With QU_FAULT_OLD in the
 * environment getrandom never works, as with a Linux before 3.17. fault_test.py
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_FAULT_LIB_H
#define QU_FAULT_LIB_H
#include "fault.h"
#include "../src/blob.h"
#include "../src/crypto_small.h"
#include <mbedtls/base64.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/ecdsa.h>
#include <mbedtls/gcm.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/sha256.h>
#include <mbedtls/ssl.h>
#include <psa/crypto.h>
#include <stdarg.h>
/* A new key's pass phrase costs 1000 rounds, not 600000: thousands of runs open one */
static inline void fault_put(unsigned char *p, uint32_t v, int bytes)
{
    qu_i_put(p, v == 600000 ? 1000 : v, bytes);
}
#define qu_i_put fault_put
#ifdef __linux__
#include <sys/random.h>
static inline ssize_t fault_getrandom(void *p, size_t n, unsigned flags)
{
    int f;
    if (getenv("QU_FAULT_OLD")) {
        errno = ENOSYS;
        return -1;
    }
    f = fault_now("lib:getrandom", n);
    return f == 1 ? -1 : getrandom(p, f ? n / 2 : n, flags);
}
#define getrandom(...) fault_getrandom(__VA_ARGS__)
#endif

/* (It writes all the same: not every caller looks at the answer) */
__attribute__((format(printf, 3, 4))) static inline int fault_snprintf(char *s, size_t n,
                                                                       const char *fmt, ...)
{
    int r;
    va_list ap;
    va_start(ap, fmt);
    r = vsnprintf(s, n, fmt, ap);
    va_end(ap);
    return fault_now("lib:snprintf", 0) ? -1 : r;
}
#undef snprintf
#define snprintf(...) fault_snprintf(__VA_ARGS__)

#undef mbedtls_sha256
#undef mbedtls_sha256_starts
#undef mbedtls_sha256_update
#undef mbedtls_sha256_finish
#undef mbedtls_base64_encode
#undef mbedtls_base64_decode
#undef mbedtls_ecp_group_load
#undef mbedtls_ecp_mul
#undef mbedtls_ecp_check_pubkey
#undef mbedtls_ecp_point_read_binary
#undef mbedtls_ecp_point_write_binary
#undef mbedtls_mpi_read_binary
#undef mbedtls_ecdsa_write_signature
#undef mbedtls_ecdsa_read_signature
#undef mbedtls_gcm_setkey
#undef mbedtls_gcm_crypt_and_tag
#undef mbedtls_gcm_auth_decrypt
#undef mbedtls_pkcs5_pbkdf2_hmac_ext
#undef mbedtls_ctr_drbg_seed
#undef mbedtls_ssl_config_defaults
#undef mbedtls_ssl_setup
#undef mbedtls_ssl_set_hostname
#undef psa_crypto_init
/* As when there is no memory: memory.c says so to the library */
#define INNER(name, ...)                                                         \
    (fault_now("lib:" #name, 0) ? (qu_i_nomem = 1, MBEDTLS_ERR_MPI_ALLOC_FAILED) \
                                : (qu_##name)(__VA_ARGS__))
#define mbedtls_sha256(...) INNER(mbedtls_sha256, __VA_ARGS__)
#define mbedtls_sha256_starts(...) INNER(mbedtls_sha256_starts, __VA_ARGS__)
#define mbedtls_sha256_update(...) INNER(mbedtls_sha256_update, __VA_ARGS__)
#define mbedtls_sha256_finish(...) INNER(mbedtls_sha256_finish, __VA_ARGS__)
#define mbedtls_base64_encode(...) INNER(mbedtls_base64_encode, __VA_ARGS__)
#define mbedtls_base64_decode(...) INNER(mbedtls_base64_decode, __VA_ARGS__)
#define mbedtls_ecp_group_load(...) INNER(mbedtls_ecp_group_load, __VA_ARGS__)
#define mbedtls_ecp_mul(...) INNER(mbedtls_ecp_mul, __VA_ARGS__)
#define mbedtls_ecp_check_pubkey(...) INNER(mbedtls_ecp_check_pubkey, __VA_ARGS__)
#define mbedtls_ecp_point_read_binary(...) INNER(mbedtls_ecp_point_read_binary, __VA_ARGS__)
#define mbedtls_ecp_point_write_binary(...) INNER(mbedtls_ecp_point_write_binary, __VA_ARGS__)
#define mbedtls_mpi_read_binary(...) INNER(mbedtls_mpi_read_binary, __VA_ARGS__)
#define mbedtls_ecdsa_write_signature(...) INNER(mbedtls_ecdsa_write_signature, __VA_ARGS__)
#define mbedtls_ecdsa_read_signature(...) INNER(mbedtls_ecdsa_read_signature, __VA_ARGS__)
#define mbedtls_gcm_setkey(...) INNER(mbedtls_gcm_setkey, __VA_ARGS__)
#define mbedtls_gcm_crypt_and_tag(...) INNER(mbedtls_gcm_crypt_and_tag, __VA_ARGS__)
#define mbedtls_gcm_auth_decrypt(...) INNER(mbedtls_gcm_auth_decrypt, __VA_ARGS__)
#define mbedtls_pkcs5_pbkdf2_hmac_ext(...) INNER(mbedtls_pkcs5_pbkdf2_hmac_ext, __VA_ARGS__)
#define mbedtls_ctr_drbg_seed(...) INNER(mbedtls_ctr_drbg_seed, __VA_ARGS__)
#define mbedtls_ssl_config_defaults(...) INNER(mbedtls_ssl_config_defaults, __VA_ARGS__)
#define mbedtls_ssl_setup(...) INNER(mbedtls_ssl_setup, __VA_ARGS__)
#define mbedtls_ssl_set_hostname(...) INNER(mbedtls_ssl_set_hostname, __VA_ARGS__)
#define psa_crypto_init() \
    FAULT("lib:psa_crypto_init", PSA_ERROR_HARDWARE_FAILURE, (qu_psa_crypto_init)())
#define qu_mldsa_keypair_internal(...) INNER(mldsa_keypair_internal, __VA_ARGS__)
#define qu_mldsa_signature(...) INNER(mldsa_signature, __VA_ARGS__)
#define qu_mldsa_verify(...) INNER(mldsa_verify, __VA_ARGS__)
#ifdef QU_FAULT_OPENSSL
#include <openssl/evp.h>
#undef calloc
#undef EVP_PKEY_CTX_set_signature_md
#define calloc(...) FAULT("lib:calloc", NULL, (calloc)(__VA_ARGS__))
#define EVP(name, bad, ...) FAULT("lib:" #name, bad, (name)(__VA_ARGS__))
#define EVP_PKEY_CTX_new_from_name(...) EVP(EVP_PKEY_CTX_new_from_name, NULL, __VA_ARGS__)
#define EVP_PKEY_CTX_new_from_pkey(...) EVP(EVP_PKEY_CTX_new_from_pkey, NULL, __VA_ARGS__)
#define EVP_PKEY_CTX_set_signature_md(...) EVP(EVP_PKEY_CTX_set_signature_md, 0, __VA_ARGS__)
#define EVP_PKEY_fromdata_init(...) EVP(EVP_PKEY_fromdata_init, 0, __VA_ARGS__)
#define EVP_PKEY_fromdata(...) EVP(EVP_PKEY_fromdata, 0, __VA_ARGS__)
#define EVP_PKEY_verify_init(...) EVP(EVP_PKEY_verify_init, 0, __VA_ARGS__)
#define EVP_MD_CTX_new() FAULT("lib:EVP_MD_CTX_new", NULL, (EVP_MD_CTX_new)())
#define EVP_DigestVerifyInit(...) EVP(EVP_DigestVerifyInit, 0, __VA_ARGS__)
#define EVP_DigestInit_ex(...) EVP(EVP_DigestInit_ex, 0, __VA_ARGS__)
#define EVP_DigestUpdate(...) EVP(EVP_DigestUpdate, 0, __VA_ARGS__)
#define EVP_DigestFinal_ex(...) EVP(EVP_DigestFinal_ex, 0, __VA_ARGS__)
#endif
#endif
