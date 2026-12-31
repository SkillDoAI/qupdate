/* qu_mbedtls_config.h - only what is used of mbedTLS: checking; QU_WITH_SIGN: making keys and
 * signing; QU_WITH_FETCH: a TLS client.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#ifndef QU_MBEDTLS_CONFIG_H
#define QU_MBEDTLS_CONFIG_H

#if defined MBEDTLS_USER_CONFIG_FILE || defined MBEDTLS_PSA_CRYPTO_USER_CONFIG_FILE
#error "An mbedTLS setting of the project around it would change the mbedTLS in here"
#endif

#include "qu_mbedtls_names.h" /* cmake/names.cmake writes it */
#ifdef QU_FETCH_OWN_CRT_PARSE /* two files only, without certificate checks: see fetch.c */
#undef mbedtls_x509_crt_parse_der
#define mbedtls_x509_crt_parse_der qu_fetch_crt
#endif

#define MBEDTLS_SHA256_C
/* What the processor can do itself; the library asks it first. (On a Mac all of them can.) */
#if defined __GNUC__ && defined __aarch64__ && defined __ARM_NEON && \
    (defined __linux__ || defined __APPLE__)
#ifdef __APPLE__
#define MBEDTLS_SHA256_USE_ARMV8_A_CRYPTO_ONLY
#else
#define MBEDTLS_SHA256_USE_ARMV8_A_CRYPTO_IF_PRESENT
#endif
#define MBEDTLS_HAVE_ASM
#if defined QU_WITH_SIGN || defined QU_WITH_FETCH
#define MBEDTLS_AESCE_C
#endif
#elif defined __GNUC__ && defined __x86_64__
#define MBEDTLS_HAVE_ASM
#if defined QU_WITH_SIGN || defined QU_WITH_FETCH
#define MBEDTLS_AESNI_C
#endif
#endif

#define MBEDTLS_PLATFORM_C
#define MBEDTLS_PLATFORM_MEMORY
#include "crypto_small.h"
#define MBEDTLS_PLATFORM_CALLOC_MACRO qu_i_calloc
#define MBEDTLS_PLATFORM_FREE_MACRO qu_i_free

#ifdef QU_WITH_SIGN
#define MBEDTLS_MD_C
#define MBEDTLS_ASN1_PARSE_C /* (pkcs5.c) */
#define MBEDTLS_PKCS5_C
#define MBEDTLS_OID_C /* (pkcs5.c names it) */
#define MBEDTLS_CIPHER_C
#define MBEDTLS_AES_C
#define MBEDTLS_GCM_C
#define MBEDTLS_BASE64_C
#endif

#ifdef QU_WITH_FETCH
/* TLS 1.2 and 1.3; ECDHE; AES-GCM and ChaCha20-Poly1305 only */
#define MBEDTLS_SSL_TLS_C
#define MBEDTLS_SSL_CLI_C
#define MBEDTLS_SSL_PROTO_TLS1_2
#define MBEDTLS_SSL_PROTO_TLS1_3
#define MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL_ENABLED
#define MBEDTLS_SSL_TLS1_3_COMPATIBILITY_MODE
#define MBEDTLS_SSL_KEEP_PEER_CERTIFICATE
#define MBEDTLS_SSL_SERVER_NAME_INDICATION
#define MBEDTLS_KEY_EXCHANGE_ECDHE_RSA_ENABLED
#define MBEDTLS_KEY_EXCHANGE_ECDHE_ECDSA_ENABLED
#define MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#define MBEDTLS_SSL_IN_CONTENT_LEN 16384
#define MBEDTLS_SSL_OUT_CONTENT_LEN 4096
#define MBEDTLS_PSA_CRYPTO_C
#define MBEDTLS_USE_PSA_CRYPTO
#define MBEDTLS_PSA_KEY_STORE_DYNAMIC
#ifndef QU_WITH_SIGN
#define MBEDTLS_CIPHER_C
#define MBEDTLS_AES_C
#define MBEDTLS_GCM_C
#define MBEDTLS_MD_C
#endif
#define MBEDTLS_CHACHA20_C
#define MBEDTLS_POLY1305_C
#define MBEDTLS_CHACHAPOLY_C
#define MBEDTLS_SHA1_C
#define MBEDTLS_SHA224_C
#define MBEDTLS_SHA384_C
#define MBEDTLS_SHA512_C
#define MBEDTLS_HKDF_C
#define MBEDTLS_RSA_C
#define MBEDTLS_PKCS1_V15
#define MBEDTLS_PKCS1_V21
#define MBEDTLS_BIGNUM_C
#define MBEDTLS_ECP_C
#define MBEDTLS_ECP_NIST_OPTIM
#define MBEDTLS_ECDSA_C
#define MBEDTLS_ASN1_WRITE_C
#ifndef QU_WITH_SIGN
#define MBEDTLS_ASN1_PARSE_C
#endif
#define MBEDTLS_ECDH_C
#define MBEDTLS_ECP_DP_SECP384R1_ENABLED
#define MBEDTLS_ECP_DP_SECP256R1_ENABLED /* what most servers have */
#define MBEDTLS_ECP_DP_SECP521R1_ENABLED
#define MBEDTLS_ECP_DP_CURVE25519_ENABLED
#ifndef QU_WITH_SIGN
#define MBEDTLS_OID_C
#endif
#define MBEDTLS_PK_C
#define MBEDTLS_PK_PARSE_C
#define MBEDTLS_X509_USE_C
#define MBEDTLS_X509_CRT_PARSE_C
#define MBEDTLS_X509_RSASSA_PSS_SUPPORT
#define MBEDTLS_ENTROPY_C
#define MBEDTLS_CTR_DRBG_C
#ifndef QU_FETCH_NO_CERTIFICATE_CHECK
/* the trusted roots, and whether a certificate has expired */
#define MBEDTLS_FS_IO
#define MBEDTLS_PEM_PARSE_C
#ifndef QU_WITH_SIGN
#define MBEDTLS_BASE64_C
#endif
#define MBEDTLS_HAVE_TIME
#define MBEDTLS_HAVE_TIME_DATE
#endif
#endif

#endif
