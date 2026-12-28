/** @file
 * Making keys and signing, for release tools.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 *
 * A key has one part for each kind of signature. A key file is text; a public key file too.
 * Everything here returns 0 or one of enum qu_sign_error.
 */
#ifndef QUPDATE_SIGN_H
#define QUPDATE_SIGN_H

#include "qupdate.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QU_KEY_FILE_MAX 32768 /**< text, secret or public */
#define QU_PASS_MIN 20        /**< bytes of a new key's pass phrase */
#define QU_PASS_DIFFER 6      /**< different bytes in it, at least */
#define QU_TO_SIGN_MAX QU_CONTENT_MAX /**< room for qu_to_sign */
#define QU_RAW_SIGNATURE_MAX 16384    /**< no signature by a key service is longer */

/** What can go wrong. 0 is success. */
enum qu_sign_error {
    QU_SIGN_FAILED = 1,  /**< no random numbers, out of memory, or a self-check that failed */
    QU_SIGN_FORMAT,      /**< not such a file, or damaged */
    QU_SIGN_PASS,        /**< the wrong pass phrase; or a new one that is too short or too plain:
                              QU_PASS_MIN, QU_PASS_DIFFER */
    QU_SIGN_ROOM,        /**< the buffer, or the content, is too small or too large */
    QU_SIGN_TWICE,       /**< this part of the key has signed here already */
    QU_SIGN_KIND,        /**< no such kind of signature, or the key has no part of it */
    QU_SIGN_UNFIT        /**< that signature isn't this key's over this content */
};
/** A short English phrase. */
const char *qu_sign_error_text(int error);

/** The kinds there are, by number from 0; NULL after the last. "p-256", "ml-dsa-65". */
const char *qu_kind_name(int i);

/** A new key. only: NULL for every kind, or the name of one. Both texts end in a NUL. */
int qu_key_new(const char *only, const char *pass, size_t pass_n, char secret[QU_KEY_FILE_MAX],
               char pub[QU_KEY_FILE_MAX]);

/** An opened key, in memory only. Free it with qu_key_close, which wipes it. */
struct qu_key;
/** Opens a key file with its pass phrase. *key is NULL if it can't. */
int qu_key_open(const char *secret, size_t n, const char *pass, size_t pass_n, struct qu_key **key);
/** Wipes and frees it. NULL does nothing. */
void qu_key_close(struct qu_key *key);
/** The public key file that belongs to it */
int qu_key_public(const struct qu_key *key, char pub[QU_KEY_FILE_MAX]);

/** Signs content with every part of the key. *sig_n bytes of signature are in sig already, or 0:
 * those stay as they are and the new ones come after them. */
int qu_key_sign(const struct qu_key *key, const void *content, size_t content_n,
                unsigned char sig[QU_SIGNATURE_MAX], size_t *sig_n);

/** @name A key whose secret parts are somewhere else, such as a key service
 * @{ */

/** What has to be signed there. As a digest: the SHA-256 for p-256, the 64-byte "external mu" for
 * ml-dsa-65. Otherwise the content itself. *out_n: room, then length. */
int qu_to_sign(const char *pub, size_t pub_n, const char *kind, int digest, const void *content,
               size_t content_n, unsigned char *out, size_t *out_n);
/** Puts a signature made there into sig, once it has been checked. raw is DER for p-256, the plain
 * 3309 bytes for ml-dsa-65. */
int qu_attach(const char *pub, size_t pub_n, const char *kind, const void *raw, size_t raw_n,
              const void *content, size_t content_n, unsigned char sig[QU_SIGNATURE_MAX],
              size_t *sig_n);
/** Adds a part to a public key file, or starts one if pub is empty. spki: a public key as key
 * services hand it out (SubjectPublicKeyInfo, DER, or PEM text). */
int qu_public_add(char pub[QU_KEY_FILE_MAX], const char *kind, const void *spki, size_t spki_n);
/** @} */

/** @name Trusted keys
 * @{ */

/** The trusted keys for qu_check, from one or two public key files (next may be NULL). */
int qu_keys_make(const char *use, size_t use_n, const char *next, size_t next_n,
                 unsigned char keys[QU_KEYS_MAX], size_t *keys_n);
/** As qu_check, but every part these keys have is required, whatever qu_check requires here. */
int qu_verify_all(const void *content, size_t content_n, const void *sig, size_t sig_n,
                  const void *keys, size_t keys_n, int *which);

/** @} */

#ifdef __cplusplus
}
#endif
#endif
