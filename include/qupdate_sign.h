/** @file
 * Making keys and signing, for release tools.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 *
 * A key has one part for each kind of signature. A key file is text; a public key file too.
 * Everything here returns 0 or one of enum qu_sign_error.
 *
 * Not for several threads at once, not even with a key each: the first call fills in tables that
 * all of them use. Take turns with a lock. (Checking, qupdate.h, needs none.)
 */
#ifndef QUPDATE_SIGN_H
#define QUPDATE_SIGN_H

#include "qupdate.h"

#ifdef __cplusplus
extern "C" {
#endif

#define QU_KEY_FILE_MAX 32768                 /**< text, secret or public */
#define QU_PASS_MIN 20                        /**< bytes of a new key's pass phrase */
#define QU_PASS_DIFFER 6                      /**< different bytes in it, at least */
#define QU_TO_SIGN_MAX QU_CONTENT_MAX         /**< room for qu_to_sign */
#define QU_RAW_SIGNATURE_MAX QU_SIGNATURE_MAX /**< no signature by a key service is longer */

/** What can go wrong. 0 is success. A later version may have more of them. */
enum qu_sign_error {
    QU_SIGN_FAILED = 1, /**< no random numbers, or out of memory */
    QU_SIGN_FORMAT,     /**< not such a file, or damaged */
    QU_SIGN_PASS,       /**< the wrong pass phrase, or a damaged file: nobody can tell which; or a
                             new one that is too short or too plain:
                             QU_PASS_MIN, QU_PASS_DIFFER */
    QU_SIGN_ROOM,       /**< the buffer, or the content, is too small or too large */
    QU_SIGN_TWICE,      /**< this part of the key has signed here already, or is there already */
    QU_SIGN_KIND,       /**< no such kind of signature, or the key has no part of it */
    QU_SIGN_UNFIT /**< that signature isn't this key's over this content (also one just made: it is
                     checked) */
};
/** A short English phrase. */
const char *qu_sign_error_text(int error);

/** The kinds there are, by number from 0; NULL after the last. "ml-dsa-87", "slh-dsa-sha2-128s". */
const char *qu_kind_name(int i);

/** A new key. only: NULL for the usual kinds (today every one), or the names of those it is to
 * have: "slh-dsa-sha2-128s", or "ml-dsa-87+slh-dsa-sha2-128s". Both texts end in a NUL. */
QU_MUST_CHECK int qu_key_new(const char *only, const char *pass, size_t pass_n,
                             char secret[QU_KEY_FILE_MAX], char pub[QU_KEY_FILE_MAX]);

/** An opened key, in memory only. Free it with qu_key_close, which wipes it. */
struct qu_key;
/** Opens a key file with its pass phrase. *key is NULL if it can't. */
QU_MUST_CHECK int qu_key_open(const char *secret, size_t n, const char *pass, size_t pass_n,
                              struct qu_key **key);
/** Wipes and frees it. NULL does nothing. */
void qu_key_close(struct qu_key *key);
/** The public key file that belongs to it */
QU_MUST_CHECK int qu_key_public(const struct qu_key *key, char pub[QU_KEY_FILE_MAX]);

/** Signs content with every part of the key. *sig_n bytes of signature are in sig already, or 0:
 * those stay as they are and the new ones come after them. */
QU_MUST_CHECK int qu_key_sign(const struct qu_key *key, const void *content, size_t content_n,
                              unsigned char sig[QU_SIGNATURE_MAX], size_t *sig_n);

/** @name A key whose secret parts are somewhere else, such as a key service
 * @{ */

/** What has to be signed there. As a digest: the 64-byte "external mu" for ml-dsa-87; slh-dsa has
 * none (QU_SIGN_KIND). Otherwise the content itself. *out_n: room, then length. */
QU_MUST_CHECK int qu_to_sign(const char *pub, size_t pub_n, const char *kind, int digest,
                             const void *content, size_t content_n, unsigned char *out,
                             size_t *out_n);
/** Puts a signature made there into sig, once it has been checked. raw: the plain 4627
 * bytes of ml-dsa-87 or 7856 of slh-dsa-sha2-128s. What *sig_n says is in sig already stays, as in
 * qu_key_sign. */
QU_MUST_CHECK int qu_attach(const char *pub, size_t pub_n, const char *kind, const void *raw,
                            size_t raw_n, const void *content, size_t content_n,
                            unsigned char sig[QU_SIGNATURE_MAX], size_t *sig_n);
/** Adds a part to a public key file, or starts one if pub is empty. spki: a public key as key
 * services hand it out (SubjectPublicKeyInfo, DER, or PEM text). */
QU_MUST_CHECK int qu_public_add(char pub[QU_KEY_FILE_MAX], const char *kind, const void *spki,
                                size_t spki_n);
/** @} */

/** @name Trusted keys
 * @{ */

/** The trusted keys for qu_check, from one or two public key files (next may be NULL). *keys_n is 0
 * if it fails. */
QU_MUST_CHECK int qu_keys_make(const char *use, size_t use_n, const char *next, size_t next_n,
                               unsigned char keys[QU_KEYS_MAX], size_t *keys_n);
/** As qu_check, but every part that a key has is required, whatever qu_check requires here. One of
 * two keys is enough for QU_GOOD. But if either key has a part of a kind that this version doesn't
 * know, it is QU_CANNOT_CHECK, also if the other key's parts are all good: "every part" can't be
 * said then. When a next key brings a new kind, update what calls this first. If some of your
 * programs trust only the one and some only the other, ask for each key alone. */
QU_MUST_CHECK int qu_verify_all(const void *content, size_t content_n, const void *sig,
                                size_t sig_n, const void *keys, size_t keys_n, int *which);

/** @} */

#ifdef __cplusplus
}
#endif
#endif
