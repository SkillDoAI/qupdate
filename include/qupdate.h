/** @file
 * Is this content signed by a key I trust?
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 *
 * The caller hands over the content, a signature and its trusted keys. Which kinds of signature
 * there are, and which are required, is settled inside the library when it is built: a program
 * that uses it doesn't change when they do. (Unless it asks for certain ones with
 * qu_required.) docs/FORMAT.md has every byte.
 *
 * All functions may be called from several threads at once.
 *
 * Mind what is good: 0 (QU_GOOD) from qu_check, qu_release_check and qu_release_check_data, 1 from
 * the two that answer a question, qu_rotation_ok and qu_release_matches.
 */
#ifndef QUPDATE_H
#define QUPDATE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

/** The compiler warns if the answer isn't looked at (GCC, Clang). */
#ifdef QU_MUST_CHECK /* (qupdate_fetch.h has it too) */
#elif defined __GNUC__ || defined __clang__
#define QU_MUST_CHECK __attribute__((warn_unused_result))
#else
#define QU_MUST_CHECK
#endif

/** @name This header's version: three numbers, and all else follows. The release job sets them, so
 * in a clone of main they are old. What changes with which number: docs/COMPATIBILITY.md
 * @{ */
#define QU_VERSION_MAJOR 0 /**< may break something */
#define QU_VERSION_MINOR 3 /**< adds something; before 1.0.0 it may break something too */
#define QU_VERSION_PATCH 0 /**< mends something */
/** @cond */
#define QU_I_TEXT(a, b, c) #a "." #b "." #c
#define QU_I_VERSION(a, b, c) QU_I_TEXT(a, b, c)
/** @endcond */
/** The same as text, such as "1.2.3". */
#define QU_VERSION QU_I_VERSION(QU_VERSION_MAJOR, QU_VERSION_MINOR, QU_VERSION_PATCH)
/** For the preprocessor: \#if QU_VERSION_NUMBER >= 1002000 is 1.2.0 or later. */
#define QU_VERSION_NUMBER (QU_VERSION_MAJOR * 1000000 + QU_VERSION_MINOR * 1000 + QU_VERSION_PATCH)
/** The version of the library that was linked. If it isn't QU_VERSION, the header is of another
 * one. */
const char *qu_version(void);
/** @} */

#define QU_CONTENT_MAX 65536   /**< the longest content that can be signed; sign a list of hashes */
#define QU_SIGNATURE_MAX 65536 /**< no signature is or will be longer: room to reserve */
#define QU_KEYS_MAX 16384      /**< the same for trusted keys */
#define QU_KEY_ID_BYTES 32     /**< a key id: SHA-256 of the whole key */

/** The answers. Only QU_GOOD is good; a later version may have more of the others. */
enum qu_result {
    QU_GOOD = 0,      /**< signed by a trusted key, with every kind that is required */
    QU_BAD,           /**< damaged, or a trusted key's signature that doesn't fit the content */
    QU_UNKNOWN_KEY,   /**< signed, but by no key that is trusted here */
    QU_CANNOT_CHECK,  /**< a required kind of signature is missing, the trusted keys can't be used,
                         or out of memory (which OpenSSL sometimes calls bad): not good, and no proof
                         of tampering */
    QU_OTHER_RELEASE, /**< for a release: well signed, but for something else */
    QU_CANNOT_READ,   /**< qu_release_open: a file isn't there, or can't be read */
    QU_TOO_LARGE      /**< qu_release_open: larger than you allow */
};

/** A short English phrase. */
const char *qu_result_text(int result);

/** What qu_check requires, as the library was built: "ml-dsa-87+slh-dsa-sha2-128s",
 * "ml-dsa-87" or "slh-dsa-sha2-128s". The first part of a larger project that adds the library
 * settles it for all of them, so a program that relies on one of these should compare. */
const char *qu_required(void);

/** Checks sig over content. Every required kind of signature must be there, good, and by the same
 * one of the trusted keys. Kinds this library doesn't know are passed over. sig may be followed by
 * zero bytes. *which (may be NULL): 0 for the key in use, 1 for the next one or both, -1 if not
 * good. */
QU_MUST_CHECK int qu_check(const void *content, size_t content_n, const void *sig, size_t sig_n,
                           const void *keys, size_t keys_n, int *which);

/** The ids of the trusted keys, all zero for a second one that isn't there. Returns how many keys
 * there are, 1 or 2; -1 if keys is malformed, or the last one lacks a required kind: nothing could
 * replace such a list. In the second case the ids are there all the same. */
QU_MUST_CHECK int qu_keys_ids(const void *keys, size_t keys_n,
                              unsigned char ids[2][QU_KEY_ID_BYTES]);

/** May something signed by trusted key which name these keys as the ones to trust from now on? The
 * same two always. New ones only by the next key, which moves up and brings one of its own (or none
 * for now); or, if there is no next key yet, by the only one, which stays and adds it. 1 yes, 0 no.
 */
QU_MUST_CHECK int qu_rotation_ok(const unsigned char trusted[2][QU_KEY_ID_BYTES], int which,
                                 const unsigned char named[2][QU_KEY_ID_BYTES]);

/** @name A release file: a few lines that describe a download, and their signature
 * @{ */

#define QU_FIELD_MAX 128         /**< the longest product, version or platform */
#define QU_RELEASE_TEXT_MAX 1024 /**< the longest set of lines */
#define QU_RELEASE_MAX     \
    (QU_RELEASE_TEXT_MAX + \
     QU_SIGNATURE_MAX) /**< the longest release file, any zeros behind it included */

/** One release of a program for one platform. Set all of it to zero, then what you need: a later
 * version may add fields at the end, and zero will mean "as before". */
struct qu_release {
    const char *product;      /**< any text: 1 to QU_FIELD_MAX bytes, no control characters */
    const char *version;      /**< any text */
    const char *platform;     /**< any text */
    uint64_t size;            /**< of the download */
    unsigned char sha256[32]; /**< of the download */
};

/** The simple way, for files: is this download the one that was signed? r says what you asked for
 * (product, version, platform). If the answer is QU_GOOD, *opened is the download, open for reading
 * at its beginning: install from it, then fclose it. Don't open the name again, which may be
 * another file by then. Otherwise *opened is NULL.
 *
 * max_bytes is your own limit, whatever a signature says; INT64_MAX at most. The file is read piece
 * by piece and may be larger than the memory. Keep it in a folder that only your program can write
 * to. */
QU_MUST_CHECK int qu_release_open(const char *file, const char *sig_file, const void *keys,
                                  size_t keys_n, uint64_t max_bytes, struct qu_release *r,
                                  FILE **opened);

/** Writes the lines that are signed. Their length, or -1 if a field can't be used or cap is too
 * small; QU_RELEASE_TEXT_MAX is always enough. */
QU_MUST_CHECK int qu_release_text(const struct qu_release *r, char *out, size_t cap);

/** Checks a release file. r says what was asked for (product, version, platform); when the answer
 * is QU_GOOD, size and sha256 are filled in, and the download has to match them. Otherwise both are
 * set to zero, whatever r held before. */
QU_MUST_CHECK int qu_release_check(const void *file, size_t file_n, const void *keys, size_t keys_n,
                                   struct qu_release *r, int *which);

/** 1 if these n bytes are the download r describes, 0 if not or if it can't be found out. */
QU_MUST_CHECK int qu_release_matches(const struct qu_release *r, const void *data, size_t n);

/** Both steps in one, for a download that is in memory: qu_release_check, and only if that is good,
 * do these n bytes match? QU_BAD if they don't, QU_CANNOT_CHECK if it can't be found out. Where the
 * size has to be known before the download, the two steps stay apart. */
QU_MUST_CHECK int qu_release_check_data(const void *file, size_t file_n, const void *keys,
                                        size_t keys_n, struct qu_release *r, const void *data,
                                        size_t n, int *which);

/** A hash of data that comes piece by piece, to compare with qu_release::sha256. Count the bytes
 * too: there may not be more than qu_release::size. */
struct qu_hash;
/** Starts a hash. NULL: out of memory; the other two take that, and qu_hash_end says -1. */
QU_MUST_CHECK struct qu_hash *qu_hash_new(void);
/** Adds a piece. */
void qu_hash_add(struct qu_hash *h, const void *data, size_t n);
/** Ends it and frees h. 0, or -1 if it failed. */
QU_MUST_CHECK int qu_hash_end(struct qu_hash *h, unsigned char sha256[32]);

/** @} */

#ifdef __cplusplus
}
#endif
#endif
