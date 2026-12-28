/* sign_message.c - keys and signatures without the qupdate program: for a release tool of your
 * own, or to sign something that isn't a download.
 *
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 SkillDoAI
 */
#include <qupdate_sign.h>

#include <stdio.h>
#include <string.h>

int main(void)
{
    /* The first line says what it is, so that it can't be passed off as something else you sign */
    static const char message[] = "teapot settings 1\nboil=yes\n";
    static const char pass[] = "correct horse battery staple"; /* ask for it in a real program */
    static char secret[QU_KEY_FILE_MAX], pub[QU_KEY_FILE_MAX];
    static unsigned char sig[QU_SIGNATURE_MAX], keys[QU_KEYS_MAX];
    struct qu_key *key;
    size_t sig_n = 0, keys_n = 0;
    int e;

    e = qu_key_new(NULL, pass, strlen(pass), secret, pub); /* once; keep `secret` in a safe place */
    if (!e)
        e = qu_key_open(secret, strlen(secret), pass, strlen(pass), &key);
    if (!e) {
        e = qu_key_sign(key, message, strlen(message), sig, &sig_n);
        qu_key_close(key);
    }
    if (!e)
        e = qu_keys_make(pub, strlen(pub), NULL, 0, keys, &keys_n);
    if (e) {
        fprintf(stderr, "%s\n", qu_sign_error_text(e));
        return 1;
    }

    /* The other side has only message, sig and keys */
    printf("as it was: %s\n",
           qu_result_text(qu_check(message, strlen(message), sig, sig_n, keys, keys_n, NULL)));
    printf("changed:   %s\n",
           qu_result_text(qu_check("teapot settings 1\nboil=no\n", 26, sig, sig_n, keys, keys_n, NULL)));
    return 0;
}
