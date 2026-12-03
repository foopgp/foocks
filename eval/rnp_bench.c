/* rnp_bench KEYRING - what librnp says of each certificate, as TSV:
 *   K fpr valid revoked expired
 *   U fpr uidx valid revoked uid
 *   S fpr uidx type issuer_keyid issuer_fpr status creation   (third-party only)
 */
#include <rnp/rnp.h>
#include <rnp/rnp_err.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static const char *status(rnp_result_t r)
{
    switch (r) {
    case RNP_SUCCESS: return "valid";
    case RNP_ERROR_KEY_NOT_FOUND: return "nokey";
    case RNP_ERROR_SIGNATURE_INVALID: return "invalid";
    case RNP_ERROR_SIGNATURE_EXPIRED: return "expired";
    case RNP_ERROR_VERIFICATION_FAILED: return "failed";
    default: return "error";
    }
}

int main(int argc, char **argv)
{
    rnp_ffi_t ffi;
    rnp_input_t in;
    if (argc != 2 || rnp_ffi_create(&ffi, "GPG", "GPG") || rnp_input_from_path(&in, argv[1]))
        return 2;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    if (rnp_import_keys(ffi, in, RNP_LOAD_SAVE_PUBLIC_KEYS | RNP_LOAD_SAVE_PERMISSIVE, NULL)) {
        fprintf(stderr, "load failed\n");
        return 1;
    }
    rnp_identifier_iterator_t it;
    rnp_identifier_iterator_create(ffi, &it, "fingerprint");
    const char *id;
    unsigned nsig = 0;
    while (!rnp_identifier_iterator_next(it, &id) && id) {
        rnp_key_handle_t key;
        bool primary = false;
        if (rnp_locate_key(ffi, "fingerprint", id, &key) || !key)
            continue;
        rnp_key_is_primary(key, &primary);
        if (!primary) {
            rnp_key_handle_destroy(key);
            continue;
        }
        bool valid = false, revoked = false, expired = false;
        rnp_key_is_valid(key, &valid);
        rnp_key_is_revoked(key, &revoked);
        rnp_key_is_expired(key, &expired);
        printf("K\t%s\t%d\t%d\t%d\n", id, valid, revoked, expired);
        char *ownid = NULL;
        rnp_key_get_keyid(key, &ownid);
        size_t nuid = 0;
        rnp_key_get_uid_count(key, &nuid);
        for (size_t u = 0; u < nuid; u++) {
            rnp_uid_handle_t uid;
            if (rnp_key_get_uid_handle_at(key, u, &uid))
                continue;
            char *text = NULL;
            bool uvalid = false, urev = false;
            rnp_key_get_uid_at(key, u, &text);
            rnp_uid_is_valid(uid, &uvalid);
            rnp_uid_is_revoked(uid, &urev);
            for (char *p = text; p && *p; p++)
                if (*p == '\t' || *p == '\n') *p = ' ';
            printf("U\t%s\t%zu\t%d\t%d\t%s\n", id, u, uvalid, urev, text ? text : "");
            rnp_buffer_destroy(text);
            size_t ns = 0;
            rnp_uid_get_signature_count(uid, &ns);
            for (size_t s = 0; s < ns; s++) {
                rnp_signature_handle_t sig;
                if (rnp_uid_get_signature_at(uid, s, &sig))
                    continue;
                char *kid = NULL, *kfp = NULL, *type = NULL;
                uint32_t created = 0;
                rnp_signature_get_keyid(sig, &kid);
                if (kid && ownid && strcmp(kid, ownid)) {
                    rnp_signature_get_key_fprint(sig, &kfp);
                    rnp_signature_get_type(sig, &type);
                    rnp_signature_get_creation(sig, &created);
                    printf("S\t%s\t%zu\t%s\t%s\t%s\t%s\t%u\n", id, u, type ? type : "-",
                           kid, kfp ? kfp : "-", status(rnp_signature_is_valid(sig, 0)), created);
                    nsig++;
                }
                rnp_buffer_destroy(kid);
                rnp_buffer_destroy(kfp);
                rnp_buffer_destroy(type);
                rnp_signature_handle_destroy(sig);
            }
            rnp_uid_handle_destroy(uid);
        }
        rnp_buffer_destroy(ownid);
        rnp_key_handle_destroy(key);
    }
    rnp_identifier_iterator_destroy(it);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    fprintf(stderr, "third-party sigs: %u, time: %.3f s\n", nsig,
            (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9);
    rnp_ffi_destroy(ffi);
    return 0;
}
