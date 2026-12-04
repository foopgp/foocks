/* backend.h - where the certificates themselves live (SPEC.md § 7).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * The index (store.c, SQLite) is always there: verdicts, states, depths,
 * and what certificates are searched by. A backend holds the certificates
 * in a form other programs read:
 *
 *   sqlite:PATH   in the index itself, PATH;
 *   certd:DIR     a shared certificate directory, draft-nwjw-openpgp-cert-d
 *                 (Sequoia's pgp.cert.d); the index is DIR/_foocks.sqlite;
 *   keybox:FILE   GnuPG's keybox file (pubring.kbx); the index is
 *                 FILE.foocks.sqlite.
 *
 * Others may write to a certd or keybox backend too (sq, gpg): what they
 * add or change is read back as a submission, what they remove is removed.
 */
#ifndef FOOCKS_BACKEND_H
#define FOOCKS_BACKEND_H

#include "foocks.h"

struct fk_backend;

/* Open LOCATION; INDEX receives the path of the index. */
struct fk_backend *fk_backend_open(const char *location, char *index, size_t indexlen,
                                   char *err, size_t errlen);
void fk_backend_close(struct fk_backend *b);

/* Does it hold the certificates apart from the index? */
bool fk_backend_separate(const struct fk_backend *b);

/* Take the backend's write lock, the one other programs honour, and read
 * what it holds; release it after fk_backend_commit() or on failure. */
bool fk_backend_lock(struct fk_backend *b, char *err, size_t errlen);
void fk_backend_unlock(struct fk_backend *b);

/* Every certificate the backend holds, with an opaque tag that changes
 * when the certificate does. Under the lock. */
typedef void (*fk_backend_cb)(void *ctx, const struct fk_fpr *fpr, const uint8_t *data, size_t len,
                              const uint8_t *tag, size_t taglen);
bool fk_backend_scan(struct fk_backend *b, fk_backend_cb cb, void *ctx);

/* The backend's copy of FPR, which another program may have changed.
 * Under the lock. Free with free(). */
bool fk_backend_get(struct fk_backend *b, const struct fk_fpr *fpr, uint8_t **data, size_t *len);

/* Write or remove one certificate (DATA: binary, one certificate). TAG
 * receives its new tag (up to 64 bytes). Under the lock; a keybox is
 * rewritten by fk_backend_commit(). A backend that cannot hold the
 * certificate as it is refuses it, false, and ERR says why (a keybox: what
 * GnuPG 2.4 cannot read); nothing is changed to make it fit. */
bool fk_backend_put(struct fk_backend *b, const struct fk_fpr *fpr, const uint8_t *data, size_t len,
                    uint8_t *tag, size_t *taglen, char *err, size_t errlen);
bool fk_backend_del(struct fk_backend *b, const struct fk_fpr *fpr);
bool fk_backend_commit(struct fk_backend *b, char *err, size_t errlen);

#endif /* FOOCKS_BACKEND_H */
