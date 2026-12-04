/* testlib.h - what the tests share: files, expected answers, block list.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef FOOCKS_TESTLIB_H
#define FOOCKS_TESTLIB_H

#include "foocks.h"

#define TL_MAX 128

/* One line of tests/keyring/expected.tsv. */
struct tl_expect {
    char label[32];
    struct fk_fpr fpr;
    char answer[2][16]; /* pgpid_only false, true */
    bool late;          /* in late.pgp */
};

/* DIR/NAME, whole; exits on error. Free with free(). */
uint8_t *tl_slurp(const char *dir, const char *name, size_t *len);

/* DIR/expected.tsv into OUT; returns how many lines. */
size_t tl_read_expected(const char *dir, struct tl_expect *out, size_t max);

/* DIR/blocklist.txt into OUT; returns how many fingerprints. */
size_t tl_read_blocklist(const char *dir, struct fk_fpr *out, size_t max);

/* The trust roots of the test keyring: R1 and R2. */
size_t tl_roots(const struct tl_expect *ex, size_t n, struct fk_fpr *out, size_t max);

/* The expected answer for a case, late.pgp submitted or not. */
const char *tl_want(const struct tl_expect *x, int pgpid_only, bool late);

#endif /* FOOCKS_TESTLIB_H */
