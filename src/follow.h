/* follow.h - following another server: its journal, and its fingerprint
 * tree when the journal cannot say everything (SPEC.md § 9.3). foocksd
 * follows its peers with it; foocks-sync, the server it is pointed at.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef FOOCKS_FOLLOW_H
#define FOOCKS_FOLLOW_H

#include "store.h"

#include <pthread.h>

/* GET URL, or POST BODY of LEN bytes as a form: the HTTP status, or -1 on
 * a network error (WHY says). OUT, if not NULL, gets the answer
 * (malloc'd, NUL-terminated; at most 64 MB). */
long fk_http(const char *url, const char *body, size_t len, char **out, size_t *outlen, char *why, size_t whylen);

struct fk_follow {
    struct fk_store *store;
    pthread_mutex_t *lock; /* held around every use of STORE; NULL: none */
    const char *source;    /* who is followed: its host name */
    const char *base;      /* where: http(s)://host[:port] */
    /* Take in DATA, certificates armored (op=get) or binary (/pks/certs):
     * how many changed here, or -1. Called with LOCK not held. */
    long (*take)(void *ctx, const char *data, size_t len);
    void *ctx;
    /* Mirror: what the source no longer serves, or never served, goes --
     * DROP is called for each, with LOCK not held. */
    bool mirror;
    void (*drop)(void *ctx, const struct fk_fpr *fpr);
    /* A 429 (too many requests) is waited out rather than given up. */
    bool patient;
    const char *who; /* in messages: the program */
};

struct fk_follow_result {
    long fetched, changed, dropped;
    bool walked;  /* the tree was compared, not the journal only */
    int64_t seq;  /* the last entry of the journal taken in */
};

/* Bring the store up to date with what the source serves: every
 * certificate whose served copy is not the one here is fetched and taken
 * in. From the last journal entry taken in when the journal goes on from
 * there; by comparing the trees otherwise (first time, a new journal, or
 * entries already deleted). False when the source has no format-1 journal
 * (not foocks, or not reachable): WHY says. */
bool fk_follow(const struct fk_follow *f, struct fk_follow_result *r, char *why, size_t whylen);

#endif /* FOOCKS_FOLLOW_H */
