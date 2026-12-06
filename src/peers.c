/* peers.c - propagation over the network (SPEC.md § 9.2).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * libcurl for the HTTP client side. The store is touched under the lock
 * only, the network never.
 */
#include "peers.h"
#include "follow.h"
#include "util.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ----- the outbox ----- */

void fk_peers_deliver(struct fk_server *srv, pthread_mutex_t *lock)
{
    for (;;) {
        struct fk_outbox o;
        pthread_mutex_lock(lock);
        bool due = fk_store_outbox_next(srv->store, time(NULL), &o);
        int64_t retry_for = srv->conf->peer_retry;
        pthread_mutex_unlock(lock);
        if (!due)
            return;
        char why[CURL_ERROR_SIZE + 32] = "";
        long status = fk_http(o.url, o.body, o.len, NULL, NULL, why, sizeof why);
        bool delivered = status >= 200 && status < 500 && status != 429;
        if (status > 0 && !(status >= 200 && status < 300))
            snprintf(why, sizeof why, "HTTP %ld", status);
        pthread_mutex_lock(lock);
        fk_store_outbox_result(srv->store, &o, delivered, why, time(NULL), retry_for);
        pthread_mutex_unlock(lock);
        free(o.body);
        if (!delivered)
            continue; /* the next due item (this one is now later) */
    }
}

/* ----- catching up ----- */

struct take_ctx {
    struct fk_server *srv;
    pthread_mutex_t *lock;
    const char *host;
};

/* The armored certificates of a lookup as a form, keytext=... */
static char *as_form(const char *armored, size_t len, size_t *out_len)
{
    char *form = malloc(8 + 3 * len + 1), *p = form;
    if (!form)
        abort();
    p += sprintf(p, "keytext=");
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)armored[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')
            *p++ = (char)c;
        else
            p += sprintf(p, "%%%02X", c);
    }
    *p = 0;
    *out_len = (size_t)(p - form);
    return form;
}

/* Taken in as a submission is, with peers= naming the peer: judged here,
 * passed on to the other peers if it changes anything, not sent back. */
static long take(void *ctx, const char *armored, size_t len)
{
    struct take_ctx *t = ctx;
    size_t flen;
    char *form = as_form(armored, len, &flen);
    struct fk_arg arg = { "peers", t->host };
    struct fk_request rq = { "POST", "/pks/add", &arg, 1, form, flen };
    struct fk_response rs;
    pthread_mutex_lock(t->lock);
    fk_hkp_handle(t->srv, &rq, time(NULL), &rs);
    pthread_mutex_unlock(t->lock);
    long changed = rs.changed;
    fk_response_free(&rs);
    free(form);
    return changed;
}

static void catch_up_one(struct fk_server *srv, pthread_mutex_t *lock, const char *host, const char *base)
{
    struct take_ctx t = { srv, lock, host };
    struct fk_follow f = { .store = srv->store, .lock = lock, .source = host, .base = base, .take = take, .ctx = &t,
                           .who = "foocksd" };
    struct fk_follow_result r;
    char why[512];
    if (!fk_follow(&f, &r, why, sizeof why))
        fprintf(stderr, "%sfoocksd: Notice: %s not followed: %s\n", fk_prio(FK_NOTICE), host, why);
}

void fk_peers_catch_up(struct fk_server *srv, pthread_mutex_t *lock)
{
    pthread_mutex_lock(lock);
    size_t n = srv->conf->peer.n;
    char (*hosts)[256] = calloc(n ? n : 1, 256), (*bases)[300] = calloc(n ? n : 1, 300);
    if (!hosts || !bases)
        abort();
    for (size_t i = 0; i < n; i++)
        fk_peer_parse(srv->conf->peer.v[i], hosts[i], 256, bases[i], 300);
    pthread_mutex_unlock(lock);
    for (size_t i = 0; i < n; i++)
        catch_up_one(srv, lock, hosts[i], bases[i]);
    free(hosts);
    free(bases);
}
