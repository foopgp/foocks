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
#include "util.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define USER_AGENT "foocks/" FOOCKS_VERSION

struct buf {
    char *p;
    size_t len;
};

static size_t sink(char *data, size_t size, size_t n, void *ctx)
{
    struct buf *b = ctx;
    size_t add = size * n;
    if (b->len + add > (64u << 20))
        return 0; /* a peer answering more than 64 MB: cut */
    if (!(b->p = realloc(b->p, b->len + add + 1)))
        abort();
    memcpy(b->p + b->len, data, add);
    b->len += add;
    b->p[b->len] = 0;
    return add;
}

/* GET or POST URL; the status, or -1 with WHY on a network error. */
static long http(const char *url, const char *body, size_t len, struct buf *out, char *why, size_t whylen)
{
    CURL *c = curl_easy_init();
    if (!c) {
        snprintf(why, whylen, "curl unavailable");
        return -1;
    }
    char err[CURL_ERROR_SIZE] = "";
    struct curl_slist *h = NULL;
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_USERAGENT, USER_AGENT);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 120L);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 20L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(c, CURLOPT_ERRORBUFFER, err);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, sink);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, out);
    if (body) {
        h = curl_slist_append(h, "Content-Type: application/x-www-form-urlencoded");
        curl_easy_setopt(c, CURLOPT_HTTPHEADER, h);
        curl_easy_setopt(c, CURLOPT_POSTFIELDS, body);
        curl_easy_setopt(c, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)len);
    }
    long status = -1;
    CURLcode rc = curl_easy_perform(c);
    if (rc == CURLE_OK)
        curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &status);
    else
        snprintf(why, whylen, "%s", *err ? err : curl_easy_strerror(rc));
    curl_slist_free_all(h);
    curl_easy_cleanup(c);
    return status;
}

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
        struct buf answer = { NULL, 0 };
        char why[CURL_ERROR_SIZE + 32] = "";
        long status = http(o.url, o.body, o.len, &answer, why, sizeof why);
        free(answer.p);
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

struct fprs {
    char (*v)[65];
    size_t n, size;
};

static void fprs_add(struct fprs *f, const char *hex)
{
    for (size_t i = 0; i < f->n; i++)
        if (!strcmp(f->v[i], hex))
            return;
    if (f->n == f->size) {
        f->size = f->size ? 2 * f->size : 256;
        if (!(f->v = realloc(f->v, f->size * sizeof *f->v)))
            abort();
    }
    snprintf(f->v[f->n++], 65, "%s", hex);
}

/* The value of "KEY": "..." in LINE, into OUT. */
static bool field(const char *line, const char *key, char *out, size_t len)
{
    char pat[64];
    snprintf(pat, sizeof pat, "\"%s\": \"", key);
    const char *p = strstr(line, pat);
    if (!p)
        return false;
    p += strlen(pat);
    const char *q = strchr(p, '"');
    if (!q || (size_t)(q - p) >= len)
        return false;
    snprintf(out, len, "%.*s", (int)(q - p), p);
    return true;
}

/* One page of PEER's journal, newest first: the certificates new or
 * updated, the newest and oldest times seen. Returns the number of
 * entries, or -1. */
static long read_log(const char *base, int64_t from, int64_t to, struct fprs *f, int64_t *newest, int64_t *oldest)
{
    char url[600], a[32], b[32], why[CURL_ERROR_SIZE + 32];
    fk_iso_time(from, a);
    fk_iso_time(to, b);
    snprintf(url, sizeof url, "%s/pks/log?from=%s&to=%s&limit=%d", base, a, b, FK_LOG_LIMIT);
    struct buf out = { NULL, 0 };
    long status = http(url, NULL, 0, &out, why, sizeof why);
    if (status != 200 || !out.p) {
        free(out.p);
        return -1;
    }
    long n = 0;
    char *save = NULL;
    for (char *line = strtok_r(out.p, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        char t[40], event[40], fpr[80];
        int64_t when;
        if (!field(line, "time", t, sizeof t) || !fk_parse_date(t, false, &when))
            continue;
        n++;
        if (when > *newest)
            *newest = when;
        if (!*oldest || when < *oldest)
            *oldest = when;
        if (field(line, "event", event, sizeof event) && (!strcmp(event, "new") || !strcmp(event, "updated"))
            && field(line, "fingerprint", fpr, sizeof fpr) && (strlen(fpr) == 40 || strlen(fpr) == 64))
            fprs_add(f, fpr);
    }
    free(out.p);
    return n;
}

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

static void catch_up_one(struct fk_server *srv, pthread_mutex_t *lock, const char *host, const char *base)
{
    pthread_mutex_lock(lock);
    int64_t since = fk_store_caught_up(srv->store, host);
    pthread_mutex_unlock(lock);

    struct fprs f = { NULL, 0, 0 };
    int64_t from = time(NULL), newest = since, previous = -1;
    for (;;) {
        int64_t oldest = 0;
        long n = read_log(base, from, since, &f, &newest, &oldest);
        if (n < 0) {
            free(f.v);
            return; /* no /pks/log there: not foocks, or not reachable now */
        }
        if (n < FK_LOG_LIMIT || oldest == previous)
            break;
        previous = from = oldest; /* the next page, older */
    }

    long fetched = 0, changed = 0;
    for (size_t i = 0; i < f.n; i += FK_MULTI_SEARCH) {
        char url[600 + FK_MULTI_SEARCH * 75], why[CURL_ERROR_SIZE + 32];
        size_t u = (size_t)snprintf(url, sizeof url, "%s/pks/lookup?op=get", base);
        for (size_t k = i; k < f.n && k < i + FK_MULTI_SEARCH; k++)
            u += (size_t)snprintf(url + u, sizeof url - u, "&search=0x%s", f.v[k]);
        struct buf out = { NULL, 0 };
        if (http(url, NULL, 0, &out, why, sizeof why) == 200 && out.p) {
            size_t flen;
            char *form = as_form(out.p, out.len, &flen);
            char peers[300];
            snprintf(peers, sizeof peers, "%s", host); /* it has them: not sent back */
            struct fk_arg arg = { "peers", peers };
            struct fk_request rq = { "POST", "/pks/add", &arg, 1, form, flen };
            struct fk_response rs;
            pthread_mutex_lock(lock);
            fk_hkp_handle(srv, &rq, time(NULL), &rs); /* judged here, passed on if it changes anything */
            pthread_mutex_unlock(lock);
            fetched += (long)(f.n - i < FK_MULTI_SEARCH ? f.n - i : FK_MULTI_SEARCH);
            changed += rs.changed;
            fk_response_free(&rs);
            free(form);
        }
        free(out.p);
    }
    pthread_mutex_lock(lock);
    fk_store_set_caught_up(srv->store, host, newest);
    if (f.n) {
        char detail[400];
        snprintf(detail, sizeof detail, "from %s: %ld certificates fetched, %ld changed here", host, fetched,
                 changed);
        fk_store_journal(srv->store, time(NULL), "caught up", NULL, detail);
    }
    pthread_mutex_unlock(lock);
    free(f.v);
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
