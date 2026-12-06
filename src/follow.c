/* follow.c - following another server (SPEC.md § 9.3).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * libcurl for HTTP. The store is touched under the lock only, the network
 * never.
 */
#include "follow.h"
#include "hkp.h"
#include "json.h"
#include "util.h"

#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define USER_AGENT "foocks/" FOOCKS_VERSION

/* ----- HTTP ----- */

struct buf {
    char *p;
    size_t len;
};

static size_t sink(char *data, size_t size, size_t n, void *ctx)
{
    struct buf *b = ctx;
    size_t add = size * n;
    if (b->len + add > (64u << 20))
        return 0; /* more than 64 MB: cut */
    if (!(b->p = realloc(b->p, b->len + add + 1)))
        abort();
    memcpy(b->p + b->len, data, add);
    b->len += add;
    b->p[b->len] = 0;
    return add;
}

long fk_http(const char *url, const char *body, size_t len, char **out, size_t *outlen, char *why, size_t whylen)
{
    CURL *c = curl_easy_init();
    if (!c) {
        snprintf(why, whylen, "curl unavailable");
        return -1;
    }
    char err[CURL_ERROR_SIZE] = "";
    struct curl_slist *h = NULL;
    struct buf b = { NULL, 0 };
    curl_easy_setopt(c, CURLOPT_URL, url);
    curl_easy_setopt(c, CURLOPT_USERAGENT, USER_AGENT);
    curl_easy_setopt(c, CURLOPT_TIMEOUT, 120L);
    curl_easy_setopt(c, CURLOPT_CONNECTTIMEOUT, 20L);
    curl_easy_setopt(c, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(c, CURLOPT_PROTOCOLS_STR, "http,https");
    curl_easy_setopt(c, CURLOPT_ERRORBUFFER, err);
    curl_easy_setopt(c, CURLOPT_WRITEFUNCTION, sink);
    curl_easy_setopt(c, CURLOPT_WRITEDATA, &b);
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
    if (out) {
        *out = b.p;
        if (outlen)
            *outlen = b.len;
    } else {
        free(b.p);
    }
    return status;
}

/* ----- following ----- */

struct fprset {
    struct fk_fpr *v;
    size_t n, size;
};

static bool fprset_has(const struct fprset *f, const struct fk_fpr *x)
{
    for (size_t i = 0; i < f->n; i++)
        if (f->v[i].len == x->len && !memcmp(f->v[i].b, x->b, x->len))
            return true;
    return false;
}

static void fprset_add(struct fprset *f, const struct fk_fpr *x)
{
    if (fprset_has(f, x))
        return;
    if (f->n == f->size && !(f->v = realloc(f->v, (f->size = f->size ? 2 * f->size : 256) * sizeof *f->v)))
        abort();
    f->v[f->n++] = *x;
}

static void fprset_del(struct fprset *f, const struct fk_fpr *x)
{
    for (size_t i = 0; i < f->n; i++)
        if (f->v[i].len == x->len && !memcmp(f->v[i].b, x->b, x->len)) {
            f->v[i] = f->v[--f->n];
            return;
        }
}

struct run {
    const struct fk_follow *f;
    struct fprset want; /* to be fetched */
    struct fprset gone; /* mirror: no longer served */
    struct fk_follow_result *res;
    char why[CURL_ERROR_SIZE + 64];
};

static void lock(const struct fk_follow *f)
{
    if (f->lock)
        pthread_mutex_lock(f->lock);
}

static void unlock(const struct fk_follow *f)
{
    if (f->lock)
        pthread_mutex_unlock(f->lock);
}

static bool unhex(const char *hex, uint8_t *out, size_t n)
{
    if (!hex || strlen(hex) != 2 * n)
        return false;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1)
            return false;
        out[i] = (uint8_t)v;
    }
    return true;
}

/* GET BASE PATH; patient, a 429 is waited out: 30 s, doubling, 15 minutes
 * at most between tries, an hour and a half in all. */
static long fetch_url(struct run *r, const char *path, char **out, size_t *len)
{
    char url[1200 + FK_MULTI_SEARCH * 75];
    snprintf(url, sizeof url, "%s%s", r->f->base, path);
    unsigned wait = 30, waited = 0;
    for (;;) {
        *out = NULL;
        long status = fk_http(url, NULL, 0, out, len, r->why, sizeof r->why);
        if (status != 429 || !r->f->patient || waited >= 5400)
            return status;
        free(*out);
        fprintf(stderr, "%s%s: Notice: %s asks to slow down: waiting %u s\n", fk_prio(FK_NOTICE),
                r->f->who ? r->f->who : "foocks", r->f->source, wait);
        sleep(wait);
        waited += wait;
        wait = wait * 2 > 900 ? 900 : wait * 2;
    }
}

/* A format-1 answer of the source at PATH (after BASE). */
static struct fk_json *get(struct run *r, const char *path)
{
    char *out = NULL;
    size_t len = 0;
    long status = fetch_url(r, path, &out, &len);
    struct fk_json *j = status == 200 && out ? fk_json_parse(out, len) : NULL;
    if (status > 0 && status != 200)
        snprintf(r->why, sizeof r->why, "%s: HTTP %ld", path, status);
    else if (status == 200 && (!j || fk_json_num(j, "format", 0) != 1))
        snprintf(r->why, sizeof r->why, "%s: not a format-1 answer", path);
    free(out);
    if (j && fk_json_num(j, "format", 0) != 1) {
        fk_json_free(j);
        j = NULL;
    }
    return j;
}

/* Take in certificates as the source answers them. */
static void take(struct run *r, const char *armored, size_t len, long count)
{
    long changed = r->f->take(r->f->ctx, armored, len);
    r->res->fetched += count;
    if (changed > 0)
        r->res->changed += changed;
}

/* FPR (hex) is fetched unless its copy here is SHA256 (hex); a null SHA256
 * says it is no longer served (mirror: to go, unless it comes back). */
static void consider(struct run *r, const char *fpr_hex, const char *sha_hex)
{
    struct fk_fpr fpr;
    uint8_t theirs[32], mine[32];
    if (!fpr_hex || !fk_fpr_parse(fpr_hex, &fpr))
        return;
    if (!sha_hex) {
        fprset_del(&r->want, &fpr);
        if (r->f->mirror)
            fprset_add(&r->gone, &fpr);
        return;
    }
    if (!unhex(sha_hex, theirs, 32))
        return;
    fprset_del(&r->gone, &fpr);
    lock(r->f);
    bool same = fk_store_served(r->f->store, &fpr, mine) && !memcmp(mine, theirs, 32);
    unlock(r->f);
    if (!same)
        fprset_add(&r->want, &fpr);
}

static void path_of(char *out, size_t len, const char *base, const char *prefix)
{
    int n = snprintf(out, len, "%s", base);
    for (size_t i = 0; prefix[i] && prefix[i + 1]; i += 2)
        n += snprintf(out + n, len - (size_t)n, "/%c%c", prefix[i], prefix[i + 1]);
}

/* Everything below PREFIX in one request, when nothing of it is here. */
static bool bulk(struct run *r, const char *prefix, long long count)
{
    char path[64], *out = NULL;
    size_t len = 0;
    path_of(path, sizeof path, "/pks/certs", prefix);
    long status = fetch_url(r, path, &out, &len);
    if (status == 200 && out)
        take(r, out, len, (long)count);
    free(out);
    return status == 200;
}

struct local_entries {
    struct fprset *set;
};

static void add_local(void *ctx, const struct fk_fpr *fpr, const uint8_t served[32])
{
    (void)served;
    fprset_add(ctx, fpr);
}

/* Mirror: what is here below PREFIX and not in THEIRS goes. */
static void extras(struct run *r, const char *prefix, const struct fprset *theirs)
{
    struct fprset here = { 0 };
    lock(r->f);
    fk_store_tree_entries(r->f->store, prefix, add_local, &here);
    unlock(r->f);
    for (size_t i = 0; i < here.n; i++)
        if (!theirs || !fprset_has(theirs, &here.v[i]))
            fprset_add(&r->gone, &here.v[i]);
    free(here.v);
}

static long long local_count(struct run *r, const char *prefix, uint8_t hash[32])
{
    long long count;
    lock(r->f);
    fk_store_tree_node(r->f->store, prefix, &count, hash);
    unlock(r->f);
    return count;
}

struct names {
    char (*v)[7];
    size_t n, size;
};

static void add_child_name(void *ctx, const char *prefix, long long count, const uint8_t hash[32])
{
    struct names *c = ctx;
    (void)count, (void)hash;
    if (c->n == c->size && !(c->v = realloc(c->v, (c->size = c->size ? 2 * c->size : 64) * sizeof *c->v)))
        abort();
    snprintf(c->v[c->n++], 7, "%s", prefix);
}

/* The node PREFIX of the source's tree, against ours. */
static bool walk(struct run *r, const char *prefix, const struct fk_json *node)
{
    struct fk_json *fetched = NULL;
    if (!node) {
        char path[64];
        path_of(path, sizeof path, "/pks/fingerprints", prefix);
        if (!(node = fetched = get(r, path)))
            return false;
    }
    const struct fk_json *entries = fk_json_get(node, "entries"), *children = fk_json_get(node, "children");
    long long count = fk_json_num(node, "count", 0);
    uint8_t mine[32];
    bool ok = true;
    if (count > 0 && count <= FK_CERTS_PAGE && local_count(r, prefix, mine) == 0 && bulk(r, prefix, count)) {
        ; /* nothing of it here: all of it at once */
    } else if (entries && entries->type == FK_JARR) {
        struct fprset theirs = { 0 };
        for (size_t i = 0; i < entries->n; i++) {
            const char *fh = fk_json_str(&entries->v[i], "fingerprint");
            consider(r, fh, fk_json_str(&entries->v[i], "sha256"));
            struct fk_fpr x;
            if (r->f->mirror && fh && fk_fpr_parse(fh, &x))
                fprset_add(&theirs, &x);
        }
        if (r->f->mirror)
            extras(r, prefix, &theirs);
        free(theirs.v);
    } else if (children && children->type == FK_JARR) {
        struct names seen = { 0 };
        for (size_t i = 0; ok && i < children->n; i++) {
            const char *p = fk_json_str(&children->v[i], "prefix");
            uint8_t theirs[32];
            if (!p || strlen(p) != strlen(prefix) + 2 || strncmp(p, prefix, strlen(prefix))
                || !unhex(fk_json_str(&children->v[i], "sha256"), theirs, 32))
                continue;
            add_child_name(&seen, p, 0, theirs);
            local_count(r, p, mine);
            if (memcmp(mine, theirs, 32))
                ok = walk(r, p, NULL);
        }
        if (ok && r->f->mirror) {
            /* Our children the source has no more. */
            struct names ours = { 0 };
            lock(r->f);
            fk_store_tree_children(r->f->store, prefix, add_child_name, &ours);
            unlock(r->f);
            for (size_t i = 0; i < ours.n; i++) {
                bool there = false;
                for (size_t k = 0; !there && k < seen.n; k++)
                    there = !strcmp(ours.v[i], seen.v[k]);
                if (!there)
                    extras(r, ours.v[i], NULL);
            }
            free(ours.v);
        }
        free(seen.v);
    }
    fk_json_free(fetched);
    return ok;
}

/* Fetch what is wanted, FK_MULTI_SEARCH at a time, and take it in. */
static void fetch(struct run *r)
{
    for (size_t i = 0; i < r->want.n; i += FK_MULTI_SEARCH) {
        char path[64 + FK_MULTI_SEARCH * 75];
        int u = snprintf(path, sizeof path, "/pks/lookup?op=get");
        size_t k;
        for (k = i; k < r->want.n && k < i + FK_MULTI_SEARCH; k++) {
            u += snprintf(path + u, sizeof path - (size_t)u, "&search=0x");
            for (size_t b = 0; b < r->want.v[k].len; b++)
                u += snprintf(path + u, sizeof path - (size_t)u, "%02X", r->want.v[k].b[b]);
        }
        char *out = NULL;
        size_t len = 0;
        if (fetch_url(r, path, &out, &len) == 200 && out)
            take(r, out, len, (long)(k - i));
        free(out);
    }
}

bool fk_follow(const struct fk_follow *f, struct fk_follow_result *res, char *why, size_t whylen)
{
    struct run r = { .f = f, .res = res };
    memset(res, 0, sizeof *res);
    char known[33];
    int64_t seq;
    lock(f);
    fk_store_followed(f->store, f->source, known, &seq);
    unlock(f);

    char path[128];
    snprintf(path, sizeof path, "/pks/log?after=%lld&limit=%d", (long long)seq, FK_LOG_LIMIT);
    struct fk_json *page = get(&r, path);
    if (!page) {
        snprintf(why, whylen, "%s", r.why);
        return false;
    }
    char journal[33];
    snprintf(journal, sizeof journal, "%s", fk_json_str(page, "journal") ? fk_json_str(page, "journal") : "");
    int64_t first = fk_json_num(page, "first_seq", 0);

    /* The journal cannot say everything: compare the trees, then follow
     * the journal from where the tree was read. */
    if (!*known || strcmp(known, journal) || (first > 0 && first > seq + 1)) {
        fk_json_free(page);
        struct fk_json *root = get(&r, "/pks/fingerprints");
        if (!root) {
            snprintf(why, whylen, "%s", r.why);
            return false;
        }
        snprintf(journal, sizeof journal, "%s", fk_json_str(root, "journal") ? fk_json_str(root, "journal") : "");
        seq = fk_json_num(root, "last_seq", 0);
        uint8_t theirs[32], mine[32];
        local_count(&r, "", mine);
        bool ok = true;
        if (!unhex(fk_json_str(root, "sha256"), theirs, 32) || memcmp(mine, theirs, 32))
            ok = walk(&r, "", root);
        fk_json_free(root);
        if (!ok) {
            snprintf(why, whylen, "%s", r.why);
            free(r.want.v);
            free(r.gone.v);
            return false;
        }
        res->walked = true;
        snprintf(path, sizeof path, "/pks/log?after=%lld&limit=%d", (long long)seq, FK_LOG_LIMIT);
        if (!(page = get(&r, path))) {
            snprintf(why, whylen, "%s", r.why);
            free(r.want.v);
            free(r.gone.v);
            return false;
        }
    }

    /* The journal, page after page. */
    for (;;) {
        const struct fk_json *entries = fk_json_get(page, "entries");
        size_t n = entries && entries->type == FK_JARR ? entries->n : 0;
        for (size_t i = 0; i < n; i++) {
            const struct fk_json *e = &entries->v[i];
            int64_t s = fk_json_num(e, "seq", 0);
            if (s > seq)
                seq = s;
            const char *fh = fk_json_str(e, "fingerprint");
            const struct fk_json *sha = fk_json_get(e, "sha256");
            if (fh && sha && sha->type == FK_JNULL && fk_json_get(e, "status")
                && fk_json_get(e, "status")->type == FK_JNULL)
                consider(&r, fh, NULL); /* no longer stored there */
            else
                consider(&r, fh, fk_json_str(e, "sha256"));
        }
        fk_json_free(page);
        if (n < FK_LOG_LIMIT)
            break;
        snprintf(path, sizeof path, "/pks/log?after=%lld&limit=%d", (long long)seq, FK_LOG_LIMIT);
        if (!(page = get(&r, path)))
            break; /* what was read is taken in; the rest next time */
    }

    fetch(&r);
    if (f->mirror && f->drop)
        for (size_t i = 0; i < r.gone.n; i++) {
            uint8_t mine[32];
            lock(f);
            bool here = fk_store_served(f->store, &r.gone.v[i], mine);
            unlock(f);
            if (here) {
                f->drop(f->ctx, &r.gone.v[i]);
                res->dropped++;
            }
        }
    res->seq = seq;
    lock(f);
    fk_store_set_followed(f->store, f->source, journal, seq, time(NULL));
    if (res->fetched || res->dropped) {
        char detail[400];
        snprintf(detail, sizeof detail, "from %s: %ld certificates fetched, %ld changed here, %ld dropped%s", f->source,
                 res->fetched, res->changed, res->dropped, res->walked ? " (trees compared)" : "");
        fk_store_journal(f->store, time(NULL), "caught-up", NULL, detail);
    }
    unlock(f);
    free(r.want.v);
    free(r.gone.v);
    return true;
}
