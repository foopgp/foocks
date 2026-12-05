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

struct run {
    const struct fk_follow *f;
    struct fk_fpr *want; /* what is to be fetched */
    size_t n, size;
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

/* A format-1 answer of the source at PATH (after BASE). */
static struct fk_json *get(struct run *r, const char *path)
{
    char url[1200];
    snprintf(url, sizeof url, "%s%s", r->f->base, path);
    char *out = NULL;
    size_t len = 0;
    long status = fk_http(url, NULL, 0, &out, &len, r->why, sizeof r->why);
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

/* FPR (hex) is fetched unless its copy here is SHA256 (hex). */
static void consider(struct run *r, const char *fpr_hex, const char *sha_hex)
{
    struct fk_fpr fpr;
    uint8_t theirs[32], mine[32];
    if (!fpr_hex || !fk_fpr_parse(fpr_hex, &fpr) || !unhex(sha_hex, theirs, 32))
        return;
    lock(r->f);
    bool same = fk_store_served(r->f->store, &fpr, mine) && !memcmp(mine, theirs, 32);
    unlock(r->f);
    if (same)
        return;
    for (size_t i = 0; i < r->n; i++)
        if (r->want[i].len == fpr.len && !memcmp(r->want[i].b, fpr.b, fpr.len))
            return;
    if (r->n == r->size && !(r->want = realloc(r->want, (r->size = r->size ? 2 * r->size : 256) * sizeof *r->want)))
        abort();
    r->want[r->n++] = fpr;
}

static void path_of(char *out, size_t len, const char *prefix)
{
    int n = snprintf(out, len, "/pks/fingerprints");
    for (size_t i = 0; prefix[i] && prefix[i + 1]; i += 2)
        n += snprintf(out + n, len - (size_t)n, "/%c%c", prefix[i], prefix[i + 1]);
}

/* The node PREFIX of the source's tree, against ours. */
static bool walk(struct run *r, const char *prefix, const struct fk_json *node)
{
    struct fk_json *fetched = NULL;
    if (!node) {
        char path[64];
        path_of(path, sizeof path, prefix);
        if (!(node = fetched = get(r, path)))
            return false;
    }
    const struct fk_json *entries = fk_json_get(node, "entries"), *children = fk_json_get(node, "children");
    bool ok = true;
    if (entries && entries->type == FK_JARR) {
        for (size_t i = 0; i < entries->n; i++)
            consider(r, fk_json_str(&entries->v[i], "fingerprint"), fk_json_str(&entries->v[i], "sha256"));
    } else if (children && children->type == FK_JARR) {
        for (size_t i = 0; ok && i < children->n; i++) {
            const char *p = fk_json_str(&children->v[i], "prefix");
            uint8_t theirs[32], mine[32];
            long long count;
            if (!p || strlen(p) != strlen(prefix) + 2 || strncmp(p, prefix, strlen(prefix))
                || !unhex(fk_json_str(&children->v[i], "sha256"), theirs, 32))
                continue;
            lock(r->f);
            fk_store_tree_node(r->f->store, p, &count, mine);
            unlock(r->f);
            if (memcmp(mine, theirs, 32))
                ok = walk(r, p, NULL);
        }
    }
    fk_json_free(fetched);
    return ok;
}

/* Fetch what is wanted, FK_MULTI_SEARCH at a time, and take it in. */
static void fetch(struct run *r, struct fk_follow_result *res)
{
    for (size_t i = 0; i < r->n; i += FK_MULTI_SEARCH) {
        char url[1200 + FK_MULTI_SEARCH * 75];
        int u = snprintf(url, sizeof url, "%s/pks/lookup?op=get", r->f->base);
        size_t k;
        for (k = i; k < r->n && k < i + FK_MULTI_SEARCH; k++) {
            u += snprintf(url + u, sizeof url - (size_t)u, "&search=0x");
            for (size_t b = 0; b < r->want[k].len; b++)
                u += snprintf(url + u, sizeof url - (size_t)u, "%02X", r->want[k].b[b]);
        }
        char *out = NULL;
        size_t len = 0;
        char why[CURL_ERROR_SIZE + 32];
        if (fk_http(url, NULL, 0, &out, &len, why, sizeof why) == 200 && out) {
            long changed = r->f->take(r->f->ctx, out, len);
            res->fetched += (long)(k - i);
            if (changed > 0)
                res->changed += changed;
        }
        free(out);
    }
}

bool fk_follow(const struct fk_follow *f, struct fk_follow_result *res, char *why, size_t whylen)
{
    struct run r = { .f = f };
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
        long long count;
        lock(f);
        fk_store_tree_node(f->store, "", &count, mine);
        unlock(f);
        bool ok = true;
        if (!unhex(fk_json_str(root, "sha256"), theirs, 32) || memcmp(mine, theirs, 32))
            ok = walk(&r, "", root);
        fk_json_free(root);
        if (!ok) {
            snprintf(why, whylen, "%s", r.why);
            free(r.want);
            return false;
        }
        res->walked = true;
        snprintf(path, sizeof path, "/pks/log?after=%lld&limit=%d", (long long)seq, FK_LOG_LIMIT);
        if (!(page = get(&r, path))) {
            snprintf(why, whylen, "%s", r.why);
            free(r.want);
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
            consider(&r, fk_json_str(e, "fingerprint"), fk_json_str(e, "sha256"));
        }
        fk_json_free(page);
        if (n < FK_LOG_LIMIT)
            break;
        snprintf(path, sizeof path, "/pks/log?after=%lld&limit=%d", (long long)seq, FK_LOG_LIMIT);
        if (!(page = get(&r, path)))
            break; /* what was read is taken in; the rest next time */
    }

    fetch(&r, res);
    res->seq = seq;
    lock(f);
    fk_store_set_followed(f->store, f->source, journal, seq, time(NULL));
    if (r.n) {
        char detail[400];
        snprintf(detail, sizeof detail, "from %s: %ld certificates fetched, %ld changed here%s", f->source,
                 res->fetched, res->changed, res->walked ? " (trees compared)" : "");
        fk_store_journal(f->store, time(NULL), "caught-up", NULL, detail);
    }
    unlock(f);
    free(r.want);
    return true;
}
