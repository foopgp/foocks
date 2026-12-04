/* hkp.c - the HTTP interface of foocksd, without the network (SPEC.md § 6).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "hkp.h"
#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VERSION "0.0.1"

/* ----- responses ----- */

struct out {
    FILE *f;
    char *buf;
    size_t len;
};

static FILE *open_out(struct out *o)
{
    o->buf = NULL;
    o->len = 0;
    if (!(o->f = open_memstream(&o->buf, &o->len)))
        abort();
    return o->f;
}

static void finish(struct fk_response *rs, struct out *o, int status, const char *type)
{
    fclose(o->f);
    rs->status = status;
    rs->content_type = type;
    rs->body = o->buf;
    rs->len = o->len;
}

static void text(struct fk_response *rs, int status, const char *msg)
{
    struct out o;
    fprintf(open_out(&o), "%s\n", msg);
    finish(rs, &o, status, "text/plain; charset=utf-8");
}

void fk_response_free(struct fk_response *rs)
{
    free(rs->body);
    rs->body = NULL;
}

/* ----- arguments ----- */

static const char *arg(const struct fk_request *rq, const char *key)
{
    for (size_t i = 0; i < rq->n_args; i++)
        if (!strcmp(rq->args[i].key, key))
            return rq->args[i].value;
    return NULL;
}

/* KEYS=a,b,c into an array of names, in BUF. */
static size_t split_keys(const char *keys, char *buf, size_t buflen, const char **out, size_t max)
{
    size_t n = 0;
    if (!keys)
        return 0;
    snprintf(buf, buflen, "%s", keys);
    char *save = NULL;
    for (char *k = strtok_r(buf, ",", &save); k && n < max; k = strtok_r(NULL, ",", &save))
        out[n++] = k;
    return n;
}

static bool wanted(const char *const *keys, size_t n, const char *name)
{
    if (!n)
        return true;
    for (size_t i = 0; i < n; i++)
        if (!strcmp(keys[i], name))
            return true;
    return false;
}

/* ----- searches ----- */

static bool add_unique(struct fk_fpr *all, size_t *n, size_t max, const struct fk_fpr *f)
{
    for (size_t i = 0; i < *n; i++)
        if (all[i].len == f->len && !memcmp(all[i].b, f->b, f->len))
            return true;
    if (*n == max)
        return false;
    all[(*n)++] = *f;
    return true;
}

/* The certificates SEARCH names, added to ALL. 0x: a fingerprint or long
 * key ID (short ones refused); text: an email address, a whole uid, an
 * eid, a name (FN:), exact and case-insensitive (§ 6.1.7.2). Returns
 * false with WHY on a bad search. */
static bool resolve(struct fk_server *srv, const char *search, struct fk_fpr *all, size_t *n, size_t max,
                    const char **why)
{
    struct fk_fpr found[64];
    size_t k = 0;
    if (!strncmp(search, "0x", 2) || !strncmp(search, "0X", 2)) {
        const char *h = search + 2;
        size_t len = strlen(h);
        if (len == 8) {
            *why = "short key IDs are refused: give a fingerprint";
            return false;
        }
        if (len != 16 && len != 40 && len != 64) {
            *why = "0x must be followed by a fingerprint or a long key ID";
            return false;
        }
        uint8_t id[32];
        for (size_t i = 0; i < len; i += 2) {
            if (!isxdigit((unsigned char)h[i]) || !isxdigit((unsigned char)h[i + 1])) {
                *why = "not hexadecimal";
                return false;
            }
            char b[3] = { h[i], h[i + 1], 0 };
            id[i / 2] = (uint8_t)strtoul(b, NULL, 16);
        }
        k = fk_store_find_id(srv->store, id, len / 2, found, 64);
    } else {
        static const enum fk_ident kinds[] = { FK_IDENT_EMAIL, FK_IDENT_UID, FK_IDENT_EID, FK_IDENT_FN };
        for (size_t i = 0; i < sizeof kinds / sizeof *kinds && !k; i++)
            k = fk_store_search(srv->store, kinds[i], search, found, 64);
    }
    for (size_t i = 0; i < k; i++)
        if (!add_unique(all, n, max, &found[i])) {
            *why = "too many certificates";
            return false;
        }
    return true;
}

/* Every search= of the request, at most FK_MULTI_SEARCH. */
static int searches(struct fk_server *srv, const struct fk_request *rq, struct fk_fpr *all, size_t *n, size_t max,
                    const char **why)
{
    size_t count = 0;
    *n = 0;
    for (size_t i = 0; i < rq->n_args; i++) {
        if (strcmp(rq->args[i].key, "search"))
            continue;
        if (++count > FK_MULTI_SEARCH) {
            *why = "at most 100 searches in one request";
            return 413;
        }
        if (!resolve(srv, rq->args[i].value, all, n, max, why))
            return 400;
    }
    if (!count) {
        *why = "no search";
        return 400;
    }
    return 0;
}

/* ----- lookups ----- */

static void op_get(struct fk_server *srv, const struct fk_request *rq, struct fk_response *rs)
{
    struct fk_fpr all[FK_MULTI_SEARCH * 4];
    size_t n;
    const char *why = NULL;
    int bad = searches(srv, rq, all, &n, sizeof all / sizeof *all, &why);
    rs->multi_search = true;
    if (bad)
        return text(rs, bad, why);
    if (!n)
        return text(rs, 404, "No certificate found");
    struct out o;
    FILE *f = open_out(&o);
    for (size_t i = 0; i < n; i++) {
        uint8_t *data = NULL;
        size_t len = 0;
        if (fk_store_get(srv->store, all[i].b, all[i].len, &data, &len))
            fwrite(data, 1, len, f);
        free(data);
    }
    fclose(f);
    uint8_t *armored = NULL;
    size_t alen = 0;
    if (fsq_armor((uint8_t *)o.buf, o.len, &armored, &alen)) {
        free(o.buf);
        return text(rs, 500, "cannot armor");
    }
    free(o.buf);
    rs->status = 200;
    rs->content_type = "application/pgp-keys";
    if (!(rs->body = malloc(alen ? alen : 1)))
        abort();
    memcpy(rs->body, armored, alen);
    rs->len = alen;
    fsq_bytes_free(armored, alen);
}

static void first_cert(void *ctx, fsq_cert *c, const char *e)
{
    fsq_cert **out = ctx;
    (void)e;
    if (c && !*out)
        *out = c;
    else if (c)
        fsq_cert_free(c);
}

/* A uid in a machine-readable index: percent-encoded beyond 7-bit safe
 * characters, and for ':' and '%' (§ 7.3.1). */
static void mr_uid(FILE *f, const uint8_t *v, size_t len)
{
    for (size_t i = 0; i < len; i++)
        if (v[i] < 0x20 || v[i] > 0x7e || v[i] == ':' || v[i] == '%')
            fprintf(f, "%%%02X", v[i]);
        else
            fputc(v[i], f);
}

static void op_index(struct fk_server *srv, const struct fk_request *rq, int64_t now, struct fk_response *rs)
{
    struct fk_fpr all[FK_MULTI_SEARCH * 4];
    size_t n;
    const char *why = NULL;
    int bad = searches(srv, rq, all, &n, sizeof all / sizeof *all, &why);
    if (bad)
        return text(rs, bad, why);
    if (!n)
        return text(rs, 404, "No certificate found");
    const char *options = arg(rq, "options");
    bool mr = options && strstr(options, "mr");
    struct out o;
    FILE *f = open_out(&o);
    if (mr)
        fprintf(f, "info:1:%zu\n", n);
    for (size_t i = 0; i < n; i++) {
        uint8_t *data = NULL;
        size_t len = 0;
        fsq_cert *c = NULL;
        if (fk_store_get(srv->store, all[i].b, all[i].len, &data, &len))
            fsq_parse(data, len, first_cert, &c);
        free(data);
        const struct fsq_facts *fa = c ? fsq_cert_facts(c, srv->policy, now) : NULL;
        if (!fa) {
            fsq_cert_free(c);
            continue;
        }
        const char *flags = fa->state == FSQ_REVOKED ? "r" : fa->state == FSQ_EXPIRED ? "e" : "";
        if (mr) {
            fputs("pub:", f);
            fk_hex(f, fa->fpr, fa->fpr_len);
            fprintf(f, ":%d:%d:%lld:", fa->pk_algo, fa->bits, (long long)fa->created);
            if (fa->expires)
                fprintf(f, "%lld", (long long)fa->expires);
            fprintf(f, ":%s\n", flags);
            for (size_t u = 0; u < fa->n_uids; u++) {
                fputs("uid:", f);
                mr_uid(f, fa->uids[u].value, fa->uids[u].len);
                fprintf(f, ":::%s\n", fa->uids[u].revoked ? "r" : "");
            }
        } else {
            char when[32];
            fk_iso_time(fa->created, when);
            fprintf(f, "pub  %d/%d  %.10s  ", fa->pk_algo, fa->bits, when);
            fk_hex(f, fa->fpr, fa->fpr_len);
            fprintf(f, "%s%s\n", *flags ? "  " : "", fa->state == FSQ_REVOKED ? "[revoked]"
                                                     : fa->state == FSQ_EXPIRED ? "[expired]" : "");
            for (size_t u = 0; u < fa->n_uids; u++)
                fprintf(f, "uid  %.*s%s\n", (int)fa->uids[u].len, (const char *)fa->uids[u].value,
                        fa->uids[u].revoked ? "  [revoked]" : "");
            fputc('\n', f);
        }
        fsq_cert_free(c);
    }
    finish(rs, &o, 200, "text/plain; charset=utf-8");
}

/* ----- the server, read-only ----- */

static void stats(struct fk_server *srv, const struct fk_request *rq, int64_t now, struct fk_response *rs)
{
    struct fk_stats st;
    if (!fk_store_stats(srv->store, now, &st))
        return text(rs, 500, "statistics unavailable");
    char buf[512];
    const char *keys[32];
    size_t nk = split_keys(arg(rq, "keys"), buf, sizeof buf, keys, 32);
    struct out o;
    FILE *f = open_out(&o);
    const char *sep = "{";
#define ITEM(name) (wanted(keys, nk, name) && (fprintf(f, "%s\n  \"%s\": ", sep, name), sep = ",", 1))
    if (ITEM("software"))
        fputs("\"foocks " VERSION "\"", f);
    if (ITEM("name"))
        fk_json_string(f, srv->conf->name);
    if (ITEM("certificates"))
        fprintf(f, "%ld", st.certificates);
    if (ITEM("status")) {
        fputc('{', f);
        for (int i = 0; i < 5; i++)
            fprintf(f, "%s\"%c\": %ld", i ? ", " : "", FK_STATUSES[i], st.status[i]);
        fputc('}', f);
    }
    if (ITEM("versions")) {
        fputc('{', f);
        for (int v = 0, first = 1; v < 8; v++)
            if (st.version[v]) {
                fprintf(f, "%s\"%d\": %ld", first ? "" : ", ", v, st.version[v]);
                first = 0;
            }
        fputc('}', f);
    }
    if (ITEM("linked_by_depth")) {
        int last = 15;
        while (last > 0 && !st.depth[last])
            last--;
        fputc('[', f);
        for (int d = 0; d <= last; d++)
            fprintf(f, "%s%ld", d ? ", " : "", st.depth[d]);
        fputc(']', f);
    }
    if (ITEM("certifications"))
        fprintf(f, "%ld", st.certifications);
    if (ITEM("last_24_hours"))
        fprintf(f, "{\"events\": %ld, \"submissions\": %ld, \"deletions\": %ld}", st.events_day, st.submitted_day,
                st.deleted_day);
    if (ITEM("peers")) {
        fputc('[', f);
        for (size_t i = 0; i < srv->conf->peer.n; i++) {
            fputs(i ? ", " : "", f);
            fk_json_string(f, srv->conf->peer.v[i]);
        }
        fputc(']', f);
    }
#undef ITEM
    fputs(*sep == '{' ? "{}\n" : "\n}\n", f);
    finish(rs, &o, 200, "application/json");
}

static void conf(struct fk_server *srv, const struct fk_request *rq, struct fk_response *rs)
{
    char buf[512];
    const char *keys[64];
    size_t nk = split_keys(arg(rq, "keys"), buf, sizeof buf, keys, 64);
    const char *describe = arg(rq, "describe");
    struct out o;
    fk_conf_json(srv->conf, keys, nk, describe && strcmp(describe, "off"), open_out(&o));
    finish(rs, &o, 200, "application/json");
}

struct log_out {
    FILE *f;
    bool first;
};

static void log_entry(void *ctx, int64_t seq, int64_t t, const char *event, const struct fk_fpr *fpr,
                      const char *detail)
{
    struct log_out *lo = ctx;
    char when[32];
    fk_iso_time(t, when);
    fprintf(lo->f, "%s\n  {\"seq\": %lld, \"time\": \"%s\", \"event\": ", lo->first ? "" : ",", (long long)seq, when);
    fk_json_string(lo->f, event);
    fputs(", \"fingerprint\": ", lo->f);
    if (fpr) {
        fputc('"', lo->f);
        fk_hex(lo->f, fpr->b, fpr->len);
        fputc('"', lo->f);
    } else {
        fputs("null", lo->f);
    }
    fputs(", \"detail\": ", lo->f);
    fk_json_string(lo->f, detail);
    fputc('}', lo->f);
    lo->first = false;
}

static void log_(struct fk_server *srv, const struct fk_request *rq, int64_t now, struct fk_response *rs)
{
    int64_t from = now, to = 0;
    long limit = FK_LOG_LIMIT;
    const char *v;
    if ((v = arg(rq, "from")) && !fk_parse_date(v, true, &from))
        return text(rs, 400, "from: not a date (now, YYYY-MM-DD, YYYY-MM-DDTHH:MM:SSZ)");
    if ((v = arg(rq, "to")) && !fk_parse_date(v, false, &to))
        return text(rs, 400, "to: not a date (now, YYYY-MM-DD, YYYY-MM-DDTHH:MM:SSZ)");
    if ((v = arg(rq, "limit"))) {
        char *end;
        limit = strtol(v, &end, 10);
        if (*end || limit <= 0)
            return text(rs, 400, "limit: not a number");
        if (limit > FK_LOG_LIMIT)
            limit = FK_LOG_LIMIT;
    }
    struct out o;
    struct log_out lo = { open_out(&o), true };
    fputc('[', lo.f);
    fk_store_log(srv->store, from, to, limit, log_entry, &lo);
    fputs(lo.first ? "]\n" : "\n]\n", lo.f);
    finish(rs, &o, 200, "application/json");
}

/* ----- submission ----- */

struct add_out {
    FILE *f;
    long failed;
    long n; /* certificates read (with a fingerprint) */
};

static void add_report(void *ctx, const struct fk_fpr *fpr, enum fk_outcome o, const char *why)
{
    struct add_out *a = ctx;
    a->n += fpr != NULL;
    a->failed += o == FK_FAILED;
    if (fpr)
        fk_hex(a->f, fpr->b, fpr->len);
    else
        fputc('-', a->f);
    fprintf(a->f, " %s%s%s\n", fk_outcome_name(o), why && *why ? ": " : "", why ? why : "");
}

/* § 9.2: a submission that changed the store goes, as received, to every
 * peer not already in its peers= list, with the union of that list, our
 * peers and ourselves. */
static bool in_list(char *const *list, size_t n, const char *host)
{
    for (size_t i = 0; i < n; i++)
        if (!strcmp(list[i], host))
            return true;
    return false;
}

void fk_hkp_pass_on(struct fk_server *srv, const struct fk_request *rq, int64_t now)
{
    const struct fk_conf *c = srv->conf;
    if (!c->peer.n)
        return;
    size_t max = 2 + c->peer.n + 64, n = 0;
    char **list = calloc(max, sizeof *list), **received = calloc(max, sizeof *received);
    size_t nr = 0;
    if (!list || !received)
        abort();
    const char *got = arg(rq, "peers");
    char *copy = strdup(got ? got : ""), *save = NULL;
    for (char *h = strtok_r(copy, ",", &save); h && nr < 64; h = strtok_r(NULL, ",", &save)) {
        for (char *p = h; *p; p++)
            *p = (char)tolower((unsigned char)*p);
        if (*h && !in_list(received, nr, h))
            received[nr++] = h;
    }
    for (size_t i = 0; i < nr; i++)
        list[n++] = received[i];
    char self[256];
    snprintf(self, sizeof self, "%s", c->name);
    for (char *p = self; *p; p++)
        *p = (char)tolower((unsigned char)*p);
    if (!in_list(list, n, self))
        list[n++] = self;
    char (*hosts)[256] = calloc(c->peer.n, 256), (*bases)[300] = calloc(c->peer.n, 300);
    if (!hosts || !bases)
        abort();
    for (size_t i = 0; i < c->peer.n; i++) {
        fk_peer_parse(c->peer.v[i], hosts[i], 256, bases[i], 300);
        if (!in_list(list, n, hosts[i]))
            list[n++] = hosts[i];
    }
    char query[4096];
    size_t q = (size_t)snprintf(query, sizeof query, "peers=");
    for (size_t i = 0; i < n && q < sizeof query; i++)
        q += (size_t)snprintf(query + q, sizeof query - q, "%s%s", i ? "," : "", list[i]);
    for (size_t i = 0; i < c->peer.n; i++) {
        if (in_list(received, nr, hosts[i]) || !strcmp(hosts[i], self))
            continue;
        char url[4400];
        snprintf(url, sizeof url, "%s/pks/add?%s", bases[i], query);
        fk_store_outbox_add(srv->store, hosts[i], url, rq->body, rq->body_len, now);
    }
    free(hosts);
    free(bases);
    free(copy);
    free(list);
    free(received);
}

static void add(struct fk_server *srv, const struct fk_request *rq, int64_t now, struct fk_response *rs)
{
    /* keytext=..., form-urlencoded (§ 6.2). */
    char *form = malloc(rq->body_len + 1);
    if (!form)
        abort();
    memcpy(form, rq->body, rq->body_len);
    form[rq->body_len] = 0;
    char *keytext = NULL, *save = NULL;
    for (char *kv = strtok_r(form, "&", &save); kv; kv = strtok_r(NULL, "&", &save))
        if (!strncmp(kv, "keytext=", 8))
            keytext = kv + 8;
    if (!keytext) {
        free(form);
        return text(rs, 400, "no keytext");
    }
    size_t len = fk_url_decode(keytext);
    struct out o;
    struct add_out a = { open_out(&o), 0, 0 };
    long changed = fk_store_submit(srv->store, srv->rules, srv->policy, now, (uint8_t *)keytext, len, add_report, &a);
    free(form);
    rs->changed = changed > 0 ? changed : 0;
    if (changed > 0)
        fk_hkp_pass_on(srv, rq, now);
    int status = changed < 0 || a.failed ? 500 : a.n ? 200 : 400;
    if (!a.n)
        fputs("no certificate found in keytext\n", a.f);
    finish(rs, &o, status, "text/plain; charset=utf-8");
}

/* ----- dispatch ----- */

void fk_hkp_handle(struct fk_server *srv, const struct fk_request *rq, int64_t now, struct fk_response *rs)
{
    memset(rs, 0, sizeof *rs);
    bool get = !strcmp(rq->method, "GET") || !strcmp(rq->method, "HEAD");
    if (!strcmp(rq->path, "/pks/add")) {
        if (strcmp(rq->method, "POST"))
            return text(rs, 405, "POST only");
        return add(srv, rq, now, rs);
    }
    if (!get)
        return text(rs, 405, "GET only");
    if (!strcmp(rq->path, "/pks/lookup")) {
        const char *op = arg(rq, "op");
        if (!op)
            return text(rs, 400, "no op");
        if (!strcmp(op, "get"))
            return op_get(srv, rq, rs);
        if (!strcmp(op, "index") || !strcmp(op, "vindex"))
            return op_index(srv, rq, now, rs);
        if (!strcmp(op, "stats"))
            return stats(srv, rq, now, rs);
        return text(rs, 501, "op not implemented");
    }
    if (!strcmp(rq->path, "/pks/stats"))
        return stats(srv, rq, now, rs);
    if (!strcmp(rq->path, "/pks/conf"))
        return conf(srv, rq, rs);
    if (!strcmp(rq->path, "/pks/log"))
        return log_(srv, rq, now, rs);
    text(rs, 404, "Not found");
}
