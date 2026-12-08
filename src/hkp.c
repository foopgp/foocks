/* hkp.c - the HTTP interface of foocksd, without the network (SPEC.md § 6).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "hkp.h"
#include "template.h"
#include "util.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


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
 * key ID (short ones refused), and nothing else; text: fk_store_find_text()
 * (SPEC § 6). Returns 0, or the HTTP status with WHY: 400 for a bad search,
 * 413 for one that matches too many certificates. */
static int resolve(struct fk_server *srv, const char *search, struct fk_fpr *all, size_t *n, size_t max,
                   const char **why)
{
    struct fk_fpr found[64];
    size_t k = 0;
    if (!strncmp(search, "0x", 2) || !strncmp(search, "0X", 2)) {
        const char *h = search + 2;
        size_t len = strlen(h);
        if (len == 8) {
            *why = "short key IDs are refused: give a fingerprint";
            return 400;
        }
        if (len != 16 && len != 40 && len != 64) {
            *why = "0x must be followed by a fingerprint or a long key ID";
            return 400;
        }
        uint8_t id[32];
        for (size_t i = 0; i < len; i += 2) {
            if (!isxdigit((unsigned char)h[i]) || !isxdigit((unsigned char)h[i + 1])) {
                *why = "not hexadecimal";
                return 400;
            }
            char b[3] = { h[i], h[i + 1], 0 };
            id[i / 2] = (uint8_t)strtoul(b, NULL, 16);
        }
        k = fk_store_find_id(srv->store, id, len / 2, found, 64);
    } else {
        bool over = false;
        k = fk_store_find_text(srv->store, search, found, 64, &over);
        if (over) {
            *why = "more than 64 certificates match: search for more of it";
            return 413;
        }
    }
    for (size_t i = 0; i < k; i++)
        if (!add_unique(all, n, max, &found[i])) {
            *why = "too many certificates";
            return 413;
        }
    return 0;
}

/* Every search= of the request, at most FK_MULTI_SEARCH. */
static int searches(struct fk_server *srv, const struct fk_request *rq, struct fk_fpr *all, size_t *n, size_t max,
                    const char **why)
{
    size_t count = 0;
    bool text_search = false;
    *n = 0;
    for (size_t i = 0; i < rq->n_args; i++)
        if (!strcmp(rq->args[i].key, "search")) {
            count++;
            text_search |= strncmp(rq->args[i].value, "0x", 2) && strncmp(rq->args[i].value, "0X", 2);
        }
    if (!count) {
        *why = "no search";
        return 400;
    }
    if (count > FK_MULTI_SEARCH) {
        *why = "at most 100 searches in one request";
        return 413;
    }
    /* A text search may match thousands of certificates: alone only. */
    if (count > 1 && text_search) {
        *why = "several searches: each must be a 0x fingerprint or long key ID";
        return 400;
    }
    for (size_t i = 0; i < rq->n_args; i++) {
        int bad = strcmp(rq->args[i].key, "search") ? 0 : resolve(srv, rq->args[i].value, all, n, max, why);
        if (bad)
            return bad;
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
        if (fk_store_get(srv->store, all[i].b, all[i].len, &data, &len)) {
            fwrite(data, 1, len, f);
            int64_t t = fk_store_updated(srv->store, all[i].b, all[i].len);
            if (t > rs->last_modified)
                rs->last_modified = t;
        }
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

/* ----- the HTML answer (directive templates) ----- */

static char *hex_dup(const uint8_t *b, size_t n)
{
    char *s = malloc(2 * n + 1);
    if (!s)
        abort();
    for (size_t i = 0; i < n; i++)
        sprintf(s + 2 * i, "%02X", b[i]);
    return s;
}

/* A key ID, 16 hex digits: the end of a v4 fingerprint, the start of a v6
 * one, or itself. */
static char *keyid_dup(const uint8_t *b, size_t n)
{
    return hex_dup(n == 20 ? b + 12 : b, 8);
}

static struct tmpl_value *date_value(int64_t t)
{
    char when[32];
    fk_iso_time(t, when);
    return tmpl_string_n(when, 10);
}

/* The algorithm as people name it now: ed25519, rsa4096, nistp256... */
static struct tmpl_value *algo_value(int algo, int bits)
{
    char a[32];
    switch (algo) {
    case 1: case 2: case 3: snprintf(a, sizeof a, "rsa%d", bits); break;
    case 17: snprintf(a, sizeof a, "dsa%d", bits); break;
    case 18: case 19: snprintf(a, sizeof a, "%s%d", algo == 18 ? "ecdh" : "nistp", bits); break;
    case 22: case 27: snprintf(a, sizeof a, "ed25519"); break;
    case 28: snprintf(a, sizeof a, "ed448"); break;
    default: snprintf(a, sizeof a, "algo%d", algo); break;
    }
    return tmpl_string(a);
}

/* Groups of four hex digits; a v4 fingerprint split in two halves, as gpg
 * shows it. */
static struct tmpl_value *fpr_grouped(const uint8_t *b, size_t n)
{
    char out[64 * 2], *p = out;
    for (size_t i = 0; i < n; i += 2) {
        if (i)
            *p++ = ' ';
        if (n == 20 && i == 10)
            *p++ = ' ';
        p += sprintf(p, "%02X%02X", b[i], b[i + 1]);
    }
    return tmpl_string_n(out, (size_t)(p - out));
}

/* One half of the fingerprint, in groups of four: a line each on a phone. */
static struct tmpl_value *fpr_half(const uint8_t *b, size_t n, int which)
{
    size_t half = n / 2 & ~(size_t)1;
    return which ? fpr_grouped(b + half, n - half) : fpr_grouped(b, half);
}

static void put_sig(struct fk_server *srv, struct tmpl_value *list, const struct fsq_certification *c)
{
    struct tmpl_value *sig = tmpl_map();
    bool rev = c->type == FSQ_CERTIFICATION_REVOCATION;
    tmpl_map_set(sig, "kind", tmpl_string(rev ? "rev" : "sig"));
    tmpl_map_set(sig, "kind_is_rev", tmpl_bool(rev));
    tmpl_map_set(sig, "is_self", tmpl_bool(false));
    tmpl_map_set(sig, "keyid_hex16", tmpl_string_take(keyid_dup(c->issuer, c->issuer_len)));
    tmpl_map_set(sig, "search_hex", tmpl_string_take(hex_dup(c->issuer, c->issuer_len)));
    tmpl_map_set(sig, "has_date", tmpl_bool(c->created > 0));
    tmpl_map_set(sig, "date_str_iso", date_value(c->created));
    char name[1024];
    bool known = fk_store_signer(srv->store, c->issuer, c->issuer_len, name, sizeof name);
    tmpl_map_set(sig, "signer_uid_known", tmpl_bool(known));
    tmpl_map_set(sig, "signer_uid", tmpl_string(known ? name : ""));
    tmpl_list_append(list, sig);
}

/* The self-signatures of each uid, listed before its certifications. */
struct selfs {
    struct tmpl_value **lists; /* per uid of the facts */
    size_t n;
    const char *keyid;
};

static void put_self(void *ctx, size_t uid, int revocation, int64_t created)
{
    struct selfs *sf = ctx;
    if (uid >= sf->n)
        return;
    struct tmpl_value *sig = tmpl_map();
    tmpl_map_set(sig, "kind", tmpl_string(revocation ? "rev" : "self"));
    tmpl_map_set(sig, "kind_is_rev", tmpl_bool(revocation));
    tmpl_map_set(sig, "is_self", tmpl_bool(true));
    tmpl_map_set(sig, "keyid_hex16", tmpl_string(sf->keyid));
    tmpl_map_set(sig, "search_hex", tmpl_string(sf->keyid));
    tmpl_map_set(sig, "has_date", tmpl_bool(created > 0));
    tmpl_map_set(sig, "date_str_iso", date_value(created));
    tmpl_list_append(sf->lists[uid], sig);
}

struct uats {
    struct tmpl_value *list; /* other_uids */
    bool verbose;
    long shown;
};

static void put_uat(void *ctx, size_t index, int revoked, const uint8_t *jpeg, size_t len)
{
    struct uats *u = ctx;
    (void)len;
    if (!jpeg || (revoked && !u->verbose))
        return;
    struct tmpl_value *e = tmpl_map();
    tmpl_map_set(e, "is_uat", tmpl_bool(true));
    tmpl_map_set(e, "revoked", tmpl_bool(revoked));
    tmpl_map_set(e, "uat_index", tmpl_int((long long)index));
    tmpl_list_append(u->list, e);
    u->shown++;
}

/* What key_index.html is given for one certificate. */
static struct tmpl_value *key_value(struct fk_server *srv, fsq_cert *c, const struct fsq_facts *fa, bool verbose,
                                    int64_t now)
{
    struct tmpl_value *k = tmpl_map();
    tmpl_map_set(k, "fingerprint_hex_full", tmpl_string_take(hex_dup(fa->fpr, fa->fpr_len)));
    tmpl_map_set(k, "keyid_hex16", tmpl_string_take(keyid_dup(fa->fpr, fa->fpr_len)));
    tmpl_map_set(k, "fingerprint_formatted_trimmed", fpr_grouped(fa->fpr, fa->fpr_len));
    tmpl_map_set(k, "fingerprint_head", fpr_half(fa->fpr, fa->fpr_len, 0));
    tmpl_map_set(k, "fingerprint_tail", fpr_half(fa->fpr, fa->fpr_len, 1));
    tmpl_map_set(k, "algo_modern", algo_value(fa->pk_algo, fa->bits));
    tmpl_map_set(k, "date_str_iso", date_value(fa->created));
    tmpl_map_set(k, "has_expiry", tmpl_bool(fa->expires > 0));
    tmpl_map_set(k, "is_expired", tmpl_bool(fa->expires > 0 && fa->expires <= now));
    tmpl_map_set(k, "expires_str_iso", date_value(fa->expires));
    tmpl_map_set(k, "revoked", tmpl_bool(fa->state == FSQ_REVOKED));
    tmpl_map_set(k, "has_revoked_date", tmpl_bool(fa->revoked_at > 0));
    tmpl_map_set(k, "revoked_str_iso", date_value(fa->revoked_at));
    /* L, U, E, R or B of CLUERB (SPEC § 2), as the store judges it. */
    struct fk_fpr f = { (uint8_t)fa->fpr_len, { 0 } };
    memcpy(f.b, fa->fpr, fa->fpr_len);
    struct fk_status st;
    char letter[2] = { fk_store_status(srv->store, &f, &st) && st.found ? st.status : 'U', 0 };
    tmpl_map_set(k, "status", tmpl_string(letter));
    tmpl_map_set(k, "status_word", tmpl_string(letter[0] == 'L'   ? "linked"
                                               : letter[0] == 'U' ? "unlinked"
                                               : letter[0] == 'E' ? "expired"
                                               : letter[0] == 'R' ? "revoked"
                                                                  : "broken"));
    tmpl_map_set(k, "has_depth", tmpl_bool(letter[0] == 'L'));
    tmpl_map_set(k, "depth", tmpl_int(st.depth));

    /* The first user ID shown takes the head of the card; the others, and
     * the photos, follow. */
    struct tmpl_value *others = tmpl_list();
    bool have_primary = false;
    char *keyid = keyid_dup(fa->fpr, fa->fpr_len);
    struct selfs sf = { calloc(fa->n_uids ? fa->n_uids : 1, sizeof *sf.lists), fa->n_uids, keyid };
    if (!sf.lists)
        abort();
    for (size_t u = 0; u < fa->n_uids; u++)
        sf.lists[u] = tmpl_list();
    fsq_cert_self_sigs(c, put_self, &sf);
    for (size_t u = 0; u < fa->n_uids; u++) {
        struct tmpl_value *sigs = sf.lists[u];
        if (fa->uids[u].revoked && !verbose) {
            tmpl_free(sigs);
            continue;
        }
        long n = 0;
        for (size_t x = 0; x < fa->n_certifications; x++)
            if (fa->certifications[x].uid == u) {
                put_sig(srv, sigs, &fa->certifications[x]);
                n++;
            }
        struct tmpl_value *text = tmpl_string_n((const char *)fa->uids[u].value, fa->uids[u].len);
        if (!have_primary && !fa->uids[u].revoked) {
            have_primary = true;
            tmpl_map_set(k, "primary_uid", text);
            tmpl_map_set(k, "primary_sigs", sigs);
            tmpl_map_set(k, "primary_sig_count", tmpl_int(n));
            continue;
        }
        struct tmpl_value *e = tmpl_map();
        tmpl_map_set(e, "is_uat", tmpl_bool(false));
        tmpl_map_set(e, "revoked", tmpl_bool(fa->uids[u].revoked));
        tmpl_map_set(e, "text", text);
        tmpl_map_set(e, "sigs", sigs);
        tmpl_map_set(e, "sig_count", tmpl_int(n));
        tmpl_list_append(others, e);
    }
    free(sf.lists);
    free(keyid);
    struct uats ua = { others, verbose, 0 };
    fsq_cert_attributes(c, srv->policy, now, put_uat, &ua);
    tmpl_map_set(k, "has_photo", tmpl_bool(ua.shown > 0));
    tmpl_map_set(k, "has_primary_uid", tmpl_bool(have_primary));
    tmpl_map_set(k, "other_uids", others);
    return k;
}

static int put_out(int ch, void *ctx)
{
    return fputc(ch, ctx) == EOF;
}

/* op=index and op=vindex for a browser: key_index.html, whole page. */
static void html_index(struct fk_server *srv, const struct fk_fpr *all, size_t n, bool verbose, int64_t now,
                       struct fk_response *rs)
{
    struct tmpl_value *root = tmpl_map(), *keys = tmpl_list(), *opts = tmpl_map();
    for (size_t i = 0; i < n; i++) {
        uint8_t *data = NULL;
        size_t len = 0;
        fsq_cert *c = NULL;
        if (fk_store_get(srv->store, all[i].b, all[i].len, &data, &len))
            fsq_parse(data, len, first_cert, &c);
        free(data);
        const struct fsq_facts *fa = c ? fsq_cert_facts(c, srv->policy, now) : NULL;
        if (fa)
            tmpl_list_append(keys, key_value(srv, c, fa, verbose, now));
        fsq_cert_free(c);
    }
    tmpl_map_set(opts, "verbose", tmpl_bool(verbose));
    tmpl_map_set(root, "opts", opts);
    tmpl_map_set(root, "keys", keys);
    tmpl_map_set(root, "software", tmpl_string("foocks " FOOCKS_VERSION));
    struct out o;
    FILE *f = open_out(&o);
    int rc = tmpl_render(srv->index_template, root, put_out, f);
    tmpl_free(root);
    if (rc < 0) {
        fclose(o.f);
        free(o.buf);
        return text(rs, 500, "the template cannot be rendered");
    }
    finish(rs, &o, 200, "text/html; charset=utf-8");
}

/* op=photo&search=0xFPR&idx=N: the JPEG of the certificate's attribute N
 * (onak-foopgp's form, which its pages and template use). */
struct photo {
    size_t want;
    uint8_t *jpeg;
    size_t len;
};

static void take_photo(void *ctx, size_t index, int revoked, const uint8_t *jpeg, size_t len)
{
    struct photo *p = ctx;
    (void)revoked;
    if (index != p->want || !jpeg || p->jpeg)
        return;
    if (!(p->jpeg = malloc(len ? len : 1)))
        abort();
    memcpy(p->jpeg, jpeg, len);
    p->len = len;
}

static void op_photo(struct fk_server *srv, const struct fk_request *rq, int64_t now, struct fk_response *rs)
{
    struct fk_fpr all[4];
    size_t n;
    const char *why = NULL;
    int bad = searches(srv, rq, all, &n, 4, &why);
    if (bad)
        return text(rs, bad, why);
    const char *idx = arg(rq, "idx");
    char *end = NULL;
    long want = idx ? strtol(idx, &end, 10) : 0;
    if (idx && (*end || want < 0))
        return text(rs, 400, "idx: not a number");
    if (n != 1)
        return text(rs, n ? 400 : 404, n ? "one certificate, by fingerprint" : "No certificate found");
    uint8_t *data = NULL;
    size_t len = 0;
    fsq_cert *c = NULL;
    if (fk_store_get(srv->store, all[0].b, all[0].len, &data, &len))
        fsq_parse(data, len, first_cert, &c);
    free(data);
    struct photo p = { (size_t)want, NULL, 0 };
    if (c)
        fsq_cert_attributes(c, srv->policy, now, take_photo, &p);
    fsq_cert_free(c);
    if (!p.jpeg)
        return text(rs, 404, "No such photo");
    rs->status = 200;
    rs->content_type = "image/jpeg";
    rs->body = (char *)p.jpeg;
    rs->len = p.len;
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
    /* op=index: what the holder asserts now, revoked uids left out;
     * op=vindex: everything, revoked uids flagged, and the certifications
     * of each uid (in the text answer: the machine-readable one has no
     * record for them, [draft-ietf-openpgp-hkp-01] § 5.2). */
    bool verbose = !strcmp(arg(rq, "op"), "vindex");
    if (!mr && srv->index_template)
        return html_index(srv, all, n, verbose, now, rs);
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
                if (fa->uids[u].revoked && !verbose)
                    continue;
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
            for (size_t u = 0; u < fa->n_uids; u++) {
                if (fa->uids[u].revoked && !verbose)
                    continue;
                fprintf(f, "uid  %.*s%s\n", (int)fa->uids[u].len, (const char *)fa->uids[u].value,
                        fa->uids[u].revoked ? "  [revoked]" : "");
                for (size_t k = 0; verbose && k < fa->n_certifications; k++) {
                    const struct fsq_certification *c = &fa->certifications[k];
                    if (c->uid != u)
                        continue;
                    char made[32];
                    fk_iso_time(c->created, made);
                    fputs("sig  ", f);
                    fk_hex(f, c->issuer, c->issuer_len);
                    fprintf(f, "  %.10s%s\n", made, c->type == FSQ_CERTIFICATION_REVOCATION ? "  [revocation]" : "");
                }
            }
            fputc('\n', f);
        }
        fsq_cert_free(c);
    }
    finish(rs, &o, 200, "text/plain; charset=utf-8");
}

/* ----- the server, read-only ----- */

static void stats(struct fk_server *srv, const struct fk_request *rq, int64_t now, struct fk_response *rs)
{
    char buf[512];
    const char *keys[32];
    size_t nk = split_keys(arg(rq, "keys"), buf, sizeof buf, keys, 32);
    /* The store is read only when asked for more than what every page's
     * footer shows (html/foocks.js): the name and the software. */
    bool store = !nk;
    for (size_t i = 0; i < nk; i++)
        store |= strcmp(keys[i], "name") && strcmp(keys[i], "software");
    struct fk_stats st = { 0 };
    if (store && !fk_store_stats(srv->store, now, &st))
        return text(rs, 500, "statistics unavailable");
    struct out o;
    FILE *f = open_out(&o);
    const char *sep = "{";
#define ITEM(name) (wanted(keys, nk, name) && (fprintf(f, "%s\n  \"%s\": ", sep, name), sep = ",", 1))
    if (ITEM("software"))
        fputs("\"foocks " FOOCKS_VERSION "\"", f);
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

static void hex_lower(FILE *f, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        fprintf(f, "%02x", b[i]);
}

/* An entry of /pks/log, format 1 (SPEC § 10). */
static void log_entry(void *ctx, const struct fk_log_entry *e)
{
    struct log_out *lo = ctx;
    FILE *f = lo->f;
    char when[32];
    fk_iso_time(e->time, when);
    fprintf(f, "%s\n  {\"seq\": %lld, \"time\": \"%s\", \"event\": ", lo->first ? "" : ",", (long long)e->seq, when);
    fk_json_string(f, e->event);
    fprintf(f, ", \"level\": \"%s\", \"fingerprint\": ", fk_level_name(e->level));
    if (e->fpr) {
        fputc('"', f);
        fk_hex(f, e->fpr->b, e->fpr->len);
        fputc('"', f);
    } else {
        fputs("null", f);
    }
    if (e->status)
        fprintf(f, ", \"status\": \"%c\"", e->status);
    else
        fputs(", \"status\": null", f);
    fputs(", \"sha256\": ", f);
    if (e->served) {
        fputc('"', f);
        hex_lower(f, e->served, 32);
        fputc('"', f);
    } else {
        fputs("null", f);
    }
    if (e->extra && *e->extra)
        fprintf(f, ", %s", e->extra);
    fputs(", \"detail\": ", f);
    fk_json_string(f, e->detail);
    fputc('}', f);
    lo->first = false;
}

/* The identity and extent of the journal: the members every format-1
 * answer about it begins with. */
static void journal_head(struct fk_server *srv, FILE *f)
{
    char id[33] = "";
    int64_t first = 0, last = 0;
    fk_store_journal_id(srv->store, id, &first, &last);
    fprintf(f, "{\"format\": 1, \"journal\": \"%s\", \"first_seq\": %lld, \"last_seq\": %lld", id,
            (long long)first, (long long)last);
}

static void log_(struct fk_server *srv, const struct fk_request *rq, int64_t now, struct fk_response *rs)
{
    int64_t from = now, to = 0, after = -1;
    long limit = FK_LOG_LIMIT;
    int min_level = FK_DEBUG;
    const char *v;
    if ((v = arg(rq, "minlvl")) && (min_level = fk_level_parse(v)) < 0)
        return text(rs, 400, "minlvl: not a level (err, warning, notice, info, debug, or 0 to 7)");
    if ((v = arg(rq, "after"))) {
        char *end;
        after = strtoll(v, &end, 10);
        if (*end || after < 0 || !*v)
            return text(rs, 400, "after: not a sequence number");
        if (arg(rq, "from") || arg(rq, "to"))
            return text(rs, 400, "after: not with from or to");
    }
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
    journal_head(srv, lo.f);
    fputs(", \"entries\": [", lo.f);
    if (after >= 0)
        fk_store_log_after(srv->store, after, min_level, limit, log_entry, &lo);
    else
        fk_store_log(srv->store, from, to, min_level, limit, log_entry, &lo);
    fputs(lo.first ? "]}\n" : "\n]}\n", lo.f);
    finish(rs, &o, 200, "application/json");
}

/* ----- the fingerprint tree ----- */

struct tree_out {
    FILE *f;
    bool first;
};

static void tree_child(void *ctx, const char *prefix, long long count, const uint8_t hash[32])
{
    struct tree_out *to = ctx;
    fprintf(to->f, "%s\n  {\"prefix\": \"%s\", \"count\": %lld, \"sha256\": \"", to->first ? "" : ",", prefix, count);
    hex_lower(to->f, hash, 32);
    fputs("\"}", to->f);
    to->first = false;
}

static void tree_entry_status(void *ctx, const struct fk_fpr *fpr, const uint8_t served[32], char status)
{
    struct tree_out *to = ctx;
    fprintf(to->f, "%s\n  {\"fingerprint\": \"", to->first ? "" : ",");
    fk_hex(to->f, fpr->b, fpr->len);
    fputs("\", \"sha256\": \"", to->f);
    hex_lower(to->f, served, 32);
    if (status)
        fprintf(to->f, "\", \"status\": \"%c", status);
    fputs("\"}", to->f);
    to->first = false;
}

static void tree_entry(void *ctx, const struct fk_fpr *fpr, const uint8_t served[32])
{
    tree_entry_status(ctx, fpr, served, 0);
}

/* PATH after BASE: /AB/CD/EF, two hex digits a level, into PREFIX. */
static bool tree_prefix(const char *p, char prefix[7])
{
    size_t n = 0;
    prefix[0] = 0;
    while (*p) {
        if (*p == '/') {
            p++;
            continue;
        }
        if (n == 6 || !isxdigit((unsigned char)p[0]) || !isxdigit((unsigned char)p[1]) || (p[2] && p[2] != '/'))
            return false;
        prefix[n++] = (char)toupper((unsigned char)p[0]);
        prefix[n++] = (char)toupper((unsigned char)p[1]);
        prefix[n] = 0;
        p += 2;
    }
    return true;
}

struct certs_out {
    struct fk_store *store;
    FILE *f;
};

static void put_cert(void *ctx, const struct fk_fpr *fpr, const uint8_t served[32])
{
    struct certs_out *c = ctx;
    uint8_t *data = NULL;
    size_t len = 0;
    (void)served;
    if (fk_store_get(c->store, fpr->b, fpr->len, &data, &len))
        fwrite(data, 1, len, c->f);
    free(data);
}

/* /pks/certs[/AB[/CD[/EF]]] (SPEC § 6.2): every certificate below a node of
 * the tree, when it holds no more than FK_CERTS_PAGE -- what a follower
 * holding nothing there fetches in one request. Binary, as stored; armored
 * with ?armor=1. application/pgp-keys either way: the type says what the
 * certificates are, not how they are written. */
static void certs(struct fk_server *srv, const struct fk_request *rq, struct fk_response *rs)
{
    const char *v = arg(rq, "armor");
    if (v && strcmp(v, "0") && strcmp(v, "1"))
        return text(rs, 400, "armor: 0 or 1");
    bool armor = v && !strcmp(v, "1");
    char prefix[7];
    if (!tree_prefix(rq->path + strlen("/pks/certs"), prefix))
        return text(rs, 404, "Not found: /pks/certs/XX/XX/XX, two hex digits a level");
    long long count;
    uint8_t hash[32];
    if (!fk_store_tree_node(srv->store, prefix, &count, hash))
        return text(rs, 500, "the tree cannot be read");
    if (!count)
        return text(rs, 404, "No certificate found");
    if (count > FK_CERTS_PAGE)
        return text(rs, 413, "too many certificates below this node: ask the nodes below it");
    struct out o;
    struct certs_out c = { srv->store, open_out(&o) };
    fk_store_tree_entries(srv->store, prefix, put_cert, &c);
    if (!armor)
        return finish(rs, &o, 200, "application/pgp-keys");
    fclose(o.f);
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

/* /pks/fingerprints[/AB[/CD[/EF]]] (SPEC § 6.2): a node of the tree, with
 * its children -- or, at a leaf or when it holds no more than
 * FK_TREE_PAGE certificates, every certificate below it; with ?status=1,
 * each with its status, read at the time. */
static void fingerprints(struct fk_server *srv, const struct fk_request *rq, int64_t now, struct fk_response *rs)
{
    const char *v = arg(rq, "status");
    if (v && strcmp(v, "0") && strcmp(v, "1"))
        return text(rs, 400, "status: 0 or 1");
    bool status = v && !strcmp(v, "1");
    char prefix[7];
    if (!tree_prefix(rq->path + strlen("/pks/fingerprints"), prefix))
        return text(rs, 404, "Not found: /pks/fingerprints/XX/XX/XX, two hex digits a level");
    size_t n = strlen(prefix);
    long long count;
    uint8_t hash[32];
    if (!fk_store_tree_node(srv->store, prefix, &count, hash))
        return text(rs, 500, "the tree cannot be read");
    struct out o;
    struct tree_out to = { open_out(&o), true };
    journal_head(srv, to.f);
    fprintf(to.f, ", \"prefix\": \"%s\", \"count\": %lld, \"sha256\": \"", prefix, count);
    hex_lower(to.f, hash, 32);
    if (n == 6 || count <= FK_TREE_PAGE) {
        fputs("\", \"entries\": [", to.f);
        if (status)
            fk_store_tree_statuses(srv->store, prefix, now, tree_entry_status, &to);
        else
            fk_store_tree_entries(srv->store, prefix, tree_entry, &to);
    } else {
        fputs("\", \"children\": [", to.f);
        fk_store_tree_children(srv->store, prefix, tree_child, &to);
    }
    fputs(to.first ? "]}\n" : "\n]}\n", to.f);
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
        if (!strcmp(op, "photo"))
            return op_photo(srv, rq, now, rs);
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
    if (!strcmp(rq->path, "/pks/fingerprints") || !strncmp(rq->path, "/pks/fingerprints/", 18))
        return fingerprints(srv, rq, now, rs);
    if (!strcmp(rq->path, "/pks/certs") || !strncmp(rq->path, "/pks/certs/", 11))
        return certs(srv, rq, rs);
    text(rs, 404, "Not found");
}
