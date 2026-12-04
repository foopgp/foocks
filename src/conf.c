/* conf.c - the configuration: a directory of flat files (SPEC.md § 11.1).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * One table says everything about a directive: its name, its type, its
 * default, whether it is secret or local, and what it does. Reading the
 * files, the defaults, the reference and /pks/conf all come from it, so a
 * directive is described in one place only.
 */
#include "conf.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum type { BOOL, UINT, DURATION, STRING, FPRS, PEERS, PATHS, ADDRS };

#define LOCAL 1 /* secret or local: not served by /pks/conf */

struct directive {
    const char *name;
    enum type type;
    size_t offset;
    const char *def; /* parsed like a line of a file; "" for none */
    int flags;
    const char *help;
};

#define AT(f) offsetof(struct fk_conf, f)

static const struct directive table[] = {
    { "name", STRING, AT(name), "", 0,
      "The server's own name, as its peers know it: a machine's name, not a\n"
      "name several machines answer for (SPEC § 9.2). Default: the host name." },
    { "listen", STRING, AT(listen), "127.0.0.1:11371", LOCAL,
      "Address and port foocksd listens on, behind a TLS reverse proxy." },
    { "store", STRING, AT(store), "sqlite:/var/lib/foocks/foocks.db", LOCAL,
      "Where the certificates are kept: BACKEND:LOCATION (SPEC § 7)." },
    { "root", FPRS, AT(root), "", 0,
      "A trust root, by fingerprint; one per line (SPEC § 5.1). Without any,\n"
      "nothing is reachable." },
    { "pgpid_only", BOOL, AT(pgpid_only), "false", 0,
      "Accept only certificates in PGP ID format (SPEC § 3.2)." },
    { "accept_sha1", BOOL, AT(accept_sha1), "false", 0,
      "Accept SHA-1 signatures, whatever their date (SPEC § 3.1)." },
    { "expired_certifiers_count", BOOL, AT(expired_certifiers_count), "false", 0,
      "Let the certifications an expired certificate made before its expiry\n"
      "still count for reachability (SPEC § 5.2)." },
    { "max_depth", UINT, AT(max_depth), "8", 0,
      "How many certifications away from a root a certificate may be (SPEC § 5.1)." },
    { "max_certs_per_uid", UINT, AT(max_certs_per_uid), "512", 0,
      "Certifications kept per uid; past it, the oldest go (SPEC § 3.3)." },
    { "grace_period", DURATION, AT(grace_period), "2 months", 0,
      "How long an unreachable certificate, or a certification whose issuer\n"
      "is absent, is kept (SPEC § 3.3, § 5.2)." },
    { "revoked_retention", DURATION, AT(revoked_retention), "1 year", 0,
      "How long a revoked certificate is kept, stripped (SPEC § 5.2)." },
    { "expired_retention", DURATION, AT(expired_retention), "2 years", 0,
      "How long an expired certificate is kept, as it is (SPEC § 5.2)." },
    { "blocklist", PATHS, AT(blocklist), "", LOCAL,
      "A file of fingerprints refused whatever they carry, one per line;\n"
      "one directive per file (SPEC § 3.4)." },
    { "delete_window", DURATION, AT(delete_window), "24 h", 0,
      "How old a deletion request by the holder may be (SPEC § 5.3)." },
    { "peer", PEERS, AT(peer), "", 0,
      "A peer, hkp://HOST[:PORT] or hkps://HOST[:PORT]; one per line. The\n"
      "submissions that change the store are passed on to them (SPEC § 9.2)." },
    { "peer_retry", DURATION, AT(peer_retry), "7 days", 0,
      "How long a submission a peer cannot take is retried (SPEC § 9.2)." },
    { "rate_post", UINT, AT(rate_post), "120", 0,
      "POST requests per client address and per rate_window (SPEC § 12.2)." },
    { "rate_get", UINT, AT(rate_get), "600", 0,
      "GET requests per client address and per rate_window (SPEC § 12.2)." },
    { "rate_window", DURATION, AT(rate_window), "15 min", 0,
      "The window of rate_post and rate_get (SPEC § 12.2)." },
    { "trusted_proxy", ADDRS, AT(trusted_proxy), "", LOCAL,
      "A reverse proxy's address, whose X-Forwarded-For is believed; one\n"
      "per line (SPEC § 12.2)." },
    { "log_retention", DURATION, AT(log_retention), "3 years", 0,
      "How long the journal keeps its entries (SPEC § 10)." },
    { "admin", FPRS, AT(admin), "", 0,
      "An admin, by the fingerprint of their certificate: mails are\n"
      "encrypted to it; one per line (SPEC § 8)." },
    { "mail_from", STRING, AT(mail_from), "", 0,
      "The From: of the mails foocks sends (SPEC § 8). Empty: no mail." },
    { "mail_sign_key", STRING, AT(mail_sign_key), "", LOCAL,
      "The file holding the secret signing-only subkey the mails are signed\n"
      "with (SPEC § 8)." },
    { "mta", STRING, AT(mta), "/usr/sbin/sendmail -t -oi", LOCAL,
      "The command mails are handed to (SPEC § 8)." },
    { "report_period", DURATION, AT(report_period), "7 days", 0,
      "Time between two summaries mailed to the admins (SPEC § 10)." },
};

#define N_TABLE (sizeof table / sizeof *table)

static void *field(struct fk_conf *c, const struct directive *d)
{
    return (char *)c + d->offset;
}

static const void *cfield(const struct fk_conf *c, const struct directive *d)
{
    return (const char *)c + d->offset;
}

static const struct directive *lookup(const char *key)
{
    for (size_t i = 0; i < N_TABLE; i++)
        if (!strcmp(table[i].name, key))
            return &table[i];
    return NULL;
}

/* ----- values ----- */

static bool parse_uint(const char *v, unsigned *out)
{
    char *end;
    if (!isdigit((unsigned char)*v))
        return false;
    errno = 0;
    unsigned long n = strtoul(v, &end, 10);
    if (errno || *end || n > 0xffffffffUL)
        return false;
    *out = (unsigned)n;
    return true;
}

static const struct {
    const char *unit;
    int64_t seconds;
} units[] = {
    { "s", 1 }, { "sec", 1 }, { "second", 1 }, { "seconds", 1 },
    { "min", 60 }, { "minute", 60 }, { "minutes", 60 },
    { "h", 3600 }, { "hour", 3600 }, { "hours", 3600 },
    { "d", 86400 }, { "day", 86400 }, { "days", 86400 },
    { "w", 604800 }, { "week", 604800 }, { "weeks", 604800 },
    { "month", 2592000 }, { "months", 2592000 },
    { "y", 31536000 }, { "year", 31536000 }, { "years", 31536000 },
};

static bool parse_duration(const char *v, int64_t *out)
{
    char *end;
    if (!isdigit((unsigned char)*v))
        return false;
    errno = 0;
    long long n = strtoll(v, &end, 10);
    if (errno || n < 0)
        return false;
    while (*end == ' ' || *end == '\t')
        end++;
    for (size_t i = 0; i < sizeof units / sizeof *units; i++)
        if (!strcmp(end, units[i].unit)) {
            if (n > INT64_MAX / units[i].seconds)
                return false;
            *out = n * units[i].seconds;
            return true;
        }
    return false;
}

/* hkp://HOST[:PORT] or hkps://HOST[:PORT], a host name or an address in
 * brackets, no path. */
static bool valid_peer(const char *v)
{
    const char *p;
    if (!strncmp(v, "hkps://", 7))
        p = v + 7;
    else if (!strncmp(v, "hkp://", 6))
        p = v + 6;
    else
        return false;
    const char *host = p;
    if (*p == '[') {
        const char *close = strchr(p, ']');
        if (!close || close - p - 1 >= INET6_ADDRSTRLEN)
            return false;
        char a[INET6_ADDRSTRLEN];
        unsigned char buf[16];
        memcpy(a, p + 1, close - p - 1);
        a[close - p - 1] = 0;
        if (inet_pton(AF_INET6, a, buf) != 1)
            return false;
        p = close + 1;
    } else {
        while (isalnum((unsigned char)*p) || *p == '-' || *p == '.')
            p++;
        if (p == host || p - host > 253)
            return false;
    }
    if (*p == ':') {
        unsigned port;
        if (!parse_uint(p + 1, &port) || port == 0 || port > 65535 || p[1] == '0')
            return false;
        return true;
    }
    return *p == 0;
}

static bool valid_addr(const char *v)
{
    unsigned char buf[16];
    return inet_pton(AF_INET, v, buf) == 1 || inet_pton(AF_INET6, v, buf) == 1;
}

static char *xstrdup(const char *s)
{
    char *d = strdup(s);
    if (!d)
        abort();
    return d;
}

static void strlist_clear(struct fk_strlist *l)
{
    for (size_t i = 0; i < l->n; i++)
        free(l->v[i]);
    free(l->v);
    l->v = NULL;
    l->n = 0;
}

static void strlist_add(struct fk_strlist *l, const char *s)
{
    char **v = realloc(l->v, (l->n + 1) * sizeof *v);
    if (!v)
        abort();
    l->v = v;
    l->v[l->n++] = xstrdup(s);
}

static void fprlist_add(struct fk_fprlist *l, const struct fk_fpr *f)
{
    struct fk_fpr *v = realloc(l->v, (l->n + 1) * sizeof *v);
    if (!v)
        abort();
    l->v = v;
    l->v[l->n++] = *f;
}

bool fk_conf_set(struct fk_conf *c, const char *key, const char *value, char *err, size_t errlen)
{
    const struct directive *d = lookup(key);
    if (!d) {
        snprintf(err, errlen, "unknown directive '%s'", key);
        return false;
    }
    void *f = field(c, d);
    switch (d->type) {
    case BOOL:
        if (!strcmp(value, "true") || !strcmp(value, "yes") || !strcmp(value, "1"))
            *(bool *)f = true;
        else if (!strcmp(value, "false") || !strcmp(value, "no") || !strcmp(value, "0"))
            *(bool *)f = false;
        else
            goto bad;
        return true;
    case UINT:
        if (!parse_uint(value, f))
            goto bad;
        return true;
    case DURATION:
        if (!parse_duration(value, f))
            goto bad;
        return true;
    case STRING:
        free(*(char **)f);
        *(char **)f = xstrdup(value);
        return true;
    case FPRS: {
        struct fk_fprlist *l = f;
        if (!*value) {
            free(l->v);
            l->v = NULL;
            l->n = 0;
            return true;
        }
        struct fk_fpr fpr;
        if (!fk_fpr_parse(value, &fpr))
            goto bad;
        fprlist_add(l, &fpr);
        return true;
    }
    case PEERS:
    case PATHS:
    case ADDRS: {
        struct fk_strlist *l = f;
        if (!*value) {
            strlist_clear(l);
            return true;
        }
        if ((d->type == PEERS && !valid_peer(value)) || (d->type == ADDRS && !valid_addr(value)))
            goto bad;
        strlist_add(l, value);
        return true;
    }
    }
bad:
    snprintf(err, errlen, "'%s' is not a valid value for '%s'", value, key);
    return false;
}

void fk_conf_init(struct fk_conf *c)
{
    char err[256];
    memset(c, 0, sizeof *c);
    for (size_t i = 0; i < N_TABLE; i++)
        if (*table[i].def || table[i].type == STRING)
            if (!fk_conf_set(c, table[i].name, table[i].def, err, sizeof err))
                abort(); /* a default that does not parse is a bug */
    if (!*c->name) {
        char host[256] = "";
        gethostname(host, sizeof host - 1);
        free(c->name);
        c->name = xstrdup(host);
    }
}

void fk_conf_free(struct fk_conf *c)
{
    for (size_t i = 0; i < N_TABLE; i++) {
        void *f = field(c, &table[i]);
        switch (table[i].type) {
        case STRING:
            free(*(char **)f);
            break;
        case FPRS:
            free(((struct fk_fprlist *)f)->v);
            break;
        case PEERS:
        case PATHS:
        case ADDRS:
            strlist_clear(f);
            break;
        default:
            break;
        }
    }
    memset(c, 0, sizeof *c);
}

/* ----- files ----- */

static char *trim(char *s)
{
    while (*s == ' ' || *s == '\t')
        s++;
    char *e = s + strlen(s);
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n'))
        *--e = 0;
    return s;
}

static bool load_file(struct fk_conf *c, const char *path, char *err, size_t errlen)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        snprintf(err, errlen, "%s: %s", path, strerror(errno));
        return false;
    }
    char line[4096], why[512];
    unsigned n = 0;
    bool ok = true;
    while (ok && fgets(line, sizeof line, f)) {
        n++;
        if (!strchr(line, '\n') && !feof(f)) {
            snprintf(err, errlen, "%s:%u: line too long", path, n);
            ok = false;
            break;
        }
        char *s = trim(line);
        if (!*s || *s == '#')
            continue;
        char *eq = strchr(s, '=');
        if (!eq) {
            snprintf(err, errlen, "%s:%u: expected 'directive = value'", path, n);
            ok = false;
            break;
        }
        *eq = 0;
        if (!fk_conf_set(c, trim(s), trim(eq + 1), why, sizeof why)) {
            snprintf(err, errlen, "%s:%u: %s", path, n, why);
            ok = false;
        }
    }
    fclose(f);
    return ok;
}

static int by_name(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

bool fk_conf_load_dir(struct fk_conf *c, const char *dir, char *err, size_t errlen)
{
    DIR *d = opendir(dir);
    if (!d) {
        if (errno == ENOENT)
            return true;
        snprintf(err, errlen, "%s: %s", dir, strerror(errno));
        return false;
    }
    struct fk_strlist names = { 0 };
    for (struct dirent *e; (e = readdir(d));) {
        size_t len = strlen(e->d_name);
        if (e->d_name[0] != '.' && len > 5 && !strcmp(e->d_name + len - 5, ".conf"))
            strlist_add(&names, e->d_name);
    }
    closedir(d);
    qsort(names.v, names.n, sizeof *names.v, by_name);
    bool ok = true;
    for (size_t i = 0; ok && i < names.n; i++) {
        char path[4096];
        snprintf(path, sizeof path, "%s/%s", dir, names.v[i]);
        ok = load_file(c, path, err, errlen);
    }
    strlist_clear(&names);
    return ok;
}

/* ----- output ----- */

void fk_conf_reference(FILE *out)
{
    fprintf(out, "# foocks configuration: every directive, with its default.\n"
                 "# Files *.conf of %s, read in the byte order of their names;\n"
                 "# a later directive replaces an earlier one, a list grows line by line\n"
                 "# and an empty value empties it. Durations: s, min, h, d, w, month, year.\n",
            FK_CONF_DIR);
    for (size_t i = 0; i < N_TABLE; i++) {
        const struct directive *d = &table[i];
        fputc('\n', out);
        for (const char *p = d->help; *p;) {
            const char *nl = strchr(p, '\n');
            size_t len = nl ? (size_t)(nl - p) : strlen(p);
            fprintf(out, "# %.*s\n", (int)len, p);
            p += len + (nl ? 1 : 0);
        }
        fprintf(out, "#%s = %s\n", d->name, d->def);
    }
}

static void json_string(FILE *out, const char *s)
{
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '"' || *p == '\\')
            fprintf(out, "\\%c", *p);
        else if (*p == '\n')
            fputs("\\n", out);
        else if (*p < 0x20)
            fprintf(out, "\\u%04x", *p);
        else
            fputc(*p, out);
    }
    fputc('"', out);
}

static void json_fpr(FILE *out, const struct fk_fpr *f)
{
    fputc('"', out);
    for (size_t i = 0; i < f->len; i++)
        fprintf(out, "%02X", f->b[i]);
    fputc('"', out);
}

static bool wanted(const char *keys, const char *name)
{
    if (!keys)
        return true;
    size_t n = strlen(name);
    for (const char *p = keys; *p;) {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == n && !strncmp(p, name, n))
            return true;
        p += len + (comma ? 1 : 0);
    }
    return false;
}

void fk_conf_json(const struct fk_conf *c, const char *keys, bool describe, FILE *out)
{
    bool first = true;
    fputc('{', out);
    for (size_t i = 0; i < N_TABLE; i++) {
        const struct directive *d = &table[i];
        if ((d->flags & LOCAL) || !wanted(keys, d->name))
            continue;
        fprintf(out, "%s\n  ", first ? "" : ",");
        first = false;
        json_string(out, d->name);
        fputs(": ", out);
        if (describe) {
            fputs("{\"value\": ", out);
        }
        const void *f = cfield(c, d);
        switch (d->type) {
        case BOOL:
            fputs(*(const bool *)f ? "true" : "false", out);
            break;
        case UINT:
            fprintf(out, "%u", *(const unsigned *)f);
            break;
        case DURATION:
            fprintf(out, "%lld", (long long)*(const int64_t *)f);
            break;
        case STRING:
            json_string(out, *(char *const *)f ? *(char *const *)f : "");
            break;
        case FPRS: {
            const struct fk_fprlist *l = f;
            fputc('[', out);
            for (size_t k = 0; k < l->n; k++) {
                if (k)
                    fputs(", ", out);
                json_fpr(out, &l->v[k]);
            }
            fputc(']', out);
            break;
        }
        case PEERS:
        case PATHS:
        case ADDRS: {
            const struct fk_strlist *l = f;
            fputc('[', out);
            for (size_t k = 0; k < l->n; k++) {
                if (k)
                    fputs(", ", out);
                json_string(out, l->v[k]);
            }
            fputc(']', out);
            break;
        }
        }
        if (describe) {
            fputs(", \"unit\": ", out);
            json_string(out, d->type == DURATION ? "seconds" : "");
            fputs(", \"description\": ", out);
            json_string(out, d->help);
            fputc('}', out);
        }
    }
    fputs(first ? "}\n" : "\n}\n", out);
}

void fk_conf_rules(const struct fk_conf *c, struct fk_rules *r)
{
    fk_rules_default(r);
    r->pgpid_only = c->pgpid_only;
    r->accept_sha1 = c->accept_sha1;
    r->expired_certifiers_count = c->expired_certifiers_count;
    r->max_depth = c->max_depth;
    r->max_certs_per_uid = c->max_certs_per_uid;
    r->roots = c->root.v;
    r->n_roots = c->root.n;
}
