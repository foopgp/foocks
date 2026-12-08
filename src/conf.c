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
#include "util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <netdb.h>
#include <errno.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum type { BOOL, UINT, DURATION, LEVEL, STRING, FPR, FPRS, PEERS, PATHS, ADDRS, LISTENS };

#define LOCAL 1  /* secret or local: not served by /pks/conf */
#define SERVER 2 /* foocksd's (and foocks's) only, not foocks-sync's */
#define SYNC 4   /* foocks-sync's only */

/* The program reading the configuration: what it may set, what its
 * reference shows. */
static int program = FK_PROGRAM_FOOCKS;

void fk_conf_program(int p)
{
    program = p;
}

static const char *program_name(int p)
{
    return p == FK_PROGRAM_SYNC ? "foocks-sync" : "foocksd";
}


struct directive {
    const char *name;
    enum type type;
    size_t offset;
    const char *def; /* parsed like a line of a file; "" for none */
    int flags;
    const char *help;
};

#define AT(f) offsetof(struct fk_conf, f)

/* A directive of the program reading the configuration. */
static bool for_me(const struct directive *d)
{
    return program == FK_PROGRAM_SYNC ? !(d->flags & SERVER) : !(d->flags & SYNC);
}

static const struct directive table[] = {
    { "contact_fpr", FPR, AT(contact_fpr), "", SERVER,
      "The fingerprint of the server's admin, for the \"Contact\" link of its\n"
      "pages (SPEC § 6). Put it among the trust roots too (root_fpr below)." },
    { "name", STRING, AT(name), "", SERVER,
      "The server's own name, as its peers know it: a machine's name, not a\n"
      "name several machines answer for (SPEC § 9.2). Default: the host's full\n"
      "name, as hostname -f gives it." },
    { "listen", LISTENS, AT(listen), "*:11371", LOCAL | SERVER,
      "Where foocksd listens: ADDRESS:PORT, [IPv6]:PORT, or *:PORT for every\n"
      "address, IPv4 and IPv6; 'listen += ...' adds one. The default serves\n"
      "hkp:// directly and lets a TLS reverse proxy in on the loopback, as the\n"
      "sites in /usr/share/doc/foocks/examples do. 127.0.0.1:11371 leaves\n"
      "foocksd to the reverse proxy alone, the one trusted_proxy names." },
    { "trusted_proxy", ADDRS, AT(trusted_proxy), "127.0.0.1", LOCAL | SERVER,
      "The reverse proxies whose X-Forwarded-For is believed, by address;\n"
      "'trusted_proxy += ADDRESS' adds one (SPEC § 12.2). The default is the\n"
      "loopback, where the sites in /usr/share/doc/foocks/examples are." },
    { "rate_post", UINT, AT(rate_post), "120", SERVER,
      "POST requests per client address and per rate_window (SPEC § 12.2)." },
    { "rate_get", UINT, AT(rate_get), "600", SERVER,
      "GET requests per client address and per rate_window (SPEC § 12.2)." },
    { "rate_window", DURATION, AT(rate_window), "15 minutes", SERVER,
      "The window of rate_post and rate_get (SPEC § 12.2)." },
    { "html", STRING, AT(html), FOOCKS_HTML, LOCAL | SERVER,
      "Where the static pages are (index.html and what it links to): foocksd\n"
      "serves them at every path outside /pks/<op>, so a reverse proxy only\n"
      "adds TLS. Empty: none, 404." },
    { "templates", STRING, AT(templates), FOOCKS_TEMPLATES, LOCAL | SERVER,
      "Where the HTML template is (key_index.html): what op=index and\n"
      "op=vindex answer a browser, without options=mr. Empty: plain text, the\n"
      "fastest; the machine-readable answer is the same either way." },
    { "store", STRING, AT(store), "sqlite:/var/lib/foocks/foocks.db", LOCAL,
      "Where the certificates are kept: BACKEND:LOCATION (SPEC § 7).\n"
      "  sqlite:PATH   the certificates in the index itself: the fastest,\n"
      "                the default, and the one for a large store.\n"
      "  certd:DIR     Sequoia's pgp.cert.d, shared with sq: a bulk import\n"
      "                takes twice as long (one file per certificate); adding\n"
      "                one certificate, as long as with sqlite.\n"
      "  keybox:FILE   GnuPG's pubring.kbx, shared with gpg: the whole file is\n"
      "                rewritten at each submission (0.2 s with 5 000\n"
      "                certificates, 0.7 s with 20 000), and what GnuPG cannot\n"
      "                read is refused.\n"
      "certd and keybox keep a SQLite index beside them, and take about twice\n"
      "the room (docs/IMPLEMENTATION.md, Performance)." },
    { "server", STRING, AT(server), "", LOCAL | SYNC,
      "The key server foocks-sync follows: hkps://HOST[:PORT] or\n"
      "hkp://HOST[:PORT]. It must serve /pks/log and /pks/fingerprints\n"
      "(foocks 0.0.2 or later)." },
    { "mode", STRING, AT(mode), "merge", LOCAL | SYNC,
      "What foocks-sync does to the store (SPEC § 9.4):\n"
      "  merge    adds what the server serves and merges it into what the\n"
      "           store holds, never takes anything away: a GnuPG keyring\n"
      "           of one's own keeps its other certificates, its local\n"
      "           signatures, every user ID.\n"
      "  mirror   the store becomes what the server serves: certificates it\n"
      "           no longer serves, or never served, are deleted. For a\n"
      "           store of its own; with the server's rules, a copy." },
    { "root_fpr", FPRS, AT(root_fpr), "", 0,
      "The trust roots of the web of trust, by fingerprint; 'root_fpr += FPR'\n"
      "adds one (SPEC § 5.1).\n"
      "Without any, nothing is linked." },
    { "max_depth", UINT, AT(max_depth), "8", 0,
      "How many certifications away from a root a certificate may be (SPEC § 5.1)." },
    { "expired_certifiers_count", BOOL, AT(expired_certifiers_count), "false", 0,
      "Let the certifications an expired certificate made before its expiry\n"
      "still count for reachability (SPEC § 5.2)." },
    { "assumed_validity", DURATION, AT(assumed_validity), "5 years", 0,
      "The validity lent to a certificate that names no expiry, from its\n"
      "creation: past it, the certificate is Expired as if it had said so\n"
      "itself -- for reachability, its status and expired_retention (SPEC\n"
      "§ 5.2). Its holder renews it by giving it an expiry. 0: none lent." },
    { "pgpid_only", BOOL, AT(pgpid_only), "false", 0,
      "Accept only certificates in PGP ID format (SPEC § 3.2)." },
    { "accept_sha1", BOOL, AT(accept_sha1), "false", 0,
      "Accept SHA-1 signatures, whatever their date (SPEC § 3.1)." },
    { "blocklist", PATHS, AT(blocklist), "", LOCAL,
      "Files of fingerprints refused whatever they carry, one per line;\n"
      "'blocklist += FILE' adds one (SPEC § 3.4)." },
    { "max_uids_per_cert", UINT, AT(max_uids_per_cert), "32", 0,
      "User IDs kept per certificate; past it, the last go, revoked ones\n"
      "first, never the eid uid, the primary uid, the last live FN: uid nor\n"
      "the last live uid with an email address (SPEC § 3.1: against user ID\n"
      "flooding). 0: no limit." },
    { "max_attributes_per_cert", UINT, AT(max_attributes_per_cert), "4", 0,
      "User attributes (photos) kept per certificate (SPEC § 3.1). 0: none." },
    { "max_certs_per_uid", UINT, AT(max_certs_per_uid), "255", 0,
      "Certifications kept per uid; past it, those of the worst issuers go\n"
      "(Broken, Revoked, Expired, absent, Unlinked), the oldest first (SPEC § 3.3)." },
    { "max_packet_size", UINT, AT(max_packet_size), "32768", 0,
      "Largest packet kept, in bytes (SPEC § 3.1, after\n"
      "draft-dkg-openpgp-abuse-resistant-keystore § 4.1, raised for the\n"
      "post-quantum signatures of RFC 9980: SLH-DSA-SHAKE-256s, 29 792 bytes)." },
    { "max_attribute_size", UINT, AT(max_attribute_size), "65536", 0,
      "Largest user attribute packet kept, in bytes (SPEC § 3.1)." },
    { "max_submission", UINT, AT(max_submission), "4194304", 0,
      "Largest POST /pks/add body foocksd takes, in bytes; past it, 413\n"
      "(SPEC § 4). foocks import has no such limit." },
    { "clean_period", DURATION, AT(clean_period), "7 hours", SERVER,
      "Time between two cleaning runs of foocksd (SPEC § 5.2)." },
    { "unlinked_retention", DURATION, AT(unlinked_retention), "6 months", SERVER,
      "How long an Unlinked certificate, or a certification whose issuer\n"
      "is absent, is kept (SPEC § 3.3, § 5.2). Like every retention, applied\n"
      "by the cleaning runs only: 0 means deleted at the next one." },
    { "revoked_retention", DURATION, AT(revoked_retention), "1 year", SERVER,
      "How long a revoked certificate is kept, stripped (SPEC § 5.2)." },
    { "expired_retention", DURATION, AT(expired_retention), "2 years", SERVER,
      "How long an expired certificate is kept, as it is (SPEC § 5.2)." },
    { "broken_retention", DURATION, AT(broken_retention), "2 months", SERVER,
      "How long a Broken certificate (every user ID revoked, or no longer in\n"
      "PGP ID format under pgpid_only) is kept, as it is, for its holder to\n"
      "mend (SPEC § 5.2)." },
    { "log_retention", DURATION, AT(log_retention), "3 months", 0,
      "How long the journal keeps its entries (SPEC § 10)." },
    { "log_level", LEVEL, AT(log_level), "info", 0,
      "The least serious entries the journal keeps (SPEC § 10), by syslog's\n"
      "levels: err, warning, notice, info or debug, or 0 to 7. notice leaves\n"
      "out the unchanged submissions, the passed-on and the caught-up; the\n"
      "entries at notice or above are kept whatever it says, as a follower\n"
      "needs every change. foocks-sync: what it sends to syslog." },
    { "peer", PEERS, AT(peer), "", SERVER,
      "The peers, hkp://HOST[:PORT] or hkps://HOST[:PORT]; 'peer += URL' adds\n"
      "one. The submissions that change the store are passed on to them\n"
      "(SPEC § 9.2)." },
    { "peer_retry", DURATION, AT(peer_retry), "7 days", SERVER,
      "How long a submission a peer cannot take is retried (SPEC § 9.2)." },
};

#define N_TABLE (sizeof table / sizeof *table)

/* The groups of the reference: the heading before the first directive of each. */
static const struct {
    const char *first, *title;
} sections[] = {
    { "contact_fpr", "The server: where and to whom it answers" },
    { "store", "The store" },
    { "server", "Following a key server (foocks-sync)" },
    { "root_fpr", "What is accepted" },
    { "clean_period", "What is kept, and how long" },
    { "peer", "The peers" },
};

/* A paragraph of the reference before a directive, for what several share. */
static const struct {
    const char *before, *text;
} notes[] = {
    { "unlinked_retention",
      "Unlinked, Expired, Revoked and Broken are statuses of a certificate\n"
      "(CLUERB, SPEC § 2: " FOOCKS_HTML "/spec.html#2)." },
};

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

/* The units of date(1)'s relative items, singular or plural. A month is
 * 30 days and a year 365 here: a duration, not a calendar. */
static const struct {
    const char *unit;
    int64_t seconds;
} units[] = {
    { "sec", 1 }, { "second", 1 },
    { "min", 60 }, { "minute", 60 },
    { "hour", 3600 },
    { "day", 86400 },
    { "week", 604800 },
    { "fortnight", 1209600 },
    { "month", 2592000 },
    { "year", 31536000 },
};

/* One or more items, "[N] UNIT", as date(1) reads them: "2 months",
 * "1 hour 30 minutes", "week". */
static bool parse_duration(const char *v, int64_t *out)
{
    if (!strcmp(v, "0")) { /* none: no unit needed */
        *out = 0;
        return true;
    }
    int64_t total = 0;
    const char *p = v;
    bool any = false;
    for (;;) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        long long n = 1;
        if (isdigit((unsigned char)*p)) {
            char *end;
            errno = 0;
            n = strtoll(p, &end, 10);
            if (errno)
                return false;
            p = end;
            while (*p == ' ' || *p == '\t')
                p++;
        }
        const char *w = p;
        while (isalpha((unsigned char)*p))
            p++;
        size_t len = (size_t)(p - w);
        if (len > 1 && w[len - 1] == 's')
            len--; /* plural */
        int64_t unit = 0;
        for (size_t i = 0; i < sizeof units / sizeof *units; i++)
            if (strlen(units[i].unit) == len && !strncmp(w, units[i].unit, len))
                unit = units[i].seconds;
        if (!unit || n > (INT64_MAX - total) / unit)
            return false;
        total += n * unit;
        any = true;
    }
    if (!any)
        return false;
    *out = total;
    return true;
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

bool fk_listen_parse(const char *v, struct sockaddr_storage *ss, socklen_t *len)
{
    char host[INET6_ADDRSTRLEN + 2];
    const char *port;
    if (*v == '[') {
        const char *close = strchr(v, ']');
        if (!close || close[1] != ':' || close - v - 1 >= INET6_ADDRSTRLEN)
            return false;
        snprintf(host, sizeof host, "%.*s", (int)(close - v - 1), v + 1);
        port = close + 2;
    } else {
        const char *colon = strrchr(v, ':');
        if (!colon || colon - v >= (long)sizeof host || strchr(v, ':') != colon)
            return false;
        snprintf(host, sizeof host, "%.*s", (int)(colon - v), v);
        port = colon + 1;
    }
    unsigned p;
    if (!parse_uint(port, &p) || p == 0 || p > 65535)
        return false;
    /* "*": every address, IPv4 and IPv6, by one IPv6 socket that takes
     * both (foocksd turns IPV6_V6ONLY off). */
    if (!strcmp(host, "*"))
        snprintf(host, sizeof host, "::");
    struct addrinfo *res = NULL, hints = { .ai_socktype = SOCK_STREAM, .ai_flags = AI_NUMERICHOST };
    if (getaddrinfo(host, port, &hints, &res))
        return false;
    if (ss) {
        memcpy(ss, res->ai_addr, res->ai_addrlen);
        *len = res->ai_addrlen;
    }
    freeaddrinfo(res);
    return true;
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

static bool is_list(enum type t)
{
    return t == FPRS || t == PEERS || t == PATHS || t == ADDRS || t == LISTENS;
}

bool fk_conf_set(struct fk_conf *c, const char *key, const char *value, bool append,
                 char *err, size_t errlen)
{
    const struct directive *d = lookup(key);
    if (!d) {
        snprintf(err, errlen, "unknown directive '%s'", key);
        return false;
    }
    if (append && !is_list(d->type)) {
        snprintf(err, errlen, "'%s' is not a list: '+=' does not apply", key);
        return false;
    }
    if (append && !*value) {
        snprintf(err, errlen, "'%s +=' needs a value", key);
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
    case LEVEL: {
        int l = fk_level_parse(value);
        if (l < 0)
            goto bad;
        *(int *)f = l;
        return true;
    }
    case STRING:
        free(*(char **)f);
        *(char **)f = xstrdup(value);
        return true;
    case FPR:
        if (!*value) {
            ((struct fk_fpr *)f)->len = 0;
            return true;
        }
        if (!fk_fpr_parse(value, f))
            goto bad;
        return true;
    case FPRS: {
        struct fk_fprlist *l = f;
        if (!append) { /* '=' replaces the list */
            free(l->v);
            l->v = NULL;
            l->n = 0;
        }
        if (!*value)
            return true;
        struct fk_fpr fpr;
        if (!fk_fpr_parse(value, &fpr))
            goto bad;
        fprlist_add(l, &fpr);
        return true;
    }
    case PEERS:
    case PATHS:
    case LISTENS:
    case ADDRS: {
        struct fk_strlist *l = f;
        if (!append) /* '=' replaces the list */
            strlist_clear(l);
        if (!*value)
            return true;
        if ((d->type == PEERS && !valid_peer(value)) || (d->type == ADDRS && !valid_addr(value))
            || (d->type == LISTENS && !fk_listen_parse(value, NULL, NULL)))
            goto bad;
        strlist_add(l, value);
        return true;
    }
    }
bad:
    snprintf(err, errlen, "'%s' is not a valid value for '%s'", value, key);
    return false;
}

/* An empty name stands for the host name. */
static void default_name(struct fk_conf *c)
{
    if (c->name && *c->name)
        return;
    char host[256] = "";
    gethostname(host, sizeof host - 1);
    /* Its full name, as hostname -f gives it: what peers can reach. */
    struct addrinfo *res = NULL, hints = { .ai_flags = AI_CANONNAME };
    if (*host && !getaddrinfo(host, NULL, &hints, &res) && res->ai_canonname && strchr(res->ai_canonname, '.'))
        snprintf(host, sizeof host, "%s", res->ai_canonname);
    if (res)
        freeaddrinfo(res);
    free(c->name);
    c->name = xstrdup(host);
}

void fk_conf_init(struct fk_conf *c)
{
    char err[256];
    memset(c, 0, sizeof *c);
    for (size_t i = 0; i < N_TABLE; i++)
        if (*table[i].def || table[i].type == STRING)
            if (!fk_conf_set(c, table[i].name, table[i].def, false, err, sizeof err))
                abort(); /* a default that does not parse is a bug */
    if (program == FK_PROGRAM_SYNC && !fk_conf_set(c, "store", FK_SYNC_STORE, false, err, sizeof err))
        abort();
    default_name(c);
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
        case LISTENS:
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
            snprintf(err, errlen, "%s:%u: expected 'directive = value' or 'list += value'", path, n);
            ok = false;
            break;
        }
        bool append = eq > s && eq[-1] == '+';
        *eq = 0;
        if (append)
            eq[-1] = 0;
        const struct directive *d = lookup(trim(s));
        if (d && (((d->flags & SERVER) && program == FK_PROGRAM_SYNC) || ((d->flags & SYNC) && program != FK_PROGRAM_SYNC))) {
            snprintf(err, errlen, "%s:%u: '%s' is %s's, not %s's", path, n, d->name,
                     program_name(program == FK_PROGRAM_SYNC ? FK_PROGRAM_FOOCKS : FK_PROGRAM_SYNC),
                     program_name(program));
            ok = false;
            break;
        }
        if (!fk_conf_set(c, trim(s), trim(eq + 1), append, why, sizeof why)) {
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
    default_name(c);
    return ok;
}

/* ----- output ----- */

/* A duration in the largest unit of date(1) that divides it. */
static void print_duration(FILE *out, int64_t v)
{
    for (size_t i = sizeof units / sizeof *units; i-- > 0;) {
        if (v % units[i].seconds || (v == 0 && units[i].seconds != 1))
            continue;
        int64_t n = v / units[i].seconds;
        const char *u = units[i].unit;
        if (!strcmp(u, "sec"))
            u = "second";
        else if (!strcmp(u, "min"))
            u = "minute";
        fprintf(out, "%lld %s%s", (long long)n, u, n == 1 ? "" : "s");
        return;
    }
}

static void print_fpr(FILE *out, const struct fk_fpr *f)
{
    for (size_t i = 0; i < f->len; i++)
        fprintf(out, "%s%02X", i && i % 2 == 0 ? (i == f->len / 2 ? "  " : " ") : "", f->b[i]);
}

static bool wanted(const char *const *keys, size_t n_keys, const char *name);

void fk_conf_print(const struct fk_conf *c, const char *const *keys, size_t n_keys, FILE *out)
{
    for (size_t i = 0; i < N_TABLE; i++) {
        const struct directive *d = &table[i];
        if (!wanted(keys, n_keys, d->name) || !for_me(d))
            continue;
        const void *f = cfield(c, d);
        switch (d->type) {
        case BOOL:
            fprintf(out, "%s = %s\n", d->name, *(const bool *)f ? "true" : "false");
            break;
        case UINT:
            fprintf(out, "%s = %u\n", d->name, *(const unsigned *)f);
            break;
        case DURATION:
            fprintf(out, "%s = ", d->name);
            print_duration(out, *(const int64_t *)f);
            fputc('\n', out);
            break;
        case LEVEL:
            fprintf(out, "%s = %s\n", d->name, fk_level_name(*(const int *)f));
            break;
        case STRING:
            fprintf(out, "%s = %s\n", d->name, *(char *const *)f ? *(char *const *)f : "");
            break;
        case FPR:
            fprintf(out, "%s =%s", d->name, ((const struct fk_fpr *)f)->len ? " " : "");
            print_fpr(out, f);
            fputc('\n', out);
            break;
        case FPRS: {
            const struct fk_fprlist *l = f;
            if (!l->n)
                fprintf(out, "%s =\n", d->name);
            for (size_t k = 0; k < l->n; k++) {
                fprintf(out, "%s %s ", d->name, k ? "+=" : "=");
                print_fpr(out, &l->v[k]);
                fputc('\n', out);
            }
            break;
        }
        case PEERS:
        case PATHS:
        case LISTENS:
        case ADDRS: {
            const struct fk_strlist *l = f;
            if (!l->n)
                fprintf(out, "%s =\n", d->name);
            for (size_t k = 0; k < l->n; k++)
                fprintf(out, "%s %s %s\n", d->name, k ? "+=" : "=", l->v[k]);
            break;
        }
        }
    }
}

bool fk_conf_known(const char *name)
{
    return lookup(name) != NULL;
}

/* TEXT, line by line, behind "# ". */
static void comment(FILE *out, const char *text)
{
    for (const char *p = text; *p;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        fprintf(out, "# %.*s\n", (int)len, p);
        p += len + (nl ? 1 : 0);
    }
}

void fk_conf_reference(FILE *out)
{
    fprintf(out,
            "# %s configuration: every directive, its default and what it does.\n"
            "#\n"
            "# This file changes nothing: every line is commented, and foocks has\n"
            "# these defaults without it. To change one, write it in a file of your\n"
            "# own in this directory, e.g. 50-site.conf: the files *.conf of\n"
            "# %s are read in the byte order of their names, and\n"
            "# a later line replaces an earlier one.\n"
            "#\n"
            "#   directive = value      sets it; for a list, replaces the whole list\n"
            "#   directive =            empties a list\n"
            "#   directive += value     adds to a list\n"
            "#\n"
            "# Durations as date(1) writes them: \"2 months\", \"24 hours\",\n"
            "# \"1 hour 30 minutes\" (second, minute, hour, day, week, fortnight,\n"
            "# month = 30 days, year = 365 days). An unknown directive or a bad value\n"
            "# stops %s, naming the file and the line.\n",
            program == FK_PROGRAM_SYNC ? "foocks-sync" : "foocks",
            program == FK_PROGRAM_SYNC ? FK_SYNC_CONF_DIR : FK_CONF_DIR,
            program == FK_PROGRAM_SYNC ? "foocks-sync" : "foocks");
    if (program != FK_PROGRAM_SYNC)
        fprintf(out, "#\n"
                     "# The specification (SPEC), which the comments below refer to:\n"
                     "# %s/spec.html, also served by foocksd at /spec.html.\n",
                FOOCKS_HTML);
    const char *section = NULL; /* the heading not printed yet */
    for (size_t i = 0; i < N_TABLE; i++) {
        const struct directive *d = &table[i];
        for (size_t k = 0; k < sizeof sections / sizeof *sections; k++)
            if (!strcmp(sections[k].first, d->name))
                section = sections[k].title;
        if (!for_me(d))
            continue;
        if (section) {
            fprintf(out, "\n\n# ----- %s -----\n", section);
            section = NULL;
        }
        for (size_t k = 0; k < sizeof notes / sizeof *notes; k++)
            if (!strcmp(notes[k].before, d->name)) {
                fputc('\n', out);
                comment(out, notes[k].text);
            }
        fputc('\n', out);
        comment(out, d->help);
        const char *def = program == FK_PROGRAM_SYNC && !strcmp(d->name, "store") ? FK_SYNC_STORE : d->def;
        fprintf(out, "#%s =%s%s\n", d->name, *def ? " " : "", def);
    }
}

static void json_fpr(FILE *out, const struct fk_fpr *f)
{
    fputc('"', out);
    for (size_t i = 0; i < f->len; i++)
        fprintf(out, "%02X", f->b[i]);
    fputc('"', out);
}

static bool wanted(const char *const *keys, size_t n_keys, const char *name)
{
    if (!n_keys)
        return true;
    for (size_t i = 0; i < n_keys; i++)
        if (!strcmp(keys[i], name))
            return true;
    return false;
}

void fk_conf_json(const struct fk_conf *c, const char *const *keys, size_t n_keys, bool describe,
                  FILE *out)
{
    bool first = true;
    fputc('{', out);
    for (size_t i = 0; i < N_TABLE; i++) {
        const struct directive *d = &table[i];
        if ((d->flags & LOCAL) || !wanted(keys, n_keys, d->name))
            continue;
        fprintf(out, "%s\n  ", first ? "" : ",");
        first = false;
        fk_json_string(out, d->name);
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
        case LEVEL:
            fk_json_string(out, fk_level_name(*(const int *)f));
            break;
        case STRING:
            fk_json_string(out, *(char *const *)f ? *(char *const *)f : "");
            break;
        case FPR:
            if (((const struct fk_fpr *)f)->len)
                json_fpr(out, f);
            else
                fputs("\"\"", out);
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
        case LISTENS:
        case ADDRS: {
            const struct fk_strlist *l = f;
            fputc('[', out);
            for (size_t k = 0; k < l->n; k++) {
                if (k)
                    fputs(", ", out);
                fk_json_string(out, l->v[k]);
            }
            fputc(']', out);
            break;
        }
        }
        if (describe) {
            fputs(", \"unit\": ", out);
            fk_json_string(out, d->type == DURATION ? "seconds" : "");
            fputs(", \"description\": ", out);
            fk_json_string(out, d->help);
            fputc('}', out);
        }
    }
    fputs(first ? "}\n" : "\n}\n", out);
}

bool fk_peer_parse(const char *url, char *host, size_t hostlen, char *base, size_t baselen)
{
    bool tls = !strncmp(url, "hkps://", 7);
    const char *h = url + (tls ? 7 : 6);
    const char *end, *port = NULL;
    if (*h == '[') {
        end = strchr(h, ']');
        if (!end)
            return false;
        snprintf(host, hostlen, "%.*s", (int)(end - h - 1), h + 1);
        if (end[1] == ':')
            port = end + 2;
    } else {
        end = h + strcspn(h, ":");
        snprintf(host, hostlen, "%.*s", (int)(end - h), h);
        if (*end == ':')
            port = end + 1;
    }
    for (char *p = host; *p; p++)
        *p = (char)tolower((unsigned char)*p);
    bool v6 = strchr(host, ':') != NULL;
    snprintf(base, baselen, "%s://%s%s%s:%s", tls ? "https" : "http", v6 ? "[" : "", host, v6 ? "]" : "",
             port ? port : tls ? "443" : "11371");
    return true;
}

void fk_conf_rules(const struct fk_conf *c, struct fk_rules *r)
{
    fk_rules_default(r);
    r->pgpid_only = c->pgpid_only;
    r->accept_sha1 = c->accept_sha1;
    r->expired_certifiers_count = c->expired_certifiers_count;
    r->max_depth = c->max_depth;
    r->max_certs_per_uid = c->max_certs_per_uid;
    r->max_uids = c->max_uids_per_cert;
    r->max_attributes = c->max_attributes_per_cert;
    r->max_packet_size = c->max_packet_size;
    r->max_attribute_size = c->max_attribute_size;
    r->roots = c->root_fpr.v;
    r->n_roots = c->root_fpr.n;
    r->unlinked_retention = c->unlinked_retention;
    r->revoked_retention = c->revoked_retention;
    r->expired_retention = c->expired_retention;
    r->broken_retention = c->broken_retention;
    r->log_retention = c->log_retention;
    r->assumed_validity = c->assumed_validity;
}

bool fk_conf_blocklist(const struct fk_conf *c, struct fk_fprlist *out, char *err, size_t errlen)
{
    out->v = NULL;
    out->n = 0;
    for (size_t i = 0; i < c->blocklist.n; i++) {
        FILE *f = fopen(c->blocklist.v[i], "r");
        if (!f) {
            snprintf(err, errlen, "%s: %s", c->blocklist.v[i], strerror(errno));
            free(out->v);
            out->v = NULL;
            out->n = 0;
            return false;
        }
        char line[256];
        while (fgets(line, sizeof line, f)) {
            char *s = trim(line);
            struct fk_fpr fpr;
            if (*s && *s != '#' && fk_fpr_parse(s, &fpr))
                fprlist_add(out, &fpr);
        }
        fclose(f);
    }
    return true;
}
