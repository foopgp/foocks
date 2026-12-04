/* foocks - the command line of the key server (SPEC.md § 11).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * foocks [GLOBAL OPTIONS] ACTION [OPTIONS] [ARGS]. One action does one
 * thing; what every action shares (the configuration directory) is global.
 * Exit codes: 0 done, 1 failed, 2 bad usage.
 */
#include "conf.h"
#include "store.h"

#include <ctype.h>
#include <time.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VERSION "0.0.1"

static const char *conf_dir = FK_CONF_DIR;

static int usage_error(const char *action, const char *fmt, const char *arg)
{
    fprintf(stderr, "foocks: Error: ");
    fprintf(stderr, fmt, arg);
    fprintf(stderr, "\nTry 'foocks %s%s--help' for more information.\n", action ? action : "",
            action ? " " : "");
    return 2;
}

static bool load(struct fk_conf *c)
{
    char err[1024];
    fk_conf_init(c);
    if (fk_conf_load_dir(c, conf_dir, err, sizeof err))
        return true;
    fprintf(stderr, "foocks: Error: %s\n", err);
    fk_conf_free(c);
    return false;
}

/* ----- conf ----- */

static void conf_help(void)
{
    printf("Usage: foocks conf [OPTIONS] [DIRECTIVE]...\n"
           "Print the configuration in force, every directive or those named.\n"
           "\n"
           "OPTIONS:\n"
           "  -r, --reference   Print every directive, its default and what it does, commented\n"
           "                    (the file 000-default.conf)\n"
           "  -j, --json        Print as /pks/conf serves it: JSON, without what is secret or local\n"
           "  -d, --describe    With --json, add the description of each directive\n"
           "  -h, --help        Print this help\n");
}

static int act_conf(int argc, char **argv)
{
    bool reference = false, json = false, describe = false;
    int i = 1;
    for (; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-r") || !strcmp(a, "--reference"))
            reference = true;
        else if (!strcmp(a, "-j") || !strcmp(a, "--json"))
            json = true;
        else if (!strcmp(a, "-d") || !strcmp(a, "--describe"))
            describe = true;
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            conf_help();
            return 0;
        } else if (!strcmp(a, "--")) {
            i++;
            break;
        } else if (a[0] == '-')
            return usage_error("conf", "Unrecognized option '%s'.", a);
        else
            break;
    }
    const char *const *keys = (const char *const *)argv + i;
    size_t n_keys = (size_t)(argc - i);
    for (size_t k = 0; k < n_keys; k++)
        if (!fk_conf_known(keys[k]))
            return usage_error("conf", "Unknown directive '%s'.", keys[k]);
    if (reference) {
        fk_conf_reference(stdout);
        return 0;
    }
    struct fk_conf c;
    if (!load(&c))
        return 1;
    if (json)
        fk_conf_json(&c, keys, n_keys, describe, stdout);
    else
        fk_conf_print(&c, keys, n_keys, stdout);
    fk_conf_free(&c);
    return 0;
}

/* ----- the store, with the rules of the configuration ----- */

struct ctx {
    struct fk_conf conf;
    struct fk_rules rules;
    struct fk_fprlist blocked;
    fsq_policy *policy;
    struct fk_store *store;
};

static bool open_all(struct ctx *x)
{
    char err[1024];
    memset(x, 0, sizeof *x);
    if (!load(&x->conf))
        return false;
    if (!fk_conf_blocklist(&x->conf, &x->blocked, err, sizeof err)) {
        fprintf(stderr, "foocks: Error: %s\n", err);
        fk_conf_free(&x->conf);
        return false;
    }
    fk_conf_rules(&x->conf, &x->rules);
    x->rules.blocked = x->blocked.v;
    x->rules.n_blocked = x->blocked.n;
    x->policy = fsq_policy_new(x->conf.accept_sha1);
    x->store = fk_store_open(x->conf.store, err, sizeof err);
    if (!x->store) {
        fprintf(stderr, "foocks: Error: %s\n", err);
        fsq_policy_free(x->policy);
        free(x->blocked.v);
        fk_conf_free(&x->conf);
        return false;
    }
    return true;
}

static void close_all(struct ctx *x)
{
    fk_store_close(x->store);
    fsq_policy_free(x->policy);
    free(x->blocked.v);
    fk_conf_free(&x->conf);
}

static void print_fpr(FILE *out, const struct fk_fpr *f)
{
    for (size_t i = 0; i < f->len; i++)
        fprintf(out, "%02X", f->b[i]);
}

static uint8_t *read_all(FILE *f, size_t *len)
{
    uint8_t *buf = NULL;
    size_t size = 0, n;
    *len = 0;
    do {
        if (*len == size && !(buf = realloc(buf, size = size ? 2 * size : 1 << 20)))
            abort();
        n = fread(buf + *len, 1, size - *len, f);
        *len += n;
    } while (n > 0);
    return buf;
}

/* ----- import ----- */

struct tally {
    long n[7];
    bool verbose;
};

static void report(void *ctx, const struct fk_fpr *fpr, enum fk_outcome o, const char *why)
{
    struct tally *t = ctx;
    t->n[o]++;
    if (!t->verbose)
        return;
    if (fpr)
        print_fpr(stdout, fpr);
    else
        printf("-");
    printf("\t%s%s%s\n", fk_outcome_name(o), why && *why ? "\t" : "", why ? why : "");
}

static void import_help(void)
{
    printf("Usage: foocks import [OPTIONS] [FILE]...\n"
           "Submit the certificates of each FILE (binary or armored; standard input\n"
           "without FILE) to the store, as a submission would (SPEC § 4).\n"
           "\n"
           "OPTIONS:\n"
           "  -v, --verbose     One line per certificate: fingerprint, outcome, why\n"
           "  -h, --help        Print this help\n");
}

static int act_import(int argc, char **argv)
{
    struct tally t = { 0 };
    int i = 1;
    for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-v") || !strcmp(a, "--verbose"))
            t.verbose = true;
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            import_help();
            return 0;
        } else if (!strcmp(a, "--")) {
            i++;
            break;
        } else
            return usage_error("import", "Unrecognized option '%s'.", a);
    }
    struct ctx x;
    if (!open_all(&x))
        return 1;
    int rc = 0;
    for (int k = i; k < argc || k == i; k++) {
        FILE *f = k < argc && strcmp(argv[k], "-") ? fopen(argv[k], "rb") : stdin;
        if (!f) {
            perror(argv[k]);
            rc = 1;
            continue;
        }
        size_t len;
        uint8_t *data = read_all(f, &len);
        if (f != stdin)
            fclose(f);
        if (fk_store_submit(x.store, &x.rules, x.policy, time(NULL), data, len, report, &t) < 0)
            rc = 1;
        free(data);
        if (k >= argc)
            break;
    }
    printf("new %ld, updated %ld, unchanged %ld, refused %ld, failed %ld\n", t.n[FK_NEW], t.n[FK_UPDATED],
           t.n[FK_UNCHANGED], t.n[FK_REFUSED], t.n[FK_FAILED]);
    close_all(&x);
    return rc;
}

/* ----- sync ----- */

static void sync_help(void)
{
    printf("Usage: foocks sync [OPTIONS]\n"
           "Read the whole backend (certd, keybox): what other programs (sq, gpg) added\n"
           "or changed there is judged as a submission, what they removed is removed.\n"
           "The first time a backend is used, it receives every certificate instead.\n"
           "\n"
           "OPTIONS:\n"
           "  -v, --verbose     One line per certificate: fingerprint, outcome, why\n"
           "  -h, --help        Print this help\n");
}

static int act_sync(int argc, char **argv)
{
    struct tally t = { 0 };
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-v") || !strcmp(a, "--verbose"))
            t.verbose = true;
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            sync_help();
            return 0;
        } else
            return usage_error("sync", "Unrecognized option '%s'.", a);
    }
    struct ctx x;
    if (!open_all(&x))
        return 1;
    long n = fk_store_sync(x.store, &x.rules, x.policy, time(NULL), report, &t);
    printf("new %ld, updated %ld, unchanged %ld, refused %ld, failed %ld, removed %ld\n", t.n[FK_NEW],
           t.n[FK_UPDATED], t.n[FK_UNCHANGED], t.n[FK_REFUSED], t.n[FK_FAILED], t.n[FK_REMOVED]);
    close_all(&x);
    return n < 0;
}

/* ----- clean ----- */

static void clean_help(void)
{
    printf("Usage: foocks clean [OPTIONS]\n"
           "A cleaning run (SPEC § 5.2): read back what other programs changed in the\n"
           "backend, judge everything again if the rules changed, drop the\n"
           "certifications whose issuer did not come within the grace period, then\n"
           "delete the certificates unreachable past the grace period, the revoked past\n"
           "revoked_retention, the expired past expired_retention.\n"
           "\n"
           "OPTIONS:\n"
           "  -v, --verbose     One line per certificate deleted: fingerprint, why\n"
           "  -h, --help        Print this help\n");
}

static int act_clean(int argc, char **argv)
{
    struct tally t = { 0 };
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-v") || !strcmp(a, "--verbose"))
            t.verbose = true;
        else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            clean_help();
            return 0;
        } else
            return usage_error("clean", "Unrecognized option '%s'.", a);
    }
    struct ctx x;
    if (!open_all(&x))
        return 1;
    int64_t now = time(NULL);
    long synced = fk_store_sync(x.store, &x.rules, x.policy, now, t.verbose ? report : NULL, &t);
    long deleted = synced < 0 ? -1 : fk_store_clean(x.store, &x.rules, x.policy, now, report, &t);
    printf("deleted %ld\n", t.n[FK_DELETED]);
    close_all(&x);
    return deleted < 0;
}

/* ----- log ----- */

/* Days from 1970-01-01 to Y-M-D (proleptic Gregorian). */
static int64_t days_from_civil(int64_t y, int m, int d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400;
    int64_t doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    int64_t doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}

/* "now", YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (UTC). */
static bool parse_date(const char *s, int64_t *out)
{
    int y, mo, d, h = 0, mi = 0, se = 0, n = 0;
    if (!strcmp(s, "now")) {
        *out = time(NULL);
        return true;
    }
    if (sscanf(s, "%4d-%2d-%2d%n", &y, &mo, &d, &n) != 3)
        return false;
    if (s[n] == 'T') {
        int k = 0;
        if (sscanf(s + n, "T%2d:%2d:%2dZ%n", &h, &mi, &se, &k) != 3 || !k || s[n + k])
            return false;
    } else if (s[n]) {
        return false;
    }
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || se > 60)
        return false;
    *out = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se;
    return true;
}

static void iso_time(int64_t t, char out[32])
{
    time_t tt = (time_t)t;
    struct tm tm;
    gmtime_r(&tt, &tm);
    strftime(out, 32, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

static void print_entry(void *ctx, int64_t seq, int64_t t, const char *event, const struct fk_fpr *fpr,
                        const char *detail)
{
    (void)ctx;
    (void)seq;
    char when[32];
    iso_time(t, when);
    printf("%s\t%s\t", when, event);
    if (fpr)
        print_fpr(stdout, fpr);
    else
        printf("-");
    printf("%s%s\n", *detail ? "\t" : "", detail);
}

static void log_help(void)
{
    printf("Usage: foocks log [OPTIONS]\n"
           "Print the journal (SPEC § 10), newest first: time (UTC), event,\n"
           "fingerprint, detail. Certificates are named by fingerprint only.\n"
           "\n"
           "OPTIONS:\n"
           "  -f, --from DATE   Newest entry: now, YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ - Default: now\n"
           "  -t, --to DATE     Oldest entry - Default: none\n"
           "  -n, --limit N     At most N entries - Default: 500\n"
           "  -h, --help        Print this help\n");
}

static int act_log(int argc, char **argv)
{
    int64_t from = time(NULL), to = 0;
    long limit = 500;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        bool f = !strcmp(a, "-f") || !strcmp(a, "--from"), t = !strcmp(a, "-t") || !strcmp(a, "--to");
        bool n = !strcmp(a, "-n") || !strcmp(a, "--limit");
        if (f || t || n) {
            if (++i == argc)
                return usage_error("log", "Option '%s' needs a value.", a);
            char *end;
            if (n && ((limit = strtol(argv[i], &end, 10)) <= 0 || *end))
                return usage_error("log", "'%s' is not a number of entries.", argv[i]);
            if ((f || t) && !parse_date(argv[i], f ? &from : &to))
                return usage_error("log", "'%s' is not a date.", argv[i]);
            if (f && strchr(argv[i], 'T') == NULL && strcmp(argv[i], "now"))
                from += 86399; /* a day given: up to its end */
        } else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            log_help();
            return 0;
        } else
            return usage_error("log", "Unrecognized option '%s'.", a);
    }
    struct ctx x;
    if (!open_all(&x))
        return 1;
    long n = fk_store_log(x.store, from, to, limit, print_entry, NULL);
    close_all(&x);
    return n < 0;
}

/* ----- get ----- */

static void get_help(void)
{
    printf("Usage: foocks get [OPTIONS] SEARCH...\n"
           "Print the certificates found, armored. SEARCH: a fingerprint or key ID\n"
           "(0x optional), an email address, an eid, or a name (FN:).\n"
           "\n"
           "OPTIONS:\n"
           "  -h, --help        Print this help\n");
}

static bool hex_id(const char *s, uint8_t *out, size_t *len)
{
    if (!strncmp(s, "0x", 2) || !strncmp(s, "0X", 2))
        s += 2;
    size_t n = strlen(s);
    if (n != 16 && n != 40 && n != 64)
        return false;
    for (size_t i = 0; i < n; i += 2) {
        if (!isxdigit((unsigned char)s[i]) || !isxdigit((unsigned char)s[i + 1]))
            return false;
        char b[3] = { s[i], s[i + 1], 0 };
        out[i / 2] = (uint8_t)strtoul(b, NULL, 16);
    }
    *len = n / 2;
    return true;
}

struct firstcert {
    fsq_cert *c;
};

static void first_cert(void *ctx, fsq_cert *c, const char *e)
{
    struct firstcert *f = ctx;
    (void)e;
    if (c && !f->c)
        f->c = c;
    else if (c)
        fsq_cert_free(c);
}

static bool print_armored(const uint8_t *data, size_t len)
{
    struct firstcert f = { NULL };
    fsq_parse(data, len, first_cert, &f);
    uint8_t *out = NULL;
    size_t olen = 0;
    bool ok = f.c && !fsq_cert_serialize(f.c, 1, &out, &olen) && fwrite(out, 1, olen, stdout) == olen;
    fsq_bytes_free(out, olen);
    fsq_cert_free(f.c);
    return ok;
}

static int act_get(int argc, char **argv)
{
    int i = 1;
    for (; i < argc && argv[i][0] == '-'; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            get_help();
            return 0;
        } else if (!strcmp(a, "--")) {
            i++;
            break;
        } else
            return usage_error("get", "Unrecognized option '%s'.", a);
    }
    if (i == argc)
        return usage_error("get", "%s", "Nothing to search for.");
    struct ctx x;
    if (!open_all(&x))
        return 1;
    int rc = 0;
    for (; i < argc; i++) {
        uint8_t id[32], *data = NULL;
        size_t len = 0, dlen = 0, n = 0;
        struct fk_fpr found[100];
        if (hex_id(argv[i], id, &len)) {
            if (fk_store_get(x.store, id, len, &data, &dlen)) {
                print_armored(data, dlen);
                free(data);
                continue;
            }
        } else if (strchr(argv[i], '@')) {
            n = fk_store_search(x.store, FK_IDENT_EMAIL, argv[i], found, 100);
        } else {
            n = fk_store_search(x.store, FK_IDENT_EID, argv[i], found, 100);
            if (!n)
                n = fk_store_search(x.store, FK_IDENT_FN, argv[i], found, 100);
        }
        for (size_t k = 0; k < n; k++)
            if (fk_store_get(x.store, found[k].b, found[k].len, &data, &dlen)) {
                print_armored(data, dlen);
                free(data);
            }
        if (!n) {
            fprintf(stderr, "foocks: Notice: Nothing found for '%s'.\n", argv[i]);
            rc = 1;
        }
    }
    close_all(&x);
    return rc;
}

/* ----- main ----- */

static const struct {
    const char *name;
    int (*run)(int argc, char **argv);
    const char *what;
} actions[] = {
    { "conf", act_conf, "Print the configuration, or the reference of every directive" },
    { "import", act_import, "Submit certificates from files to the store" },
    { "get", act_get, "Print certificates from the store, armored" },
    { "sync", act_sync, "Read back what other programs changed in the backend" },
    { "clean", act_clean, "Delete what the rules no longer keep (a cleaning run)" },
    { "log", act_log, "Print the journal, newest first" },
};

static void help(void)
{
    printf("Usage: foocks [GLOBAL OPTIONS] ACTION [OPTIONS] [ARGS]\n"
           "The command line of foocks, certificate and key server.\n"
           "\n"
           "ACTIONS:\n");
    for (size_t i = 0; i < sizeof actions / sizeof *actions; i++)
        printf("  %-10s %s\n", actions[i].name, actions[i].what);
    printf("\n"
           "GLOBAL OPTIONS:\n"
           "  -c, --conf DIR   Configuration directory - Default: %s\n"
           "  -h, --help       Print this help\n"
           "  -V, --version    Print the version\n"
           "\n"
           "'foocks ACTION --help' tells about one action.\n",
           FK_CONF_DIR);
}

int main(int argc, char **argv)
{
    int i = 1;
    for (; i < argc && argv[i][0] == '-'; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-c") || !strcmp(a, "--conf")) {
            if (++i == argc)
                return usage_error(NULL, "Option '%s' needs a directory.", a);
            conf_dir = argv[i];
        } else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            help();
            return 0;
        } else if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
            printf("foocks %s\n", VERSION);
            return 0;
        } else {
            return usage_error(NULL, "Unrecognized option '%s'.", a);
        }
    }
    if (i == argc)
        return usage_error(NULL, "%s", "No action given.");
    for (size_t k = 0; k < sizeof actions / sizeof *actions; k++)
        if (!strcmp(argv[i], actions[k].name))
            return actions[k].run(argc - i, argv + i);
    return usage_error(NULL, "Unknown action '%s'.", argv[i]);
}
