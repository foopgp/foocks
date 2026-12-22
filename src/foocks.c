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
#include "util.h"

#include <ctype.h>
#include <time.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>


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
    fk_store_set_log_level(x->store, x->conf.log_level);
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
           "delete the certificates unlinked past the grace period, the revoked past\n"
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

static void print_entry(void *ctx, const struct fk_log_entry *e)
{
    (void)ctx;
    char when[32];
    fk_iso_time(e->time, when);
    printf("%s\t%s\t%s\t", when, fk_level_name(e->level), e->event);
    if (e->fpr)
        print_fpr(stdout, e->fpr);
    else
        printf("-");
    printf("\t%c%s%s\n", e->status ? e->status : '-', *e->detail ? "\t" : "", e->detail);
}

static void log_help(void)
{
    printf("Usage: foocks log [OPTIONS]\n"
           "Print the journal (SPEC § 10), newest first: time (UTC), level, event,\n"
           "fingerprint, status after the event (LUERB, - when not stored), detail.\n"
           "Certificates are named by fingerprint only.\n"
           "\n"
           "OPTIONS:\n"
           "  -f, --from DATE   Newest entry: now, YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ - Default: now\n"
           "  -t, --to DATE     Oldest entry - Default: none\n"
           "  -n, --limit N     At most N entries - Default: 500\n"
           "  -l, --min-level LEVEL\n"
           "                    Only the entries at LEVEL or more serious: err, warning,\n"
           "                    notice, info, debug, or 0 to 7 - Default: debug (all)\n"
           "  -h, --help        Print this help\n");
}

static int act_log(int argc, char **argv)
{
    int64_t from = time(NULL), to = 0;
    long limit = 500;
    int min_level = FK_DEBUG;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        bool f = !strcmp(a, "-f") || !strcmp(a, "--from"), t = !strcmp(a, "-t") || !strcmp(a, "--to");
        bool n = !strcmp(a, "-n") || !strcmp(a, "--limit");
        bool l = !strcmp(a, "-l") || !strcmp(a, "--min-level");
        if (f || t || n || l) {
            if (++i == argc)
                return usage_error("log", "Option '%s' needs a value.", a);
            char *end;
            if (l && (min_level = fk_level_parse(argv[i])) < 0)
                return usage_error("log", "'%s' is not a level.", argv[i]);
            if (n && ((limit = strtol(argv[i], &end, 10)) <= 0 || *end))
                return usage_error("log", "'%s' is not a number of entries.", argv[i]);
            if ((f || t) && !fk_parse_date(argv[i], f, f ? &from : &to))
                return usage_error("log", "'%s' is not a date.", argv[i]);
        } else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            log_help();
            return 0;
        } else
            return usage_error("log", "Unrecognized option '%s'.", a);
    }
    struct ctx x;
    if (!open_all(&x))
        return 1;
    long n = fk_store_log(x.store, from, to, min_level, limit, print_entry, NULL);
    close_all(&x);
    return n < 0;
}

/* ----- get ----- */

static void get_help(void)
{
    printf("Usage: foocks get [OPTIONS] SEARCH...\n"
           "Print the certificates found, armored. SEARCH is looked for everywhere: as\n"
           "a fingerprint or a key ID, short ones too, 0x optional; as an email address,\n"
           "a whole user ID, and a part of an eid of at least 4 characters.\n"
           "\n"
           "OPTIONS:\n"
           "  -H, --hkp         Search as foocksd's search= does: 0x and a long key ID or\n"
           "                    a fingerprint, or text; short key IDs refused\n"
           "  -h, --help        Print this help\n");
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
    bool hkp = false;
    for (; i < argc && argv[i][0] == '-'; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            get_help();
            return 0;
        } else if (!strcmp(a, "-H") || !strcmp(a, "--hkp")) {
            hkp = true;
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
        uint8_t *data = NULL;
        size_t dlen = 0, n = 0;
        struct fk_fpr found[100];
        if (hkp) {
            const char *why = NULL;
            if (fk_store_resolve(x.store, argv[i], found, 64, &n, &why)) {
                fprintf(stderr, "foocks: Error: '%s': %s.\n", argv[i], why);
                rc = 1;
                continue;
            }
        } else {
            bool over = false;
            n = fk_store_find_any(x.store, argv[i], found, 100, &over);
            if (over)
                fprintf(stderr, "foocks: Warning: More than %d certificates match '%s': the first only.\n",
                        100, argv[i]);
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

/* The bash completion, emitted by the program it completes, as pgpid and
 * the bl-* libraries do: what is installed under
 * /usr/share/bash-completion/completions/ only asks for it, so the two
 * never drift apart. The actions come from the table above; the options
 * from each action's own help, and the directives from conf --reference,
 * when the script is sourced (on first use of foocks in a shell). */
static void completion(void)
{
    printf("# Generated by `foocks --bash-completion`. Do not edit.\n"
           "_foocks_actions='");
    for (size_t i = 0; i < sizeof actions / sizeof *actions; i++)
        printf("%s%s", i ? " " : "", actions[i].name);
    printf("'\n"
           "declare -A _foocks_options=()\n"
           "for _a in $_foocks_actions ; do\n"
           "    _foocks_options[$_a]=$(foocks \"$_a\" --help 2>/dev/null \\\n"
           "        | sed --silent --regexp-extended 's/.*[ ,](--[a-z0-9-]+).*/\\1/p' \\\n"
           "        | sort --unique | tr '\\n' ' ')\n"
           "done\n"
           "unset _a\n"
           "_foocks_directives=$(foocks conf --reference 2>/dev/null \\\n"
           "    | sed --silent --regexp-extended 's/^#?([a-z0-9_]+) *[+]?=.*/\\1/p' | sort --unique)\n"
           "\n"
           "_foocks_completion()\n"
           "{\n"
           "    local cur prev action word\n"
           "    COMPREPLY=()\n"
           "    cur=${COMP_WORDS[COMP_CWORD]}\n"
           "    prev=${COMP_WORDS[COMP_CWORD-1]}\n"
           "\n"
           "    case $prev in\n"
           "        -c|--conf)\n"
           "            COMPREPLY=( $(compgen -A directory -- \"$cur\") )\n"
           "            return 0 ;;\n"
           "        -l|--min-level)\n"
           "            COMPREPLY=( $(compgen -W 'err warning notice info debug' -- \"$cur\") )\n"
           "            return 0 ;;\n"
           "        -f|--from|-t|--to|-n|--limit|-h|--help|-V|--version)\n"
           "            return 0 ;;\n"
           "    esac\n"
           "\n"
           "    # Which action was already named, if any.\n"
           "    action=\"\"\n"
           "    for word in \"${COMP_WORDS[@]:1:COMP_CWORD-1}\" ; do\n"
           "        case \" $_foocks_actions \" in\n"
           "            *\" $word \"*) action=$word ; break ;;\n"
           "        esac\n"
           "    done\n"
           "\n"
           "    if [[ $cur == -* ]] ; then\n"
           "        # No action named yet: the global options are all there is.\n"
           "        if [[ $action ]] ; then\n"
           "            COMPREPLY=( $(compgen -W \"${_foocks_options[$action]}\" -- \"$cur\") )\n"
           "        else\n"
           "            COMPREPLY=( $(compgen -W '--conf --help --version' -- \"$cur\") )\n"
           "        fi\n"
           "        return 0\n"
           "    fi\n"
           "    case $action in\n"
           "        '') COMPREPLY=( $(compgen -W \"$_foocks_actions\" -- \"$cur\") ) ;;\n"
           "        conf) COMPREPLY=( $(compgen -W \"$_foocks_directives\" -- \"$cur\") ) ;;\n"
           "        import) compopt -o filenames 2>/dev/null ; COMPREPLY=( $(compgen -f -- \"$cur\") ) ;;\n"
           "    esac\n"
           "    return 0\n"
           "}\n"
           "complete -F _foocks_completion foocks\n");
}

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
           "      --bash-completion\n"
           "                   Print the bash completion script\n"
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
            printf("foocks %s\n", FOOCKS_VERSION);
            return 0;
        } else if (!strcmp(a, "--bash-completion")) {
            completion();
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
