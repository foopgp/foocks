/* foocks-sync - a store kept as a key server serves it (SPEC.md § 9.4).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * One run: follow the server from where the last run stopped (its journal,
 * its fingerprint tree the first time or after a gap), take in what
 * changed under the local rules, and, in mirror mode, delete what it no
 * longer serves. Run it as often as wanted (a timer). Exit codes: 0 done,
 * 1 failed, 2 bad usage.
 */
#include "conf.h"
#include "follow.h"
#include "store.h"

#include <curl/curl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct sync {
    struct fk_store *store;
    const struct fk_rules *rules;
    const fsq_policy *policy;
};

static long take(void *ctx, const char *armored, size_t len)
{
    struct sync *x = ctx;
    return fk_store_submit(x->store, x->rules, x->policy, time(NULL), (const uint8_t *)armored, len, NULL, NULL);
}

static void drop(void *ctx, const struct fk_fpr *fpr)
{
    struct sync *x = ctx;
    fk_store_forget(x->store, x->rules, fpr, time(NULL), "mirror");
}

static void help(void)
{
    printf("Usage: foocks-sync [OPTIONS]\n"
           "Keep a store of certificates as a foocks key server serves it: one run\n"
           "follows the server from where the last one stopped, takes in what\n"
           "changed under the local rules and, in mirror mode, deletes what the\n"
           "server no longer serves. The store may be a GnuPG keyring\n"
           "(keybox:~/.gnupg/pubring.kbx) or Sequoia's certificate directory.\n"
           "\n"
           "OPTIONS:\n"
           "  -c, --conf DIR    Configuration directory - Default: ~/.config/foocks-sync/conf.d\n"
           "                    when it exists and the user is not root, else %s\n"
           "      --reference   Print every directive, commented, with its default\n"
           "  -h, --help        Print this help\n"
           "  -V, --version     Print the version\n",
           FK_SYNC_CONF_DIR);
}

/* The user's directory under XDG_<KIND>_HOME (or ~/FALLBACK), or "". */
static void xdg(const char *kind, const char *fallback, const char *sub, char *out, size_t len)
{
    char var[32];
    snprintf(var, sizeof var, "XDG_%s_HOME", kind);
    const char *base = getenv(var), *home = getenv("HOME");
    if (base && *base)
        snprintf(out, len, "%s/%s", base, sub);
    else if (home && *home)
        snprintf(out, len, "%s/%s/%s", home, fallback, sub);
    else
        *out = 0;
}

static void mkdirs(const char *dir)
{
    char p[4200];
    snprintf(p, sizeof p, "%s", dir);
    for (char *s = p + 1; *s; s++)
        if (*s == '/') {
            *s = 0;
            mkdir(p, 0700);
            *s = '/';
        }
    mkdir(p, 0700);
}

int main(int argc, char **argv)
{
    const char *conf_dir = NULL;
    bool reference = false;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "-c") || !strcmp(a, "--conf")) {
            if (++i == argc) {
                fprintf(stderr, "foocks-sync: Error: Option '%s' needs a value.\n", a);
                return 2;
            }
            conf_dir = argv[i];
        } else if (!strcmp(a, "--reference")) {
            reference = true;
        } else if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
            help();
            return 0;
        } else if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
            printf("foocks-sync %s\n", FOOCKS_VERSION);
            return 0;
        } else {
            fprintf(stderr, "foocks-sync: Error: Unrecognized option '%s'.\nTry 'foocks-sync --help'.\n", a);
            return 2;
        }
    }
    fk_conf_program(FK_PROGRAM_SYNC);
    if (reference) {
        fk_conf_reference(stdout);
        return 0;
    }

    /* A user's own run: their configuration, their store. */
    bool user = geteuid() != 0;
    char user_conf[4200] = "", user_data[4200] = "";
    if (user) {
        xdg("CONFIG", ".config", "foocks-sync/conf.d", user_conf, sizeof user_conf);
        xdg("DATA", ".local/share", "foocks-sync", user_data, sizeof user_data);
    }
    struct stat st;
    if (!conf_dir)
        conf_dir = *user_conf && !stat(user_conf, &st) && S_ISDIR(st.st_mode) ? user_conf : FK_SYNC_CONF_DIR;

    struct fk_conf conf;
    char err[1024];
    fk_conf_init(&conf);
    char store_default[4300];
    snprintf(store_default, sizeof store_default, "sqlite:%s/foocks.db",
             *user_data ? user_data : "/var/lib/foocks-sync");
    if (*user_data)
        fk_conf_set(&conf, "store", store_default, false, err, sizeof err);
    struct fk_fprlist blocked = { 0 };
    if (!fk_conf_load_dir(&conf, conf_dir, err, sizeof err) || !fk_conf_blocklist(&conf, &blocked, err, sizeof err)) {
        fprintf(stderr, "foocks-sync: Error: %s\n", err);
        return 1;
    }
    char host[256], base[300];
    if (!*conf.server || !fk_peer_parse(conf.server, host, sizeof host, base, sizeof base)) {
        fprintf(stderr, "foocks-sync: Error: server: %s (hkps://HOST[:PORT] or hkp://HOST[:PORT], in %s)\n",
                *conf.server ? "not a key server's address" : "none given", conf_dir);
        return 1;
    }
    bool mirror = !strcmp(conf.mode, "mirror");
    if (!mirror && strcmp(conf.mode, "merge")) {
        fprintf(stderr, "foocks-sync: Error: mode: '%s', expected merge or mirror\n", conf.mode);
        return 1;
    }
    if (!strcmp(store_default, conf.store) && *user_data)
        mkdirs(user_data);

    struct fk_rules rules;
    fk_conf_rules(&conf, &rules);
    rules.blocked = blocked.v;
    rules.n_blocked = blocked.n;
    fsq_policy *policy = fsq_policy_new(conf.accept_sha1);
    struct fk_store *store = fk_store_open(conf.store, err, sizeof err);
    if (!store) {
        fprintf(stderr, "foocks-sync: Error: %s\n", err);
        return 1;
    }
    fk_store_set_merge(store, !mirror);
    /* A mirror deletes what the server does not serve: what the backend
     * holds that the index does not know yet (a keyring's own
     * certificates) is read first, to be compared too. */
    if (mirror && fk_store_sync(store, &rules, policy, time(NULL), NULL, NULL) < 0) {
        fprintf(stderr, "foocks-sync: Error: %s: cannot be read\n", conf.store);
        fk_store_close(store);
        return 1;
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);
    struct sync x = { store, &rules, policy };
    struct fk_follow f = { .store = store, .source = host, .base = base, .take = take, .ctx = &x,
                           .mirror = mirror, .drop = drop, .patient = true, .who = "foocks-sync" };
    struct fk_follow_result r;
    bool ok = fk_follow(&f, &r, err, sizeof err);
    if (ok)
        printf("foocks-sync: %s: %ld certificates fetched, %ld changed here, %ld deleted%s\n", host, r.fetched,
               r.changed, r.dropped, r.walked ? " (trees compared)" : "");
    else
        fprintf(stderr, "foocks-sync: Error: %s: %s\n", host, err);
    curl_global_cleanup();
    fk_store_close(store);
    fsq_policy_free(policy);
    free(blocked.v);
    fk_conf_free(&conf);
    return ok ? 0 : 1;
}
