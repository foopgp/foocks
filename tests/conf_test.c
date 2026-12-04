/* conf_test - the configuration directory (SPEC.md § 11.1): order of the
 * files, replacement, lists and their emptying, errors, outputs.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "conf.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int bad;

#define CHECK(cond, what)                                   \
    do {                                                    \
        if (!(cond)) {                                      \
            bad++;                                          \
            printf("FAIL line %d: %s\n", __LINE__, what);   \
        }                                                   \
    } while (0)

static char dir[] = "/tmp/foocks-conf-test.XXXXXX";

static void put(const char *name, const char *text)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "w");
    if (!f) {
        perror(path);
        exit(2);
    }
    fputs(text, f);
    fclose(f);
}

static void drop(const char *name)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    unlink(path);
}

static bool load(struct fk_conf *c, char *err, size_t len)
{
    fk_conf_init(c);
    return fk_conf_load_dir(c, dir, err, len);
}

int main(void)
{
    char err[1024];
    struct fk_conf c;

    /* Defaults, and a missing directory. */
    fk_conf_init(&c);
    CHECK(fk_conf_load_dir(&c, "/nonexistent/foocks", err, sizeof err), "missing directory is no error");
    CHECK(c.max_depth == 8 && c.max_certs_per_uid == 512, "numeric defaults");
    CHECK(c.grace_period == 60 * 86400, "grace_period 2 months");
    CHECK(c.expired_retention == 2 * 365 * 86400 && c.revoked_retention == 365 * 86400, "retentions");
    CHECK(c.log_retention == 3 * 365 * 86400 && c.delete_window == 86400, "log and delete window");
    CHECK(c.rate_post == 120 && c.rate_get == 600 && c.rate_window == 900, "rates");
    CHECK(!c.pgpid_only && !c.accept_sha1 && !c.expired_certifiers_count, "booleans false");
    CHECK(c.name && *c.name, "name defaults to the host name");
    fk_conf_free(&c);

    if (!mkdtemp(dir)) {
        perror("mkdtemp");
        return 2;
    }

    /* Order, replacement, lists, emptying, ignored files. */
    put("10-base.conf",
        "# comment\n"
        "\n"
        "  max_depth = 6  \n"
        "root = 5A4C 3C2B EB86 516D 53BA  D6BF FE13 49E7 47CF 1896\n"
        "peer = hkps://ram4.foopgp.org\n"
        "peer = hkp://[2001:db8::1]:11371\n"
        "grace_period = 30 days\n");
    put("20-site.conf",
        "max_depth = 7\n"
        "peer =\n"
        "peer = hkps://keys.example.org:8443\n"
        "pgpid_only = yes\n");
    put("30-later.conf.dpkg-old", "max_depth = 1\n");
    put("README", "not = read\n");
    CHECK(load(&c, err, sizeof err), err);
    CHECK(c.max_depth == 7, "later file replaces");
    CHECK(c.root.n == 1 && c.root.v[0].len == 20 && c.root.v[0].b[0] == 0x5A, "fingerprint with spaces");
    CHECK(c.peer.n == 1 && !strcmp(c.peer.v[0], "hkps://keys.example.org:8443"), "empty value empties a list");
    CHECK(c.pgpid_only, "yes is true");
    CHECK(c.grace_period == 30 * 86400, "days");

    /* /pks/conf: nothing local, KEYS filters. */
    char *json = NULL;
    size_t jlen = 0;
    FILE *m = open_memstream(&json, &jlen);
    fk_conf_json(&c, NULL, false, m);
    fclose(m);
    CHECK(strstr(json, "\"max_depth\": 7") != NULL, "json value");
    CHECK(strstr(json, "store") == NULL && strstr(json, "mail_sign_key") == NULL
              && strstr(json, "listen") == NULL, "json hides local directives");
    free(json);
    m = open_memstream(&json, &jlen);
    fk_conf_json(&c, "max_depth,pgpid_only,store", true, m);
    fclose(m);
    CHECK(strstr(json, "pgpid_only") && strstr(json, "description") && !strstr(json, "peer")
              && !strstr(json, "store"), "json keys filter, descriptions");
    free(json);
    fk_conf_free(&c);
    drop("20-site.conf");
    drop("30-later.conf.dpkg-old");
    drop("README");

    /* Errors name the file and the line. */
    const struct {
        const char *text, *expect;
    } errors[] = {
        { "max_dept = 3\n", "unknown directive" },
        { "max_depth = -1\n", "not a valid value" },
        { "max_depth = 8 levels\n", "not a valid value" },
        { "grace_period = 2 fortnights\n", "not a valid value" },
        { "pgpid_only = maybe\n", "not a valid value" },
        { "root = 5A4C\n", "not a valid value" },
        { "peer = https://keys.example.org\n", "not a valid value" },
        { "peer = hkps://keys.example.org/pks\n", "not a valid value" },
        { "peer = hkps://keys.example.org:0\n", "not a valid value" },
        { "trusted_proxy = 300.1.1.1\n", "not a valid value" },
        { "just words\n", "expected 'directive = value'" },
    };
    for (size_t i = 0; i < sizeof errors / sizeof *errors; i++) {
        put("50-bad.conf", errors[i].text);
        bool ok = load(&c, err, sizeof err);
        CHECK(!ok && strstr(err, errors[i].expect) && strstr(err, "50-bad.conf:1:"), errors[i].text);
        fk_conf_free(&c);
    }
    drop("50-bad.conf");
    drop("10-base.conf");
    rmdir(dir);

    /* The reference: every directive with its default, commented. */
    char *ref = NULL;
    size_t rlen = 0;
    m = open_memstream(&ref, &rlen);
    fk_conf_reference(m);
    fclose(m);
    CHECK(strstr(ref, "#grace_period = 2 months") && strstr(ref, "#rate_get = 600"), "reference");
    free(ref);

    printf("%s\n", bad ? "conf_test: FAILED" : "conf_test: ok");
    return bad != 0;
}
