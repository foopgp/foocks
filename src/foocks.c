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

/* ----- main ----- */

static const struct {
    const char *name;
    int (*run)(int argc, char **argv);
    const char *what;
} actions[] = {
    { "conf", act_conf, "Print the configuration, or the reference of every directive" },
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
