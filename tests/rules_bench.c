/* rules_bench [--pgpid-only] KEYRING ROOT_FPR... - time SPEC.md § 3 and
 * § 5.1 on a keyring, and say what they decided.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "foocks.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double since(const struct timespec *t0)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (t.tv_sec - t0->tv_sec) + (t.tv_nsec - t0->tv_nsec) / 1e9;
}

static uint8_t *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    uint8_t *buf = NULL;
    size_t size = 0, n;
    *len = 0;
    do {
        if (*len == size && !(buf = realloc(buf, size = size ? 2 * size : 1 << 20)))
            abort();
        n = fread(buf + *len, 1, size - *len, f);
        *len += n;
    } while (n > 0);
    fclose(f);
    return buf;
}

int main(int argc, char **argv)
{
    int a = 1;
    struct fk_rules rules;
    fk_rules_default(&rules);
    if (a < argc && !strcmp(argv[a], "--pgpid-only")) {
        rules.pgpid_only = true;
        a++;
    }
    if (argc - a < 2) {
        fprintf(stderr, "Usage: rules_bench [--pgpid-only] KEYRING ROOT_FPR...\n");
        return 2;
    }
    size_t len;
    uint8_t *data = slurp(argv[a], &len);
    if (!data) {
        perror(argv[a]);
        return 2;
    }
    struct fk_fpr *roots = calloc(argc - a, sizeof *roots);
    for (int i = a + 1; i < argc; i++)
        if (!fk_fpr_parse(argv[i], &roots[rules.n_roots++])) {
            fprintf(stderr, "rules_bench: not a fingerprint: %s\n", argv[i]);
            return 2;
        }
    rules.roots = roots;

    fsq_policy *policy = fsq_policy_new(0);
    struct fk_ring ring = { 0 };
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    long n = fk_ring_add(&ring, data, len);
    double t_parse = since(&t0);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    fk_rules_apply(&ring, &rules, policy, time(NULL));
    double t_rules = since(&t0);
    clock_gettime(CLOCK_MONOTONIC, &t0);
    fk_reach(&ring, &rules);
    double t_reach = since(&t0);

    size_t refused[FK_N_REFUSALS] = { 0 }, pgpid = 0, depth[64] = { 0 }, unlinked = 0, certs = 0, counted = 0;
    for (size_t i = 0; i < ring.n; i++) {
        const struct fk_entry *e = &ring.e[i];
        refused[e->refusal]++;
        if (e->refusal != FK_ACCEPTED)
            continue;
        pgpid += e->pgpid;
        if (e->depth >= 0 && e->depth < 64)
            depth[e->depth]++;
        else
            unlinked++;
        certs += e->facts->n_certifications;
        for (size_t k = 0; k < e->facts->n_certifications; k++)
            counted += e->keep[k] == FK_COUNTED;
    }
    printf("certificates %ld (%zu bytes), pgpid_only %d\n", n, len, rules.pgpid_only);
    for (int r = 0; r < FK_N_REFUSALS; r++)
        if (refused[r])
            printf("  %-24s %zu\n", fk_refusal_name(r), refused[r]);
    printf("  in PGP ID format         %zu\n", pgpid);
    printf("  certifications           %zu, counted %zu\n", certs, counted);
    printf("  linked by depth         ");
    for (int d = 0; d < 64; d++)
        if (depth[d])
            printf(" %d:%zu", d, depth[d]);
    printf("\n  not linked               %zu\n", unlinked);
    printf("time: parse %.3f s, rules %.3f s, reach %.3f s\n", t_parse, t_rules, t_reach);

    fk_ring_free(&ring);
    fsq_policy_free(policy);
    free(roots);
    free(data);
    return 0;
}
