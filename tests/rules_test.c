/* rules_test KEYRING_DIR - SPEC.md § 3 and § 5.1 on the test keyring,
 * against KEYRING_DIR/expected.tsv: both values of pgpid_only, without and
 * with late.pgp. Prints what differs; exits 1 if anything does.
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

#define MAX 128

struct expect {
    char label[32];
    struct fk_fpr fpr;
    char answer[2][16]; /* pgpid_only false, true */
    bool late;
};

static struct expect ex[MAX];
static size_t nex;

static uint8_t *slurp(const char *dir, const char *name, size_t *len)
{
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        exit(2);
    }
    uint8_t *buf = NULL;
    size_t size = 0, n;
    *len = 0;
    do {
        if (*len == size && !(buf = realloc(buf, size = size ? 2 * size : 65536)))
            abort();
        n = fread(buf + *len, 1, size - *len, f);
        *len += n;
    } while (n > 0);
    fclose(f);
    return buf;
}

static void read_expected(const char *dir)
{
    size_t len;
    char *text = (char *)slurp(dir, "expected.tsv", &len);
    text = realloc(text, len + 1);
    text[len] = 0;
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        if (*line == '#' || nex == MAX)
            continue;
        char *f[6] = { 0 };
        char *p = line;
        for (int k = 0; k < 6 && p; k++) {
            f[k] = p;
            p = strchr(p, '\t');
            if (p)
                *p++ = 0;
        }
        if (!f[5] || !fk_fpr_parse(f[1], &ex[nex].fpr))
            continue;
        snprintf(ex[nex].label, sizeof ex[nex].label, "%s", f[0]);
        snprintf(ex[nex].answer[0], sizeof ex[nex].answer[0], "%s", f[3]);
        snprintf(ex[nex].answer[1], sizeof ex[nex].answer[1], "%s", f[4]);
        ex[nex].late = !strncmp(f[5], "late.pgp", 8);
        nex++;
    }
    free(text);
}

static size_t read_blocklist(const char *dir, struct fk_fpr *out, size_t max)
{
    size_t len, n = 0;
    char *text = (char *)slurp(dir, "blocklist.txt", &len);
    text = realloc(text, len + 1);
    text[len] = 0;
    for (char *line = strtok(text, "\n"); line && n < max; line = strtok(NULL, "\n"))
        if (*line != '#' && fk_fpr_parse(line, &out[n]))
            n++;
    free(text);
    return n;
}

static void answer(const struct fk_entry *e, char *out, size_t max)
{
    if (e->refusal != FK_ACCEPTED)
        snprintf(out, max, "refused");
    else if (e->facts->state == FSQ_REVOKED)
        snprintf(out, max, "revoked");
    else if (e->facts->state == FSQ_EXPIRED)
        snprintf(out, max, "expired");
    else if (e->depth >= 0)
        snprintf(out, max, "%d", e->depth);
    else
        snprintf(out, max, "unreachable");
}

static const struct expect *by_label(const char *label)
{
    for (size_t i = 0; i < nex; i++)
        if (!strcmp(ex[i].label, label))
            return &ex[i];
    return NULL;
}

/* The fate of the certifications of LABEL, as one would read them. */
static bool has_keep(const struct fk_ring *ring, const char *label, enum fk_keep want)
{
    const struct expect *x = by_label(label);
    size_t i = x ? fk_ring_find_fpr(ring, &x->fpr) : FK_NONE;
    if (i == FK_NONE)
        return false;
    for (size_t n = 0; n < ring->e[i].facts->n_certifications; n++)
        if (ring->e[i].keep[n] == want)
            return true;
    return false;
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: rules_test KEYRING_DIR\n");
        return 2;
    }
    const char *dir = argv[1];
    read_expected(dir);
    struct fk_fpr roots[2], blocked[16];
    size_t nroots = 0;
    for (size_t i = 0; i < nex; i++)
        if (!strcmp(ex[i].label, "R1") || !strcmp(ex[i].label, "R2"))
            roots[nroots++] = ex[i].fpr;
    size_t nblocked = read_blocklist(dir, blocked, 16);

    size_t klen, llen;
    uint8_t *kdata = slurp(dir, "keyring.pgp", &klen);
    uint8_t *ldata = slurp(dir, "late.pgp", &llen);
    int64_t now = time(NULL);
    fsq_policy *policy = fsq_policy_new(0);
    int bad = 0, checked = 0;

    for (int late = 0; late <= 1; late++) {
        for (int only = 0; only <= 1; only++) {
            struct fk_rules rules;
            fk_rules_default(&rules);
            rules.pgpid_only = only;
            rules.roots = roots;
            rules.n_roots = nroots;
            rules.blocked = blocked;
            rules.n_blocked = nblocked;

            struct fk_ring ring = { 0 };
            fk_ring_add(&ring, kdata, klen);
            if (late)
                fk_ring_add(&ring, ldata, llen);
            fk_rules_apply(&ring, &rules, policy, now);
            fk_reach(&ring, &rules);

            for (size_t x = 0; x < nex; x++) {
                if (ex[x].late && !late)
                    continue;
                const char *want = ex[x].answer[only];
                if (late && !strcmp(ex[x].label, "UNK"))
                    want = "2";
                size_t i = fk_ring_find_fpr(&ring, &ex[x].fpr);
                char got[16] = "absent";
                if (i != FK_NONE)
                    answer(&ring.e[i], got, sizeof got);
                checked++;
                if (strcmp(got, want)) {
                    bad++;
                    printf("late=%d pgpid_only=%d %-9s expected %-12s got %s\n", late, only,
                           ex[x].label, want, got);
                }
            }
            /* What § 3.3 and § 3.5 say of particular certifications. */
            struct { const char *label; enum fk_keep keep; const char *what; } checks[] = {
                { "PQV4", FK_UNVERIFIED, "post-quantum issuer's certification kept unverified" },
                { "Z", FK_REVOKES, "R1's revocation kept as its latest word" },
                { "UNK", late ? FK_COUNTED : FK_UNVERIFIED, "absent issuer kept unverified, counted once present" },
            };
            for (size_t k = 0; k < sizeof checks / sizeof *checks; k++) {
                checked++;
                if (!has_keep(&ring, checks[k].label, checks[k].keep)) {
                    bad++;
                    printf("late=%d pgpid_only=%d %-9s not as expected: %s\n", late, only,
                           checks[k].label, checks[k].what);
                }
            }
            fk_ring_free(&ring);
        }
    }
    printf("%d checks, %d differences\n", checked, bad);
    fsq_policy_free(policy);
    free(kdata);
    free(ldata);
    return bad != 0;
}
