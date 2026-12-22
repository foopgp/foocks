/* reach_test.c KEYRING_DIR [MORE.pgp] - the incremental reachability
 * (store.c, SPEC.md § 5.1) against a whole walk, after every step: the
 * test certificates submitted one by one in random orders, cleaning runs
 * at later and later times (expiries, retentions, deletions), rules
 * changed on the way (max_depth, expired_certifiers_count, a root taken
 * away and given back). MORE.pgp, if given, is submitted the same way,
 * checked every 50 certificates: a larger graph, by hand.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "store.h"
#include "testlib.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define DAY 86400

static int bad, checked;
static struct fk_fpr roots[2], blocked[16];
static size_t nroots, nblocked;
static fsq_policy *policy;

/* One certificate, as bytes. */
struct piece {
    uint8_t *p;
    size_t len;
};

struct pieces {
    struct piece *v;
    size_t n, size;
};

static void take(void *ctx, fsq_cert *c, const char *e)
{
    struct pieces *ps = ctx;
    (void)e;
    if (!c)
        return;
    uint8_t *out = NULL;
    size_t len = 0;
    if (!fsq_cert_serialize(c, 0, &out, &len)) {
        if (ps->n == ps->size && !(ps->v = realloc(ps->v, (ps->size = ps->size ? 2 * ps->size : 64) * sizeof *ps->v)))
            abort();
        uint8_t *copy = malloc(len);
        if (!copy)
            abort();
        memcpy(copy, out, len);
        ps->v[ps->n++] = (struct piece){ copy, len };
        fsq_bytes_free(out, len);
    }
    fsq_cert_free(c);
}

static unsigned long long rnd_state;

static unsigned rnd(unsigned n)
{
    rnd_state = rnd_state * 6364136223846793005ull + 1442695040888963407ull;
    return (unsigned)((rnd_state >> 33) % n);
}

static void shuffle(struct piece *v, size_t n)
{
    for (size_t i = n; i > 1; i--) {
        size_t j = rnd((unsigned)i);
        struct piece t = v[i - 1];
        v[i - 1] = v[j];
        v[j] = t;
    }
}

static char path[64];

static struct fk_store *fresh(void)
{
    char location[96], err[512];
    snprintf(path, sizeof path, "/tmp/foocks-reach-test.XXXXXX");
    int fd = mkstemp(path);
    if (fd < 0)
        exit(2);
    close(fd);
    snprintf(location, sizeof location, "sqlite:%s", path);
    struct fk_store *s = fk_store_open(location, err, sizeof err);
    if (!s) {
        fprintf(stderr, "%s\n", err);
        exit(2);
    }
    return s;
}

static void done(struct fk_store *s)
{
    fk_store_close(s);
    char aux[96];
    unlink(path);
    snprintf(aux, sizeof aux, "%s-wal", path);
    unlink(aux);
    snprintf(aux, sizeof aux, "%s-shm", path);
    unlink(aux);
}

/* The stored depths are those of a whole walk. */
static void same(struct fk_store *s, const struct fk_rules *r, int64_t now, const char *what, int round, size_t step)
{
    long wrong = fk_store_reach_check(s, r, now);
    checked++;
    if (wrong != 0) {
        bad++;
        printf("FAIL round %d, step %zu, %s: %ld depths differ from a whole walk\n", round, step, what, wrong);
    }
}

/* tests/keyring/reach: a chain RT -> A -> B -> C beside a longer one
 * RT -> X -> Y -> Z -> C, then A's fall three ways. */
static int depth_of(struct fk_store *s, const struct fk_fpr *f)
{
    struct fk_status st;
    fk_store_status(s, f, &st);
    return st.found ? st.depth : -99;
}

static uint8_t *slurp_reach(const char *dir, const char *name, size_t *len)
{
    char sub[4200];
    snprintf(sub, sizeof sub, "%s/reach", dir);
    return tl_slurp(sub, name, len);
}

struct fprs7 {
    struct fk_fpr f[8];
    size_t n;
};

static void fpr_of_cert(void *ctx, fsq_cert *c, const char *e)
{
    struct fprs7 *x = ctx;
    (void)e;
    if (!c)
        return;
    size_t l = 0;
    if (x->n < 8 && !fsq_cert_fingerprint(c, x->f[x->n].b, &l)) {
        x->f[x->n].len = (uint8_t)l;
        x->n++;
    }
    fsq_cert_free(c);
}

static void chain(const char *dir)
{
    size_t blen, rlen, clen, alen;
    uint8_t *base = slurp_reach(dir, "base.pgp", &blen);
    uint8_t *rev = slurp_reach(dir, "a-revoked.pgp", &rlen);
    uint8_t *crev = slurp_reach(dir, "b-certrev.pgp", &clen);
    uint8_t *root = slurp_reach(dir, "root.txt", &alen);
    char hex[80] = "";
    snprintf(hex, sizeof hex, "%.*s", (int)(alen > 64 ? 64 : alen), (const char *)root);
    hex[strcspn(hex, "\n")] = 0;
    struct fk_fpr rt;
    if (!fk_fpr_parse(hex, &rt))
        exit(2);
    struct fprs7 c = { .n = 0 };
    fsq_parse(base, blen, fpr_of_cert, &c); /* RT, A, B, C, X, Y, Z */
    if (c.n != 7)
        exit(2);
    const struct fk_fpr *A = &c.f[1], *B = &c.f[2], *C = &c.f[3], *Z = &c.f[6];
    struct fk_rules r;
    fk_rules_default(&r);
    r.roots = &rt;
    r.n_roots = 1;
    int64_t t = 1780000000; /* 2026-05-28, before A's expiry (2028-01-01) */
    const char *how[] = { "A revoked", "A's certification of B revoked", "A expired" };
    for (int way = 0; way < 3; way++) {
        struct fk_store *s = fresh();
        fk_store_submit(s, &r, policy, t, base, blen, NULL, NULL);
        checked++;
        if (depth_of(s, A) != 1 || depth_of(s, B) != 2 || depth_of(s, C) != 3 || depth_of(s, Z) != 3) {
            bad++;
            printf("FAIL chain, before: A %d, B %d, C %d, Z %d\n", depth_of(s, A), depth_of(s, B), depth_of(s, C),
                   depth_of(s, Z));
        }
        int64_t now = t + DAY;
        if (way == 0)
            fk_store_submit(s, &r, policy, now, rev, rlen, NULL, NULL);
        else if (way == 1)
            fk_store_submit(s, &r, policy, now, crev, clen, NULL, NULL);
        else
            fk_store_clean(s, &r, policy, now = 1830000000, NULL, NULL); /* 2027-12-28 + a week: 2028 */
        if (way == 2) {
            now = 1830000000 + 30 * DAY;
            fk_store_clean(s, &r, policy, now, NULL, NULL);
        }
        same(s, &r, now, how[way], -2, 0);
        checked++;
        /* Revoked, A leaves the web; expired, it keeps its depth (its
         * status says E) but carries no one. */
        int want_a = way == 0 ? -1 : 1;
        if (depth_of(s, A) != want_a || depth_of(s, B) != -1 || depth_of(s, C) != 4) {
            bad++;
            printf("FAIL chain, %s: A %d, B %d, C %d (want %d, -1, 4)\n", how[way], depth_of(s, A), depth_of(s, B),
                   depth_of(s, C), want_a);
        }
        /* And back: the whole chain resubmitted changes nothing more. */
        fk_store_submit(s, &r, policy, now, base, blen, NULL, NULL);
        same(s, &r, now, "base again", -2, 1);
        done(s);
    }
    free(base);
    free(rev);
    free(crev);
    free(root);
}

int main(int argc, char **argv)
{
    if (argc != 2 && argc != 3) {
        fprintf(stderr, "Usage: reach_test KEYRING_DIR [MORE.pgp]\n");
        return 2;
    }
    const char *dir = argv[1];
    struct tl_expect ex[TL_MAX];
    size_t nex = tl_read_expected(dir, ex, TL_MAX);
    nroots = tl_roots(ex, nex, roots, 2);
    nblocked = tl_read_blocklist(dir, blocked, 16);
    policy = fsq_policy_new(0);
    struct pieces ps = { 0 };
    size_t len;
    uint8_t *k = tl_slurp(dir, "keyring.pgp", &len);
    fsq_parse(k, len, take, &ps);
    free(k);
    uint8_t *l = tl_slurp(dir, "late.pgp", &len);
    fsq_parse(l, len, take, &ps);
    free(l);

    struct fk_rules rules;
    fk_rules_default(&rules);
    rules.roots = roots;
    rules.n_roots = nroots;
    rules.blocked = blocked;
    rules.n_blocked = nblocked;
    /* A fixed day, not the clock: from it, the timeline below goes
     * through A's expiry (2028-01-01, reach/make.sh) and the keyring's
     * retentions, after its last signatures (2026-12-04). */
    int64_t t0 = 1796428800; /* 2026-12-05 */

    chain(dir);

    for (int round = 0; round < 40; round++) {
        rnd_state = 0x9E3779B97F4A7C15ull * (unsigned long long)(round + 1);
        struct fk_rules r = rules;
        shuffle(ps.v, ps.n);
        struct fk_store *s = fresh();
        int64_t now = t0;
        for (size_t i = 0; i < ps.n; i++) {
            fk_store_submit(s, &r, policy, now, ps.v[i].p, ps.v[i].len, NULL, NULL);
            same(s, &r, now, "submission", round, i);
            if (rnd(4) == 0) { /* a cleaning run, days or months later */
                now += (int64_t)rnd(90) * DAY;
                fk_store_clean(s, &r, policy, now, NULL, NULL);
                same(s, &r, now, "cleaning", round, i);
            }
            if (rnd(10) == 0) { /* the same again: nothing changes */
                fk_store_submit(s, &r, policy, now, ps.v[i].p, ps.v[i].len, NULL, NULL);
                same(s, &r, now, "submitted again", round, i);
            }
        }
        /* Rules changed: a whole walk, then increments again. */
        r.max_depth = 3;
        fk_store_clean(s, &r, policy, now, NULL, NULL);
        same(s, &r, now, "max_depth 3", round, ps.n);
        r.max_depth = rules.max_depth;
        r.expired_certifiers_count = !r.expired_certifiers_count;
        fk_store_clean(s, &r, policy, now, NULL, NULL);
        same(s, &r, now, "expired_certifiers_count", round, ps.n);
        r.n_roots = nroots > 1 ? nroots - 1 : nroots;
        fk_store_clean(s, &r, policy, now, NULL, NULL);
        same(s, &r, now, "a root fewer", round, ps.n);
        r = rules;
        for (size_t i = 0; i < ps.n; i += 3) {
            fk_store_submit(s, &r, policy, now, ps.v[i].p, ps.v[i].len, NULL, NULL);
            same(s, &r, now, "the root back, submissions again", round, i);
        }
        /* Years pass: expiries, retentions, deletions. */
        for (int y = 0; y < 8; y++) {
            now += 180 * DAY;
            fk_store_clean(s, &r, policy, now, NULL, NULL);
            same(s, &r, now, "years later", round, (size_t)y);
        }
        done(s);
    }

    if (argc == 3) {
        uint8_t *m = NULL;
        FILE *f = fopen(argv[2], "rb");
        if (!f)
            return 2;
        fseek(f, 0, SEEK_END);
        len = (size_t)ftell(f);
        rewind(f);
        if (!(m = malloc(len)) || fread(m, 1, len, f) != len)
            return 2;
        fclose(f);
        struct pieces more = { 0 };
        fsq_parse(m, len, take, &more);
        free(m);
        rnd_state = 42;
        shuffle(more.v, more.n);
        struct fk_store *s = fresh();
        clock_t c0 = clock();
        for (size_t i = 0; i < more.n; i++) {
            fk_store_submit(s, &rules, policy, t0, more.v[i].p, more.v[i].len, NULL, NULL);
            if (i % 50 == 49 || i + 1 == more.n)
                same(s, &rules, t0, "MORE.pgp", -1, i);
        }
        printf("info %zu certificates of MORE.pgp, one at a time: %.1f s\n", more.n,
               (double)(clock() - c0) / CLOCKS_PER_SEC);
        done(s);
        for (size_t i = 0; i < more.n; i++)
            free(more.v[i].p);
        free(more.v);
    }

    for (size_t i = 0; i < ps.n; i++)
        free(ps.v[i].p);
    free(ps.v);
    fsq_policy_free(policy);
    printf("%d checks, %d differences\n", checked, bad);
    return bad != 0;
}
