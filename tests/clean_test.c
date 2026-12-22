/* clean_test KEYRING_DIR - cleaning runs (SPEC.md § 3.3, § 5.2) on the
 * test keyring, at chosen dates: nothing goes within the grace period; past
 * it, the unlinked go; the revoked go past revoked_retention, the
 * expired past expired_retention; an issuer arriving in time saves what it
 * certified; new rules refuse, then delete after the grace period; a
 * revoked certificate is kept stripped.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "store.h"
#include "util.h"
#include "testlib.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DAY 86400

static struct tl_expect ex[TL_MAX];
static size_t nex;
static int bad, checked;
static struct fk_fpr roots[2], blocked[16];
static size_t nroots, nblocked;
static uint8_t *kdata, *ldata;
static size_t klen, llen;
static fsq_policy *policy;

#define CHECK(cond, what)                                   \
    do {                                                    \
        checked++;                                          \
        if (!(cond)) {                                      \
            bad++;                                          \
            printf("FAIL line %d: %s\n", __LINE__, what);   \
        }                                                   \
    } while (0)

static const struct tl_expect *by(const char *label)
{
    for (size_t i = 0; i < nex; i++)
        if (!strcmp(ex[i].label, label))
            return &ex[i];
    abort();
}

static bool present(struct fk_store *s, const char *label)
{
    struct fk_status st;
    fk_store_status(s, &by(label)->fpr, &st);
    return st.found;
}

static int depth(struct fk_store *s, const char *label)
{
    struct fk_status st;
    fk_store_status(s, &by(label)->fpr, &st);
    return st.found ? st.depth : -99;
}

/* Counts of the journal's events. */
struct count {
    const char *event;
    long n;
    int64_t oldest;
};

static void counting(void *ctx, const struct fk_log_entry *e)
{
    struct count *c = ctx;
    if (!c->event || !strcmp(c->event, e->event))
        c->n++;
    if (!c->oldest || e->time < c->oldest)
        c->oldest = e->time;
}

static void collision_detail(void *ctx, const struct fk_log_entry *e)
{
    if (!strcmp(e->event, "collision"))
        snprintf(ctx, 200, "%s", e->detail);
}

/* The levels of the journal's entries (§ 10). */
struct levels {
    int collision;   /* the collision's, -1 without one */
    long by[8];      /* entries per level */
    long unchanged;
};

static void leveling(void *ctx, const struct fk_log_entry *e)
{
    struct levels *l = ctx;
    if (!strcmp(e->event, "collision"))
        l->collision = e->level;
    if (!strcmp(e->event, "unchanged"))
        l->unchanged++;
    if (e->level >= 0 && e->level < 8)
        l->by[e->level]++;
}

static struct levels levels_of(struct fk_store *s, int64_t now, int min_level)
{
    struct levels l = { .collision = -1 };
    fk_store_log(s, now, 0, min_level, 1000000, leveling, &l);
    return l;
}

/* The tree's root counts every certificate, and its children add up to
 * it (SPEC § 6.2). */
static void add_child(void *ctx, const char *prefix, long long count, const uint8_t hash[32])
{
    (void)prefix, (void)hash;
    *(long long *)ctx += count;
}

static void add_entry(void *ctx, const struct fk_fpr *fpr, const uint8_t served[32])
{
    (void)fpr, (void)served;
    ++*(long long *)ctx;
}

static bool tree_consistent(struct fk_store *s)
{
    long long count, children = 0, entries = 0;
    uint8_t hash[32];
    struct fk_stats st;
    fk_store_tree_node(s, "", &count, hash);
    fk_store_tree_children(s, "", add_child, &children);
    fk_store_tree_entries(s, "", add_entry, &entries);
    return fk_store_stats(s, 0, &st) && count == st.certificates && children == count && entries == count;
}

static long events(struct fk_store *s, const char *event, int64_t now)
{
    struct count c = { event, 0, 0 };
    fk_store_log(s, now, 0, FK_DEBUG, 1000000, counting, &c);
    return c.n;
}

static char status(struct fk_store *s, const char *label)
{
    struct fk_status st;
    fk_store_status(s, &by(label)->fpr, &st);
    return st.found ? st.status : '-';
}

static char path[64];

static struct fk_store *fresh(void)
{
    char location[96], err[512];
    snprintf(path, sizeof path, "/tmp/foocks-clean-test.XXXXXX");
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

static void rules_of(struct fk_rules *r, bool pgpid_only)
{
    fk_rules_default(r);
    r->assumed_validity = 0; /* the years travelled here would expire them all */
    /* The timeline below is written for these, not for the defaults. */
    r->unlinked_retention = 60 * DAY;
    r->broken_retention = 90 * DAY;
    r->pgpid_only = pgpid_only;
    r->roots = roots;
    r->n_roots = nroots;
    r->blocked = blocked;
    r->n_blocked = nblocked;
}

static const char *unreachable_ones[] = { "H9", "ISO", "X", "Y", "Z", "UNK", "EIDREV", "BADSIG", "SHA1", "PQV4" };
#define N_UNREACHABLE (sizeof unreachable_ones / sizeof *unreachable_ones)

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: clean_test KEYRING_DIR\n");
        return 2;
    }
    const char *dir = argv[1];
    nex = tl_read_expected(dir, ex, TL_MAX);
    nroots = tl_roots(ex, nex, roots, 2);
    nblocked = tl_read_blocklist(dir, blocked, 16);
    kdata = tl_slurp(dir, "keyring.pgp", &klen);
    ldata = tl_slurp(dir, "late.pgp", &llen);
    policy = fsq_policy_new(0);
    /* A fixed day, not the clock: the keyring's dates are fixed (its last
     * signatures of 2026-12-04, REVCER revoked on 2026-02-10 for a year),
     * so the timeline below holds only from such a day. */
    int64_t t0 = 1796428800; /* 2026-12-05 */
    struct fk_rules rules;
    rules_of(&rules, false);

    /* The timeline. */
    struct fk_store *s = fresh();
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    CHECK(fk_store_clean(s, &rules, policy, t0, NULL, NULL) == 0, "nothing goes at once");
    CHECK(fk_store_clean(s, &rules, policy, t0 + 59 * DAY, NULL, NULL) == 0, "nothing goes within the grace period");
    long n = fk_store_clean(s, &rules, policy, t0 + 61 * DAY, NULL, NULL);
    CHECK(n == (long)N_UNREACHABLE, "past the grace period, the unlinked go");
    for (size_t i = 0; i < N_UNREACHABLE; i++)
        CHECK(!present(s, unreachable_ones[i]), unreachable_ones[i]);
    CHECK(present(s, "REVCER") && present(s, "EXPC") && depth(s, "H8") == 8 && depth(s, "B") == 2,
          "the revoked, the expired and the linked stay");
    CHECK(events(s, "deleted", t0 + 61 * DAY) == (long)N_UNREACHABLE, "journal: one entry per deletion");
    CHECK(events(s, "collision", t0) == 1, "journal: the collision of COLL1 and COLL2, once");
    CHECK(tree_consistent(s), "the fingerprint tree follows the deletions");
    char detail[200] = "";
    fk_store_log(s, t0, 0, FK_DEBUG, 1000000, collision_detail, detail);
    char want[200];
    int k = snprintf(want, sizeof want, "email: ");
    for (size_t i = 0; i < by("COLL1")->fpr.len; i++)
        k += snprintf(want + k, sizeof want - k, "%02X", by("COLL1")->fpr.b[i]);
    k += snprintf(want + k, sizeof want - k, " (L) with ");
    for (size_t i = 0; i < by("COLL2")->fpr.len; i++)
        k += snprintf(want + k, sizeof want - k, "%02X", by("COLL2")->fpr.b[i]);
    snprintf(want + k, sizeof want - k, " (L)");
    CHECK(!strcmp(detail, want), "journal: an email collision of two Linked certificates, once");
    struct levels lv = levels_of(s, t0, FK_DEBUG);
    CHECK(lv.collision == FK_WARNING, "journal: a collision of two Linked certificates, a warning");
    CHECK(lv.by[FK_NOTICE] > 0 && lv.by[FK_INFO] == 0 && lv.by[FK_ERR] == 0, "journal: new and refused, notices");
    CHECK(events(s, "new", t0) > 0 && events(s, "refused", t0) == 5, "journal: the submission");

    /* The revoked certificate, stripped: one uid (its eid), no subkey. */
    uint8_t *data = NULL;
    size_t dlen = 0;
    CHECK(fk_store_get(s, by("REVCER")->fpr.b, by("REVCER")->fpr.len, &data, &dlen), "REVCER stored");
    struct fk_ring ring = { 0 };
    fk_ring_add(&ring, data, dlen);
    const struct fsq_facts *f = ring.n ? fsq_cert_facts(ring.e[0].cert, policy, t0) : NULL;
    CHECK(f && f->n_uids == 3 && f->n_subkeys == 0 && f->n_certifications == 0,
          "REVCER kept stripped: its eid, FN: and address uids, no subkey, no certification");
    fk_ring_free(&ring);
    free(data);

    /* REVCER: revoked on 2026-02-10, a year of retention. EXPC: expired on
     * 2026-01-31, two years. */
    int64_t revoked = 1767225600 + 40 * DAY, expired = 1767225600 + 30 * DAY;
    CHECK(fk_store_clean(s, &rules, policy, revoked + 364 * DAY, NULL, NULL) == 0, "the revoked within a year");
    CHECK(fk_store_clean(s, &rules, policy, revoked + 366 * DAY, NULL, NULL) == 1 && !present(s, "REVCER"),
          "the revoked past a year");
    CHECK(fk_store_clean(s, &rules, policy, expired + 729 * DAY, NULL, NULL) == 0 && present(s, "EXPC"),
          "the expired within two years");
    CHECK(fk_store_clean(s, &rules, policy, expired + 731 * DAY, NULL, NULL) == 1 && !present(s, "EXPC"),
          "the expired past two years");
    CHECK(depth(s, "H8") == 8 && depth(s, "COLL2") == 1, "the linked stay, years later");
    CHECK(tree_consistent(s), "the fingerprint tree, years later");
    /* Three years of journal: the submission's entries are gone. */
    rules.log_retention = 3 * 365 * DAY;
    fk_store_clean(s, &rules, policy, t0 + 3 * 365 * DAY + DAY, NULL, NULL);
    rules.log_retention = 90 * DAY;
    struct count all = { NULL, 0, 0 };
    fk_store_log(s, t0 + 4 * 365 * DAY, 0, FK_DEBUG, 1000000, counting, &all);
    CHECK(all.n > 0 && all.oldest >= t0 + DAY, "journal: entries older than log_retention go");
    done(s);

    /* Submitted again: unchanged, info; left out from notice up. */
    s = fresh();
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    lv = levels_of(s, t0, FK_DEBUG);
    CHECK(lv.unchanged > 0 && lv.by[FK_INFO] == lv.unchanged, "journal: unchanged, info");
    lv = levels_of(s, t0, FK_NOTICE);
    CHECK(lv.unchanged == 0 && lv.by[FK_NOTICE] > 0 && lv.collision == FK_WARNING,
          "journal: from notice up, unchanged left out");
    lv = levels_of(s, t0, FK_WARNING);
    CHECK(lv.by[FK_NOTICE] == 0 && lv.by[FK_WARNING] == 1, "journal: from warning up, the collision alone");
    done(s);

    /* log_level notice: the unchanged are not kept; warning keeps notice
     * all the same, as a follower needs every change. */
    s = fresh();
    fk_store_set_log_level(s, FK_NOTICE);
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    lv = levels_of(s, t0, FK_DEBUG);
    CHECK(lv.unchanged == 0 && lv.by[FK_NOTICE] > 0, "log_level notice: no unchanged kept");
    done(s);
    s = fresh();
    fk_store_set_log_level(s, FK_ERR);
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    CHECK(events(s, "new", t0) > 0, "log_level err: the new kept all the same");
    done(s);

    /* No root: COLL1 and COLL2 both Unlinked, their collision a notice. */
    s = fresh();
    struct fk_rules rootless;
    rules_of(&rootless, false);
    rootless.n_roots = 0;
    fk_store_submit(s, &rootless, policy, t0, kdata, klen, NULL, NULL);
    fk_store_log(s, t0, 0, FK_DEBUG, 1000000, collision_detail, detail);
    lv = levels_of(s, t0, FK_DEBUG);
    CHECK(lv.collision == FK_NOTICE && strstr(detail, " (U) with ") && strstr(detail, " (U)"),
          "a collision of two Unlinked certificates, a notice");
    done(s);

    /* ISO's user IDs all revoked: Broken (no-uid), kept as it is
     * broken_retention, whatever pgpid_only; mended by a new user ID. As
     * a new certificate, refused. */
    size_t rlen, mlen;
    uint8_t *rdata = tl_slurp(dir, "nouid/1-revoked.pgp", &rlen);
    uint8_t *mdata = tl_slurp(dir, "nouid/2-mended.pgp", &mlen);
    s = fresh();
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    CHECK(status(s, "ISO") == 'U', "ISO unlinked first");
    fk_store_submit(s, &rules, policy, t0 + DAY, rdata, rlen, NULL, NULL);
    CHECK(status(s, "ISO") == 'B' && events(s, "broken", t0 + DAY) == 1, "every user ID revoked: Broken");
    fk_store_clean(s, &rules, policy, t0 + 62 * DAY, NULL, NULL);
    CHECK(status(s, "ISO") == 'B', "no-uid: kept past unlinked_retention");
    fk_store_submit(s, &rules, policy, t0 + 63 * DAY, mdata, mlen, NULL, NULL);
    CHECK(status(s, "ISO") == 'U' && events(s, "mended", t0 + 63 * DAY) == 1, "a new user ID: mended");
    done(s);
    s = fresh();
    fk_store_submit(s, &rules, policy, t0, rdata, rlen, NULL, NULL);
    CHECK(!present(s, "ISO") && events(s, "refused", t0) == 1, "no live user ID, new: refused");
    done(s);
    free(rdata);
    free(mdata);

    /* ISO given a second eid uid: Broken (eids), whatever pgpid_only;
     * mended when the first is revoked, as when a certificate changes
     * hands. As a new certificate, refused. */
    rdata = tl_slurp(dir, "twoeid/1-two.pgp", &rlen);
    mdata = tl_slurp(dir, "twoeid/2-mended.pgp", &mlen);
    s = fresh();
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    fk_store_submit(s, &rules, policy, t0 + DAY, rdata, rlen, NULL, NULL);
    CHECK(status(s, "ISO") == 'B' && events(s, "broken", t0 + DAY) == 1, "two live eids: Broken");
    fk_store_submit(s, &rules, policy, t0 + 2 * DAY, mdata, mlen, NULL, NULL);
    CHECK(status(s, "ISO") == 'U' && events(s, "mended", t0 + 2 * DAY) == 1, "the first eid revoked: mended");
    done(s);
    s = fresh();
    fk_store_submit(s, &rules, policy, t0, rdata, rlen, NULL, NULL);
    CHECK(!present(s, "ISO") && events(s, "refused", t0) == 1, "two live eids, new: refused");
    done(s);
    free(rdata);
    free(mdata);

    /* assumed_validity: the keyring's certificates without an expiry,
     * made 2026-01-01, expire 5 years later as if they had said so; the
     * stored ones get it when the rules change. */
    s = fresh();
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    struct fk_rules lent;
    rules_of(&lent, false);
    lent.assumed_validity = 5 * 365 * DAY;
    fk_store_clean(s, &lent, policy, t0 + DAY, NULL, NULL);
    CHECK(status(s, "A") == 'L' && depth(s, "H8") == 8, "assumed_validity: within it, nothing changes");
    fk_store_clean(s, &lent, policy, t0 + 5 * 365 * DAY, NULL, NULL);
    CHECK(status(s, "A") == 'E' && status(s, "R1") == 'E' && depth(s, "A") == -1,
          "assumed_validity: past it, Expired, out of the web");
    fk_store_clean(s, &lent, policy, t0 + 7 * 365 * DAY + DAY, NULL, NULL);
    CHECK(!present(s, "A"), "assumed_validity: gone after expired_retention");
    done(s);

    /* An issuer that comes within the grace period saves what it certified. */
    s = fresh();
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    fk_store_submit(s, &rules, policy, t0 + 30 * DAY, ldata, llen, NULL, NULL);
    fk_store_clean(s, &rules, policy, t0 + 61 * DAY, NULL, NULL);
    CHECK(depth(s, "UNK") == 2 && depth(s, "GHOST") == 1, "GHOST in time: UNK stays");
    done(s);

    /* New rules: pgpid_only. The certificates no longer in PGP ID format
     * are Broken: out of the web, kept broken_retention (3 months), then
     * gone. */
    s = fresh();
    fk_store_submit(s, &rules, policy, t0, kdata, klen, NULL, NULL);
    CHECK(depth(s, "LEG") == 1 && depth(s, "LEGB") == 2, "legacy certificates linked before");
    struct fk_rules strict;
    rules_of(&strict, true);
    CHECK(fk_store_clean(s, &strict, policy, t0 + DAY, NULL, NULL) == 0, "new rules: nothing goes at once");
    CHECK(status(s, "LEG") == 'B' && status(s, "LEGB") == 'B'
              && status(s, "NOFN") == 'B' && depth(s, "LEG") == -1,
          "new rules: Broken, out of the web");
    CHECK(depth(s, "A") == 1 && depth(s, "H8") == 8, "new rules: the others stay linked");
    CHECK(status(s, "A") == 'L' && status(s, "EXPC") == 'E' && status(s, "REVCER") == 'R',
          "statuses L, E, R: stripping did not break REVCER");
    fk_store_clean(s, &strict, policy, t0 + 62 * DAY, NULL, NULL);
    CHECK(present(s, "LEG") && present(s, "NOFN"), "new rules: Broken ones kept past the grace period");
    fk_store_clean(s, &strict, policy, t0 + 92 * DAY, NULL, NULL);
    CHECK(!present(s, "LEG") && !present(s, "LEGB") && !present(s, "TWOEID") && !present(s, "NOFN"),
          "new rules: Broken ones gone after broken_retention");
    CHECK(depth(s, "A") == 1 && depth(s, "COLL1") == 1, "new rules: the others stay");
    done(s);

    /* The ceiling per uid (§ 3.3): ISO's eid uid certified by issuers of
     * every status (keyring/ceiling/make.sh). Lowered one by one, it lets
     * go the worst issuer first, the oldest first among equals; R2's,
     * dated three hours ahead, is never kept. */
    size_t clen;
    uint8_t *cdata = tl_slurp(dir, "ceiling/iso.pgp", &clen);
    static const char *worst_first[] = { "LEG", "REVCER", "EXPC", "GHOST", "X", "H9", "R1", "H8" };
    int64_t june = 1780272000; /* 2026-06-01T00:00Z */
    for (unsigned p = 8; p >= 1; p--) {
        s = fresh();
        fk_store_submit(s, &rules, policy, june, kdata, klen, NULL, NULL);
        rules_of(&strict, true);
        fk_store_clean(s, &strict, policy, june, NULL, NULL);
        if (p == 8)
            CHECK(status(s, "LEG") == 'B' && status(s, "REVCER") == 'R' && status(s, "EXPC") == 'E'
                      && !present(s, "GHOST") && status(s, "X") == 'U' && status(s, "H9") == 'U'
                      && status(s, "R1") == 'L' && status(s, "H8") == 'L',
                  "ceiling: issuers of every status");
        strict.max_certs_per_uid = p;
        fk_store_submit(s, &strict, policy, june, cdata, clen, NULL, NULL);
        CHECK(fk_store_get(s, by("ISO")->fpr.b, by("ISO")->fpr.len, &data, &dlen), "ceiling: ISO stored");
        fk_ring_add(&ring, data, dlen);
        f = ring.n ? fsq_cert_facts(ring.e[0].cert, policy, june) : NULL;
        bool kept[9] = { false };
        size_t n_kept = 0;
        for (size_t c = 0; f && c < f->n_certifications; c++) {
            const struct fsq_certification *x = &f->certifications[c];
            for (size_t w = 0; w < 9; w++) {
                const char *label = w < 8 ? worst_first[w] : "R2";
                if (x->issuer_len == by(label)->fpr.len && !memcmp(x->issuer, by(label)->fpr.b, x->issuer_len))
                    kept[w] = true, n_kept++;
            }
        }
        bool right = n_kept == p && !kept[8];
        for (size_t w = 0; w < 8; w++)
            right = right && kept[w] == (w >= 8 - p);
        char what[64];
        snprintf(what, sizeof what, "ceiling %u: the %u best kept", p, p);
        CHECK(right, what);
        fk_ring_free(&ring);
        free(data);
        done(s);
    }
    free(cdata);

    printf("%d checks, %d differences\n", checked, bad);
    fsq_policy_free(policy);
    free(kdata);
    free(ldata);
    return bad != 0;
}
