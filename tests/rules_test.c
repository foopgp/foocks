/* rules_test KEYRING_DIR - SPEC.md § 3 and § 5.1 on the test keyring,
 * against KEYRING_DIR/expected.tsv: both values of pgpid_only, without and
 * with late.pgp. Prints what differs; exits 1 if anything does.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "testlib.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static struct tl_expect ex[TL_MAX];
static size_t nex;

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
        snprintf(out, max, "unlinked");
}

static const struct tl_expect *by_label(const char *label)
{
    for (size_t i = 0; i < nex; i++)
        if (!strcmp(ex[i].label, label))
            return &ex[i];
    return NULL;
}

/* The fate of the certifications of LABEL, as one would read them. */
static bool has_keep(const struct fk_ring *ring, const char *label, enum fk_keep want)
{
    const struct tl_expect *x = by_label(label);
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
    nex = tl_read_expected(dir, ex, TL_MAX);
    struct fk_fpr roots[2], blocked[16];
    size_t nroots = tl_roots(ex, nex, roots, 2);
    size_t nblocked = tl_read_blocklist(dir, blocked, 16);

    size_t klen, llen;
    uint8_t *kdata = tl_slurp(dir, "keyring.pgp", &klen);
    uint8_t *ldata = tl_slurp(dir, "late.pgp", &llen);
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
                const char *want = tl_want(&ex[x], only, late);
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
    /* max_uids (§ 3.1): at 1, only the uids always kept stay (the eid uid,
     * the primary uid, the last live FN: uid and the last live uid with an
     * email address), a certificate in PGP ID format stays in it, and a
     * revoked uid never stays where a live one went. */
    {
        struct fk_rules rules;
        fk_rules_default(&rules);
        rules.max_uids = 1;
        struct fk_ring ring = { 0 };
        fk_ring_add(&ring, kdata, klen);
        fk_rules_apply(&ring, &rules, policy, now);
        size_t bitten = 0;
        for (size_t i = 0; i < ring.n; i++) {
            const struct fk_entry *e = &ring.e[i];
            const struct fsq_facts *f = e->facts;
            if (!f)
                continue;
            size_t fn_uid = FK_NONE, mail_uid = FK_NONE;
            for (size_t u = 0; u < f->n_uids; u++) {
                const struct fsq_uid *uid = &f->uids[u];
                if (!uid->bound || uid->revoked || !fk_uid_is_clean(uid->value, uid->len))
                    continue;
                if (uid->len >= 3 && !memcmp(uid->value, "FN:", 3))
                    fn_uid = u;
                if (memchr(uid->value, '@', uid->len))
                    mail_uid = u;
            }
            size_t kept = 0, protected = 0, dropped = 0;
            bool ok = true, fn = false, mail = false, live_dropped = false, revoked_kept = false;
            for (size_t u = 0; u < f->n_uids; u++) {
                const struct fsq_uid *uid = &f->uids[u];
                bool sure = u == e->eid_uid || u == fn_uid || u == mail_uid || uid->primary;
                bool keepable = uid->bound && fk_uid_is_clean(uid->value, uid->len);
                bool k = e->keep_uid[u] != 0;
                kept += k;
                if (sure && keepable) {
                    protected++;
                    ok &= k;
                } else if (keepable && !k) {
                    dropped++;
                    live_dropped |= !uid->revoked;
                } else if (keepable && k && uid->revoked)
                    revoked_kept = true;
                if (k && !uid->revoked) {
                    fn |= uid->len >= 3 && !memcmp(uid->value, "FN:", 3);
                    mail |= memchr(uid->value, '@', uid->len) != NULL;
                }
            }
            ok &= kept <= (protected > 1 ? protected : 1);
            ok &= !e->pgpid || (fn && mail && e->keep_uid[e->eid_uid]);
            ok &= !(live_dropped && revoked_kept);
            checked++;
            if (!ok) {
                bad++;
                printf("max_uids=1: certificate %zu keeps %zu uids, %zu of them always kept\n",
                       i, kept, protected);
            }
            bitten += dropped > 0 && e->pgpid;
        }
        checked++;
        if (!bitten) {
            bad++;
            printf("max_uids=1: no certificate in PGP ID format lost a uid\n");
        }
        fk_ring_free(&ring);
    }
    printf("%d checks, %d differences\n", checked, bad);
    fsq_policy_free(policy);
    free(kdata);
    free(ldata);
    return bad != 0;
}
