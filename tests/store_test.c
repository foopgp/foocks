/* store_test KEYRING_DIR - the SQLite store on the test keyring: submit
 * keyring.pgp, check every answer of expected.tsv, submit late.pgp (the
 * issuer UNK waits for), check again, submit everything once more (nothing
 * changes); lookups by key ID, address, eid, name. Both pgpid_only values.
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

static struct tl_expect ex[TL_MAX];
static size_t nex;
static int bad, checked;

static void answer(const struct fk_status *st, char *out, size_t max)
{
    if (!st->found)
        snprintf(out, max, "refused"); /* a refused certificate is not stored */
    else if (st->state == FSQ_REVOKED)
        snprintf(out, max, "revoked");
    else if (st->state == FSQ_EXPIRED)
        snprintf(out, max, "expired");
    else if (st->depth >= 0)
        snprintf(out, max, "%d", st->depth);
    else
        snprintf(out, max, "unlinked");
}

static void check_all(struct fk_store *s, int only, bool late)
{
    for (size_t x = 0; x < nex; x++) {
        if (ex[x].late && !late)
            continue;
        struct fk_status st;
        char got[16];
        fk_store_status(s, &ex[x].fpr, &st);
        answer(&st, got, sizeof got);
        const char *want = tl_want(&ex[x], only, late);
        checked++;
        if (strcmp(got, want)) {
            bad++;
            printf("pgpid_only=%d late=%d %-9s expected %-12s got %s\n", only, late, ex[x].label, want, got);
        }
    }
}

#define CHECK(cond, what)                                                   \
    do {                                                                    \
        checked++;                                                          \
        if (!(cond)) {                                                      \
            bad++;                                                          \
            printf("pgpid_only=%d FAIL line %d: %s\n", only, __LINE__, what); \
        }                                                                   \
    } while (0)

/* Packets of TAG in the stored copy of LABEL (13: uid, 17: attribute), and
 * the size of the largest. */
static int packets(struct fk_store *s, const char *label, int want, size_t *largest);
static int revocations(struct fk_store *s, const char *label, int type, int64_t *latest);

static const struct tl_expect *by_label(const char *label)
{
    for (size_t i = 0; i < nex; i++)
        if (!strcmp(ex[i].label, label))
            return &ex[i];
    abort();
}

int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "Usage: store_test KEYRING_DIR\n");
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
    size_t rlen;
    uint8_t *rdata = tl_slurp(dir, "revs/revs.pgp", &rlen);
    fsq_policy *policy = fsq_policy_new(0);
    int64_t now = time(NULL);

    for (int only = 0; only <= 1; only++) {
        char path[] = "/tmp/foocks-store-test.XXXXXX", location[64], err[512];
        int fd = mkstemp(path);
        if (fd < 0) {
            perror("mkstemp");
            return 2;
        }
        close(fd);
        snprintf(location, sizeof location, "sqlite:%s", path);
        struct fk_store *s = fk_store_open(location, err, sizeof err);
        if (!s) {
            fprintf(stderr, "%s\n", err);
            return 2;
        }
        struct fk_rules rules;
        fk_rules_default(&rules);
        rules.pgpid_only = only;
        rules.roots = roots;
        rules.n_roots = nroots;
        rules.blocked = blocked;
        rules.n_blocked = nblocked;

        long changed = fk_store_submit(s, &rules, policy, now, kdata, klen, NULL, NULL);
        CHECK(changed > 0, "the keyring changes the store");
        check_all(s, only, false);
        CHECK(fk_store_submit(s, &rules, policy, now, ldata, llen, NULL, NULL) == 1, "late.pgp: one new");
        check_all(s, only, true);
        CHECK(fk_store_submit(s, &rules, policy, now, kdata, klen, NULL, NULL) == 0, "again: nothing changes");
        CHECK(fk_store_submit(s, &rules, policy, now, ldata, llen, NULL, NULL) == 0, "again: nothing changes");
        check_all(s, only, true);

        /* Lookups. */
        const struct tl_expect *r1 = by_label("R1");
        uint8_t *data = NULL;
        size_t dlen = 0;
        CHECK(fk_store_get(s, r1->fpr.b + 12, 8, &data, &dlen) && dlen > 0, "get by key ID");
        free(data);
        data = NULL;
        CHECK(fk_store_get(s, r1->fpr.b, 20, &data, &dlen) && dlen > 0, "get by fingerprint");
        free(data);
        struct fk_fpr found[8];
        CHECK(fk_store_search(s, FK_IDENT_EMAIL, "R1@Example.ORG", found, 8) == 1
                  && !memcmp(found[0].b, r1->fpr.b, 20), "search by address, any case");
        CHECK(fk_store_search(s, FK_IDENT_EID, "u4TESTR1", found, 8) == 1, "search by eid");
        CHECK(fk_store_search(s, FK_IDENT_FN, "Test R1", found, 8) == 1, "search by name");
        CHECK(fk_store_search(s, FK_IDENT_EMAIL, "coll@example.org", found, 8) == 2, "two certificates, one address");
        bool over = false;
        CHECK(fk_store_find_text(s, "u4TEST", found, 2, &over) == 2 && over,
              "a part of an eid matching more than MAX: over");
        CHECK(fk_store_find_text(s, "u4TESTR1", found, 8, &over) == 1 && !over, "a whole eid, by its part");
        CHECK(fk_store_search(s, FK_IDENT_EMAIL, "nul@example.org", found, 8) == 1
                  && fk_store_search(s, FK_IDENT_FN, "Test NUL", found, 8) == 1, "the NUL uid dropped, the others kept");

        /* Sizes and counts (§ 3.1). */
        size_t big;
        CHECK(packets(s, "MANYUID", 13, &big) == 32, "MANYUID: 32 uids kept of 43");
        CHECK(packets(s, "BIGUID", 13, &big) == 3 && big < 1000, "BIGUID: the uid of 40 000 bytes dropped");
        CHECK(packets(s, "MANYUAT", 17, &big) == 4, "MANYUAT: 4 user attributes kept of 6");
        CHECK(packets(s, "BIGUAT", 17, &big) == 0 && packets(s, "BIGUAT", 13, &big) == 3,
              "BIGUAT: the attribute of 70 000 bytes dropped, the rest kept");
        CHECK(fk_store_search(s, FK_IDENT_EID, "u4TESTMANYUID", found, 8) == 1, "MANYUID: its eid uid kept");

        /* One revocation by the holder per part, the latest, none dated
         * in the future (§ 3.1): ISO's address uid keeps its 2026-04-01
         * one, its FN: uid none, its subkey the 2026-03-01 one. */
        int64_t latest;
        fk_store_submit(s, &rules, policy, now, rdata, rlen, NULL, NULL);
        CHECK(revocations(s, "ISO", 0x30, &latest) == 1 && latest == 1775001600,
              "ISO: one uid revocation kept, of 2026-04-01");
        CHECK(revocations(s, "ISO", 0x28, &latest) == 1 && latest == 1772323200,
              "ISO: one subkey revocation kept, of 2026-03-01");
        CHECK(fk_store_search(s, FK_IDENT_FN, "Test ISO", found, 8) == 1,
              "ISO: its FN: uid, revoked in 2036 only, live");

        fk_store_close(s);
        unlink(path);
        char aux[sizeof path + 8];
        snprintf(aux, sizeof aux, "%s-wal", path);
        unlink(aux);
        snprintf(aux, sizeof aux, "%s-shm", path);
        unlink(aux);
    }
    printf("%d checks, %d differences\n", checked, bad);
    fsq_policy_free(policy);
    free(kdata);
    free(ldata);
    free(rdata);
    return bad != 0;
}

/* The signatures of TYPE in LABEL's stored copy (version 4), and the
 * creation time of the latest. */
static int revocations(struct fk_store *s, const char *label, int type, int64_t *latest)
{
    uint8_t *data = NULL;
    size_t len = 0, off = 0, body, blen;
    int tag, n = 0;
    *latest = 0;
    const struct tl_expect *x = by_label(label);
    if (!fk_store_get(s, x->fpr.b, x->fpr.len, &data, &len))
        return -1;
    while (off < len && fk_packet(data, len, &off, &tag, &body, &blen)) {
        const uint8_t *b = data + body;
        if (tag != 2 || blen < 6 || b[0] != 4 || b[1] != type)
            continue;
        n++;
        size_t end = 6 + ((size_t)b[4] << 8 | b[5]), i = 6;
        while (i < end && end <= blen) {
            size_t sl = b[i] < 192 ? b[i] : b[i] < 255 ? ((size_t)(b[i] - 192) << 8) + b[i + 1] + 192
                                                       : (size_t)b[i + 1] << 24 | b[i + 2] << 16 | b[i + 3] << 8 | b[i + 4];
            i += b[i] < 192 ? 1 : b[i] < 255 ? 2 : 5;
            if ((b[i] & 0x7f) == 2 && sl == 5) {
                int64_t t = (int64_t)b[i + 1] << 24 | b[i + 2] << 16 | b[i + 3] << 8 | b[i + 4];
                if (t > *latest)
                    *latest = t;
            }
            i += sl;
        }
    }
    free(data);
    return n;
}

static int packets(struct fk_store *s, const char *label, int want, size_t *largest)
{
    uint8_t *data = NULL;
    size_t len = 0, off = 0, body, blen;
    int tag, n = 0;
    *largest = 0;
    const struct tl_expect *x = by_label(label);
    if (!fk_store_get(s, x->fpr.b, x->fpr.len, &data, &len))
        return -1;
    while (off < len && fk_packet(data, len, &off, &tag, &body, &blen))
        if (tag == want) {
            n++;
            if (blen > *largest)
                *largest = blen;
        }
    free(data);
    return n;
}
