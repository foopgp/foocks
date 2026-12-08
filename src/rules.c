/* rules.c - SPEC.md § 3: which certificates, uids and certifications are kept.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Two passes over the ring. The first judges each certificate alone: is it
 * refused, is it in PGP ID format, which uids stay. The second judges each
 * certification, which needs to know about its issuer: is the issuer here
 * and accepted, does the signature verify, is it the issuer's latest word.
 */
#include "foocks.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

void fk_rules_default(struct fk_rules *r)
{
    memset(r, 0, sizeof *r);
    r->max_depth = 8;
    r->max_certs_per_uid = 255;
    r->max_uids = 32;
    r->max_attributes = 4;
    r->max_packet_size = 32768;
    r->max_attribute_size = 65536;
    r->unlinked_retention = 180 * 86400;
    r->revoked_retention = 365 * 86400;
    r->expired_retention = 2 * 365 * 86400;
    r->broken_retention = 60 * 86400;
    r->log_retention = 90 * 86400;
    r->assumed_validity = 5 * 365 * 86400;
}

const char *fk_refusal_name(enum fk_refusal r)
{
    switch (r) {
    case FK_ACCEPTED: return "accepted";
    case FK_BLOCKED: return "block list";
    case FK_VERSION: return "version";
    case FK_INVALID: return "no valid self-signature";
    case FK_FORMAT: return "not in PGP ID format";
    case FK_NOUID: return "no live user ID";
    case FK_EIDS: return "several live eids";
    }
    return "?";
}

/* The same, as a code that does not change: for /pks/log (SPEC § 10). */
const char *fk_refusal_code(enum fk_refusal r)
{
    switch (r) {
    case FK_ACCEPTED: return "accepted";
    case FK_BLOCKED: return "blocked";
    case FK_VERSION: return "version";
    case FK_INVALID: return "invalid";
    case FK_FORMAT: return "format";
    case FK_NOUID: return "no-uid";
    case FK_EIDS: return "eids";
    }
    return "?";
}

bool fk_refusal_mendable(enum fk_refusal r)
{
    return r == FK_FORMAT || r == FK_NOUID || r == FK_EIDS;
}

bool fk_fpr_parse(const char *hex, struct fk_fpr *out)
{
    size_t n = 0;
    int high = -1;
    for (const char *p = hex; *p; p++) {
        if (*p == ' ')
            continue;
        if (!isxdigit((unsigned char)*p) || n == sizeof out->b)
            return false;
        int v = isdigit((unsigned char)*p) ? *p - '0' : (tolower((unsigned char)*p) - 'a' + 10);
        if (high < 0) {
            high = v;
        } else {
            out->b[n++] = (uint8_t)(high << 4 | v);
            high = -1;
        }
    }
    if (high >= 0 || (n != 20 && n != 32))
        return false;
    out->len = (uint8_t)n;
    return true;
}

bool fk_uid_is_clean(const uint8_t *s, size_t len)
{
    for (size_t i = 0; i < len;) {
        uint8_t c = s[i];
        if (c < 0x20 || c == 0x7f)
            return false;
        if (c < 0x80) {
            i++;
            continue;
        }
        /* UTF-8: the length from the first byte, then continuation bytes;
         * no overlong form, no surrogate, nothing past U+10FFFF. */
        size_t k;
        uint32_t cp;
        if ((c & 0xe0) == 0xc0) {
            k = 1, cp = c & 0x1f;
        } else if ((c & 0xf0) == 0xe0) {
            k = 2, cp = c & 0x0f;
        } else if ((c & 0xf8) == 0xf0) {
            k = 3, cp = c & 0x07;
        } else {
            return false;
        }
        for (size_t j = 1; j <= k; j++) {
            if (i + j >= len || (s[i + j] & 0xc0) != 0x80)
                return false;
            cp = cp << 6 | (s[i + j] & 0x3f);
        }
        if ((k == 1 && cp < 0x80) || (k == 2 && cp < 0x800) || (k == 3 && cp < 0x10000)
            || (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff)
            return false;
        i += k + 1;
    }
    return true;
}

/* ----- packets ----- */

/* One OpenPGP packet of DATA at *OFF: its tag, body and body length. */
bool fk_packet(const uint8_t *d, size_t len, size_t *off, int *tag, size_t *body, size_t *blen)
{
    size_t p = *off;
    if (p >= len || !(d[p] & 0x80))
        return false;
    uint8_t h = d[p++];
    size_t n;
    if (h & 0x40) { /* new format */
        *tag = h & 0x3f;
        if (p >= len)
            return false;
        if (d[p] < 192) {
            n = d[p++];
        } else if (d[p] < 224) {
            if (p + 1 >= len)
                return false;
            n = (size_t)((d[p] - 192) << 8) + d[p + 1] + 192;
            p += 2;
        } else if (d[p] == 255) {
            if (p + 4 >= len)
                return false;
            n = (size_t)d[p + 1] << 24 | (size_t)d[p + 2] << 16 | (size_t)d[p + 3] << 8 | d[p + 4];
            p += 5;
        } else {
            return false; /* partial lengths: never in a certificate */
        }
    } else { /* old format */
        *tag = (h >> 2) & 0x0f;
        int lt = h & 3;
        if (lt == 3)
            return false;
        size_t k = (size_t)1 << lt;
        if (p + k > len)
            return false;
        n = 0;
        for (size_t i = 0; i < k; i++)
            n = n << 8 | d[p + i];
        p += k;
    }
    if (n > len - p)
        return false;
    *body = p;
    *blen = n;
    *off = p + n;
    return true;
}

/* ----- the ring ----- */

void fk_ring_take(struct fk_ring *r, fsq_cert *cert)
{
    if (r->n == r->size) {
        size_t size = r->size ? 2 * r->size : 64;
        struct fk_entry *e = realloc(r->e, size * sizeof *e);
        if (!e)
            abort();
        r->e = e;
        r->size = size;
    }
    memset(&r->e[r->n], 0, sizeof r->e[r->n]);
    r->e[r->n].cert = cert;
    r->e[r->n].depth = -1;
    r->n++;
}

static void add(void *ctx, fsq_cert *cert, const char *error)
{
    (void)error;
    if (cert)
        fk_ring_take(ctx, cert);
}

long fk_ring_add(struct fk_ring *ring, const uint8_t *data, size_t len)
{
    return fsq_parse(data, len, add, ring);
}

static void entry_clear(struct fk_entry *e)
{
    free(e->keep_uid);
    free(e->keep);
    free(e->issuer);
    e->keep_uid = e->keep = NULL;
    e->issuer = NULL;
}

void fk_ring_free(struct fk_ring *ring)
{
    for (size_t i = 0; i < ring->n; i++) {
        entry_clear(&ring->e[i]);
        fsq_cert_free(ring->e[i].cert);
    }
    free(ring->e);
    free(ring->index);
    memset(ring, 0, sizeof *ring);
}

/* The key ID of a fingerprint: its last 8 bytes for v4, its first 8 for v6. */
static const uint8_t *keyid_of(const uint8_t *fpr, size_t len)
{
    return len == 20 ? fpr + 12 : fpr;
}

static int by_keyid(const void *a, const void *b)
{
    return memcmp(((const struct fk_keyid_ref *)a)->keyid, ((const struct fk_keyid_ref *)b)->keyid, 8);
}

static void index_build(struct fk_ring *ring)
{
    free(ring->index);
    ring->index = malloc((ring->n ? ring->n : 1) * sizeof *ring->index);
    if (!ring->index)
        abort();
    ring->n_index = 0;
    for (size_t i = 0; i < ring->n; i++) {
        const struct fsq_facts *f = ring->e[i].facts;
        if (!f || (f->fpr_len != 20 && f->fpr_len != 32))
            continue;
        memcpy(ring->index[ring->n_index].keyid, keyid_of(f->fpr, f->fpr_len), 8);
        ring->index[ring->n_index++].entry = i;
    }
    qsort(ring->index, ring->n_index, sizeof *ring->index, by_keyid);
}

size_t fk_ring_find(const struct fk_ring *ring, const uint8_t *issuer, size_t len)
{
    if ((len != 8 && len != 20 && len != 32) || !ring->index)
        return FK_NONE;
    struct fk_keyid_ref key;
    memcpy(key.keyid, len == 8 ? issuer : keyid_of(issuer, len), 8);
    const struct fk_keyid_ref *hit = bsearch(&key, ring->index, ring->n_index, sizeof key, by_keyid);
    if (!hit)
        return FK_NONE;
    /* Several certificates may share a key ID: walk them all. */
    while (hit > ring->index && !by_keyid(hit - 1, &key))
        hit--;
    for (; hit < ring->index + ring->n_index && !by_keyid(hit, &key); hit++) {
        const struct fsq_facts *f = ring->e[hit->entry].facts;
        if (len == 8 || (len == f->fpr_len && !memcmp(issuer, f->fpr, len)))
            return hit->entry;
    }
    return FK_NONE;
}

size_t fk_ring_find_fpr(const struct fk_ring *ring, const struct fk_fpr *fpr)
{
    if (ring->index)
        return fk_ring_find(ring, fpr->b, fpr->len);
    for (size_t i = 0; i < ring->n; i++) {
        const struct fsq_facts *f = ring->e[i].facts;
        if (f && f->fpr_len == fpr->len && !memcmp(f->fpr, fpr->b, fpr->len))
            return i;
    }
    return FK_NONE;
}

/* ----- first pass: each certificate alone ----- */

static bool starts(const struct fsq_uid *u, const char *prefix)
{
    size_t n = strlen(prefix);
    return u->len >= n && !memcmp(u->value, prefix, n);
}

static bool listed(const struct fk_fpr *list, size_t n, const struct fsq_facts *f)
{
    for (size_t i = 0; i < n; i++)
        if (list[i].len == f->fpr_len && !memcmp(list[i].b, f->fpr, f->fpr_len))
            return true;
    return false;
}

static void judge_cert(struct fk_entry *e, const struct fk_rules *rules)
{
    const struct fsq_facts *f = e->facts;
    e->keep_uid = calloc(f->n_uids ? f->n_uids : 1, 1);
    e->keep = calloc(f->n_certifications ? f->n_certifications : 1, 1);
    e->issuer = calloc(f->n_certifications ? f->n_certifications : 1, sizeof *e->issuer);
    if (!e->keep_uid || !e->keep || !e->issuer)
        abort();

    /* Uids: bound to the key and clean are kept (revoked ones too, with
     * their revocation); live are those not revoked. */
    size_t eids = 0, eid = 0, live = 0;
    size_t mail_uid = FK_NONE, fn_uid = FK_NONE;
    for (size_t u = 0; u < f->n_uids; u++) {
        const struct fsq_uid *uid = &f->uids[u];
        e->keep_uid[u] = uid->bound && fk_uid_is_clean(uid->value, uid->len);
        if (!e->keep_uid[u] || uid->revoked)
            continue;
        live++;
        if (starts(uid, "UID:urn:eid:") && uid->len > strlen("UID:urn:eid:")) {
            eids++;
            eid = u;
        }
        if (memchr(uid->value, '@', uid->len))
            mail_uid = u;
        if (starts(uid, "FN:"))
            fn_uid = u;
    }
    e->pgpid = eids == 1 && mail_uid != FK_NONE && fn_uid != FK_NONE;
    e->eid_uid = e->pgpid ? eid : FK_NONE;

    /* At most max_uids uids (§ 3.1). Always kept: the eid uid, the primary
     * uid, the last live FN: uid and the last live uid with an email
     * address, so that the cut never takes a certificate out of the PGP ID
     * format. Then the live uids in their order, then the revoked ones. */
    if (rules->max_uids) {
        size_t kept = 0;
        for (size_t u = 0; u < f->n_uids; u++)
            if (e->keep_uid[u] && (u == e->eid_uid || u == fn_uid || u == mail_uid
                                   || f->uids[u].primary))
                kept++;
        for (int revoked = 0; revoked <= 1; revoked++)
            for (size_t u = 0; u < f->n_uids; u++) {
                if (!e->keep_uid[u] || !f->uids[u].revoked != !revoked
                    || u == e->eid_uid || u == fn_uid || u == mail_uid || f->uids[u].primary)
                    continue;
                if (kept < rules->max_uids)
                    kept++;
                else
                    e->keep_uid[u] = 0;
            }
    }

    if (listed(rules->blocked, rules->n_blocked, f))
        e->refusal = FK_BLOCKED;
    else if (f->version != 4)
        e->refusal = FK_VERSION;
    else if (f->state == FSQ_INVALID)
        e->refusal = FK_INVALID;
    else if (!live && f->state == FSQ_LIVE)
        e->refusal = FK_NOUID;
    else if (eids > 1 && f->state == FSQ_LIVE)
        e->refusal = FK_EIDS;
    else if (rules->pgpid_only && !e->pgpid && f->state == FSQ_LIVE)
        e->refusal = FK_FORMAT;
    else
        e->refusal = FK_ACCEPTED;
}

/* ----- second pass: each certification ----- */

/* Same issuer: the same entry when known, the same bytes otherwise. */
static bool same_issuer(const struct fk_entry *e, size_t a, size_t b)
{
    if (e->issuer[a] != FK_NONE || e->issuer[b] != FK_NONE)
        return e->issuer[a] == e->issuer[b];
    const struct fsq_certification *x = &e->facts->certifications[a];
    const struct fsq_certification *y = &e->facts->certifications[b];
    return x->issuer_len == y->issuer_len && !memcmp(x->issuer, y->issuer, x->issuer_len);
}

/* The status of a certification's issuer (§ 2), worst first: what goes first
 * past the ceiling per uid (§ 3.3). */
enum issuer_class { IC_BROKEN, IC_REVOKED, IC_EXPIRED, IC_ABSENT, IC_UNLINKED, IC_LINKED };

static enum issuer_class issuer_class(const struct fk_ring *ring, size_t j, const struct fk_rules *rules,
                                      int64_t now)
{
    if (j == FK_NONE)
        return IC_ABSENT;
    const struct fk_entry *x = &ring->e[j];
    if (x->refusal != FK_ACCEPTED)
        return IC_BROKEN;
    if (x->facts->state == FSQ_REVOKED)
        return IC_REVOKED;
    int64_t expires = x->facts->expires;
    if (!expires && rules->assumed_validity) /* the expiry lent (§ 5.2) */
        expires = x->facts->created + rules->assumed_validity;
    if (x->facts->state == FSQ_EXPIRED || (expires > 0 && expires <= now))
        return IC_EXPIRED;
    return x->depth >= 0 ? IC_LINKED : IC_UNLINKED;
}

static void judge_certifications(struct fk_ring *ring, size_t i, const fsq_policy *policy, int64_t now,
                                 const struct fk_rules *rules)
{
    struct fk_entry *e = &ring->e[i];
    const struct fsq_facts *f = e->facts;
    uint8_t *class = calloc(f->n_certifications ? f->n_certifications : 1, 1);
    if (!class)
        abort();

    for (size_t n = 0; n < f->n_certifications; n++) {
        const struct fsq_certification *c = &f->certifications[n];
        e->issuer[n] = FK_NONE;
        e->keep[n] = FK_DROP;
        /* § 3.3: on any live uid kept. */
        if (!e->keep_uid[c->uid] || f->uids[c->uid].revoked)
            continue;
        /* § 3.3: not dated in the future, past the clock skew allowed. */
        if (c->created > now + FK_CLOCK_SKEW)
            continue;
        size_t j = fk_ring_find(ring, c->issuer, c->issuer_len);
        if (j == i)
            continue;
        class[n] = (uint8_t)issuer_class(ring, j, rules, now);
        if (j == FK_NONE || ring->e[j].refusal != FK_ACCEPTED) {
            e->keep[n] = FK_UNVERIFIED; /* issuer absent: § 3.3 */
            continue;
        }
        e->issuer[n] = j;
        switch (fsq_certification_verify(e->cert, n, ring->e[j].cert, policy, now)) {
        case FSQ_VALID:
            e->keep[n] = c->type == FSQ_CERTIFICATION_REVOCATION ? FK_REVOKES : FK_COUNTED;
            break;
        case FSQ_UNSUPPORTED:
            e->keep[n] = FK_UNVERIFIED; /* § 3.5 */
            break;
        default: /* bad, refused by the policy, error */
            break;
        }
    }

    /* One word per issuer and uid: the latest. */
    for (size_t a = 0; a < f->n_certifications; a++) {
        if (e->keep[a] == FK_DROP)
            continue;
        for (size_t b = 0; b < f->n_certifications; b++) {
            if (b == a || e->keep[b] == FK_DROP)
                continue;
            if (f->certifications[a].uid != f->certifications[b].uid || !same_issuer(e, a, b))
                continue;
            int64_t ta = f->certifications[a].created, tb = f->certifications[b].created;
            if (tb > ta || (tb == ta && b > a)) {
                e->keep[a] = FK_DROP;
                break;
            }
        }
    }

    /* The ceiling per uid: the worst issuer first (Broken, Revoked,
     * Expired, absent, Unlinked, Linked), the oldest first among equals. */
    for (size_t u = 0; u < f->n_uids; u++) {
        for (;;) {
            size_t count = 0, worst = FK_NONE;
            for (size_t n = 0; n < f->n_certifications; n++) {
                if (e->keep[n] == FK_DROP || f->certifications[n].uid != u)
                    continue;
                count++;
                if (worst == FK_NONE || class[n] < class[worst]
                    || (class[n] == class[worst]
                        && f->certifications[n].created < f->certifications[worst].created))
                    worst = n;
            }
            if (count <= rules->max_certs_per_uid)
                break;
            e->keep[worst] = FK_DROP;
        }
    }
    free(class);
}

void fk_rules_apply(struct fk_ring *ring, const struct fk_rules *rules,
                    const fsq_policy *policy, int64_t now)
{
    fk_rules_apply_to(ring, rules, policy, now, FK_NONE);
}

void fk_rules_apply_to(struct fk_ring *ring, const struct fk_rules *rules,
                       const fsq_policy *policy, int64_t now, size_t only)
{
    for (size_t i = 0; i < ring->n; i++) {
        struct fk_entry *e = &ring->e[i];
        entry_clear(e);
        e->facts = fsq_cert_facts(e->cert, policy, now);
        /* depth stays: the issuers' Linked or Unlinked, for the ceiling. */
    }
    index_build(ring);
    for (size_t i = 0; i < ring->n; i++) {
        struct fk_entry *e = &ring->e[i];
        if (e->facts)
            judge_cert(e, rules);
        else
            e->refusal = FK_INVALID; /* the library could not read it */
    }
    for (size_t i = 0; i < ring->n; i++)
        if (ring->e[i].refusal == FK_ACCEPTED && (only == FK_NONE || only == i))
            judge_certifications(ring, i, policy, now, rules);
}
