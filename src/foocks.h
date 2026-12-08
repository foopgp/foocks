/* foocks.h - the rules of SPEC.md, in C.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * What the packets say comes from sq/foocks_sq.h; every decision is taken
 * here (docs/IMPLEMENTATION.md).
 */
#ifndef FOOCKS_H
#define FOOCKS_H

#include "foocks_sq.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A fingerprint: 20 bytes (v4) or 32 (v6). */
struct fk_fpr {
    uint8_t len;
    uint8_t b[32];
};

/* Parse 40 or 64 hex digits (spaces allowed). */
bool fk_fpr_parse(const char *hex, struct fk_fpr *out);

/* The configuration items that decide what is kept (SPEC § 3, § 5). */
struct fk_rules {
    bool pgpid_only;               /* § 3.2, default false */
    bool accept_sha1;              /* § 3.1, default false */
    bool expired_certifiers_count; /* § 5.2, default false */
    unsigned max_depth;            /* § 5.1, default 8 */
    unsigned max_certs_per_uid;    /* § 3.3, default 512 */
    unsigned max_uids;             /* § 3.1, per certificate, default 32 */
    unsigned max_attributes;       /* § 3.1, per certificate, default 4 */
    size_t max_packet_size;        /* § 3.1, default 32768 */
    size_t max_attribute_size;     /* § 3.1, default 65536 */
    const struct fk_fpr *roots;
    size_t n_roots;
    const struct fk_fpr *blocked;  /* § 3.4 */
    size_t n_blocked;
    /* cleaning (§ 3.3, § 5.2), in seconds */
    int64_t unlinked_retention;    /* default 6 months */
    int64_t revoked_retention;     /* default 1 year */
    int64_t expired_retention;     /* default 2 years */
    int64_t broken_retention;      /* default 2 months */
    int64_t log_retention;         /* the journal, § 10: default 3 months */
    int64_t assumed_validity;      /* § 5.2: the expiry lent to a certificate without one,
                                    * from its creation; default 5 years, 0 none */
};

void fk_rules_default(struct fk_rules *r);

/* Why a certificate is refused (§ 3.1, § 3.2). */
enum fk_refusal {
    FK_ACCEPTED = 0,
    FK_BLOCKED,  /* on the block list */
    FK_VERSION,  /* not version 4 (§ 3.5) */
    FK_INVALID,  /* no valid self-signature under the policy: weak keys too */
    FK_FORMAT,   /* not in PGP ID format, under pgpid_only */
    FK_NOUID,    /* no live user ID: every one revoked */
    FK_EIDS,     /* several live eid uids */
};
#define FK_N_REFUSALS 7

const char *fk_refusal_name(enum fk_refusal r);
const char *fk_refusal_code(enum fk_refusal r);

/* A stored certificate refused for R is Broken and kept as it is,
 * broken_retention, for its holder to mend (§ 5.2); refused for another
 * reason, it goes after unlinked_retention. */
bool fk_refusal_mendable(enum fk_refusal r);

/* Raised when the code's own rules change: a store judges every
 * certificate again, as when the configured rules change. */
#define FK_RULES_VERSION 7

/* § 3.3: how far in the future a certification may be dated, for clocks
 * that differ. */
#define FK_CLOCK_SKEW (2 * 3600)

/* What becomes of one certification (§ 3.3). */
enum fk_keep {
    FK_DROP = 0,      /* not kept */
    FK_COUNTED,       /* kept, verified: counts for reachability */
    FK_UNVERIFIED,    /* kept, not counted: issuer absent or algorithm unknown */
    FK_REVOKES,       /* kept: the issuer's latest word, a revocation */
};

/* One certificate and what the rules make of it. */
struct fk_entry {
    fsq_cert *cert;
    const struct fsq_facts *facts;
    enum fk_refusal refusal;
    bool pgpid;            /* in PGP ID format (§ 3.2) */
    size_t eid_uid;        /* its eid uid, when pgpid */
    uint8_t *keep_uid;     /* per uid of the facts */
    uint8_t *keep;         /* per certification of the facts: enum fk_keep */
    size_t *issuer;        /* per certification: index in the ring, or FK_NONE */
    int depth;             /* § 5.1: -1 unlinked; set by the caller for issuers */
};

#define FK_NONE ((size_t)-1)

/* A set of certificates, in memory, with an index by key ID built by
 * fk_rules_apply(). */
struct fk_ring {
    struct fk_entry *e;
    size_t n, size;
    struct fk_keyid_ref *index;
    size_t n_index;
};

struct fk_keyid_ref {
    uint8_t keyid[8];
    size_t entry;
};

/* Add every certificate of DATA; the ring owns them. Returns how many, or
 * -1 if DATA cannot be read. */
long fk_ring_add(struct fk_ring *ring, const uint8_t *data, size_t len);
/* Add CERT; the ring owns it. */
void fk_ring_take(struct fk_ring *ring, fsq_cert *cert);
void fk_ring_free(struct fk_ring *ring);

/* The entry whose primary key is ISSUER (fingerprint, or key ID), or FK_NONE. */
size_t fk_ring_find(const struct fk_ring *ring, const uint8_t *issuer, size_t len);
size_t fk_ring_find_fpr(const struct fk_ring *ring, const struct fk_fpr *fpr);

/* § 3: facts, refusal, format, and the fate of every uid and certification
 * of every certificate in the ring, under RULES and POLICY at NOW. */
void fk_rules_apply(struct fk_ring *ring, const struct fk_rules *rules,
                    const fsq_policy *policy, int64_t now);

/* The same, but the certifications of entry ONLY alone are judged (the
 * others are there as issuers); FK_NONE: all of them. */
void fk_rules_apply_to(struct fk_ring *ring, const struct fk_rules *rules,
                       const fsq_policy *policy, int64_t now, size_t only);

/* § 5.1 on a plain graph: a node per certificate, an edge per
 * certification that counts. Sets every node's depth (-1: unlinked). */
struct fk_node {
    int state;       /* enum fsq_state */
    int64_t expires; /* 0: does not expire */
    bool accepted;
    bool root;
    int depth;
};

struct fk_edge {
    size_t src, dst; /* issuer, certified: indexes of nodes */
    int64_t created;
};

/* Can SRC carry what it certified at CREATED? Live, or expired when
 * expired_certifiers_count lets what it certified before its expiry count
 * (§ 5.2). The one definition, for the walk and for store.c's incremental
 * reachability. */
bool fk_carries(const struct fk_node *src, int64_t created, const struct fk_rules *rules);

void fk_walk(struct fk_node *nodes, size_t n, const struct fk_edge *edges, size_t n_edges,
             const struct fk_rules *rules);

bool fk_is_root(const struct fk_rules *rules, const uint8_t *fpr, size_t len);

/* § 5.1: depth of every certificate of the ring. Needs fk_rules_apply(). */
void fk_reach(struct fk_ring *ring, const struct fk_rules *rules);

/* One OpenPGP packet of D[0..LEN] at *OFF: its tag, the offset and length
 * of its body; *OFF moves past it. False at a malformed or partial-length
 * packet (never in a certificate). */
bool fk_packet(const uint8_t *d, size_t len, size_t *off, int *tag, size_t *body, size_t *blen);

/* A uid foocks keeps: valid UTF-8, no control character (§ 3.1). */
bool fk_uid_is_clean(const uint8_t *s, size_t len);

#endif /* FOOCKS_H */
