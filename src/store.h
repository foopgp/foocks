/* store.h - where the certificates are kept (SPEC.md § 4, § 7).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * The store keeps each certificate as the rules left it, and beside it
 * what the rules found: every certification's verdict, issuer and arrival
 * time, every certificate's state, depth and first sight. A signature is
 * verified once, when it arrives; reachability is recomputed from the
 * stored verdicts.
 */
#ifndef FOOCKS_STORE_H
#define FOOCKS_STORE_H

#include "foocks.h"

struct fk_store;

/* Open LOCATION, "sqlite:PATH", creating the database if needed. */
struct fk_store *fk_store_open(const char *location, char *err, size_t errlen);
void fk_store_close(struct fk_store *s);

enum fk_outcome {
    FK_NEW,
    FK_UPDATED,
    FK_UNCHANGED,
    FK_REFUSED,
    FK_REMOVED, /* by another program, from the backend (fk_store_sync) */
    FK_FAILED,  /* accepted, but the backend cannot hold it: a server error */
    FK_DELETED, /* by the rules, at a cleaning run (fk_store_clean) */
};

const char *fk_outcome_name(enum fk_outcome o);

/* What became of one submitted certificate. FPR is NULL when the
 * certificate could not be read at all. */
typedef void (*fk_submit_cb)(void *ctx, const struct fk_fpr *fpr, enum fk_outcome outcome,
                             const char *why);

/* § 4: submit every certificate of DATA, then recompute reachability.
 * Returns how many certificates changed the store (new or updated), or -1
 * on a store error. */
long fk_store_submit(struct fk_store *s, const struct fk_rules *rules, const fsq_policy *policy,
                     int64_t now, const uint8_t *data, size_t len, fk_submit_cb cb, void *ctx);

/* Read the whole backend (certd, keybox): what other programs added or
 * changed is judged as a submission, what they removed is removed. The
 * first time a backend is used, it receives every certificate of the
 * index instead. Returns how many certificates changed, or -1. */
long fk_store_sync(struct fk_store *s, const struct fk_rules *rules, const fsq_policy *policy,
                   int64_t now, fk_submit_cb cb, void *ctx);

/* A cleaning run (§ 3.3, § 5.2): if the rules that decide what is kept
 * changed, every certificate is judged again; certifications whose issuer
 * has not come within the grace period are dropped; then go the
 * certificates unlinked (or refused under new rules) past the grace
 * period, the revoked past revoked_retention, the expired past
 * expired_retention. Returns how many were deleted, or -1. */
long fk_store_clean(struct fk_store *s, const struct fk_rules *rules, const fsq_policy *policy, int64_t now,
                    fk_submit_cb cb, void *ctx);

/* § 5.1: the depths brought up to date, from what changed since the last
 * time (a whole walk when the roots, max_depth or expired_certifiers_count
 * changed), then the collisions. */
bool fk_store_reach(struct fk_store *s, const struct fk_rules *rules, int64_t now);

/* For tests: how many certificates a whole walk would give another depth
 * than the stored one (0: the incremental depths are right), or -1. */
long fk_store_reach_check(struct fk_store *s, const struct fk_rules *rules, int64_t now);

/* An entry of the journal (§ 10). EVENT: the outcomes of submissions
 * (new, updated, unchanged, refused, failed), deleted, removed, linked,
 * unlinked, broken, mended, collision, passed-on, dropped, caught-up.
 * STATUS (LUERB, 0 when the certificate is not stored) and SERVED (the
 * SHA-256 of the copy served, or NULL) are as they were after the event.
 * DETAIL says why, for people, never with a user ID or an address; EXTRA
 * holds the further members of the entry's JSON object ("reason", "kind",
 * "with"...), already written, or "". LEVEL: syslog's (FK_ERR...,
 * util.h). */
struct fk_log_entry {
    int64_t seq, time;
    const char *event;
    const struct fk_fpr *fpr;
    const char *detail;
    char status;
    const uint8_t *served;
    const char *extra;
    int level;
};
typedef void (*fk_log_cb)(void *ctx, const struct fk_log_entry *e);

/* Newest first: the entries from FROM back to TO (seconds since the
 * epoch), at level MIN_LEVEL or more serious, at most LIMIT. Returns how
 * many, or -1. */
long fk_store_log(struct fk_store *s, int64_t from, int64_t to, int min_level, long limit, fk_log_cb cb,
                  void *ctx);

/* Oldest first: the entries after sequence number AFTER, at level
 * MIN_LEVEL or more serious, at most LIMIT. */
long fk_store_log_after(struct fk_store *s, int64_t after, int min_level, long limit, fk_log_cb cb, void *ctx);

/* The journal's identity (32 hex digits, drawn when the index was made: a
 * new one means a new journal, its sequence numbers started again), its
 * oldest entry still kept and its newest ever written (0 and 0: none). */
bool fk_store_journal_id(struct fk_store *s, char id[33], int64_t *first_seq, int64_t *last_seq);

/* The fingerprint tree (§ 6.2): a Merkle tree over every certificate
 * served, by fingerprint, three levels of two hex digits. PREFIX is ""
 * (the root) or 2, 4 or 6 upper-case hex digits. */
bool fk_store_tree_node(struct fk_store *s, const char *prefix, long long *count, uint8_t hash[32]);
/* The children of PREFIX that are not empty, in order. */
typedef void (*fk_tree_cb)(void *ctx, const char *prefix, long long count, const uint8_t hash[32]);
long fk_store_tree_children(struct fk_store *s, const char *prefix, fk_tree_cb cb, void *ctx);
/* Every certificate below PREFIX, in fingerprint order, with the SHA-256
 * of its served copy. */
typedef void (*fk_entry_cb)(void *ctx, const struct fk_fpr *fpr, const uint8_t served[32]);
long fk_store_tree_entries(struct fk_store *s, const char *prefix, fk_entry_cb cb, void *ctx);
/* The same, with each certificate's status at NOW (L, U, E, R or B of
 * CLUERB, SPEC § 2): read at the time, never part of the tree's hashes. */
typedef void (*fk_status_entry_cb)(void *ctx, const struct fk_fpr *fpr, const uint8_t served[32], char status);
long fk_store_tree_statuses(struct fk_store *s, const char *prefix, int64_t now, fk_status_entry_cb cb, void *ctx);
/* The certificate of ISSUER (a fingerprint, or a key ID of 8 bytes) is
 * stored: NAME gets what names its holder -- the FN: name, else the email
 * address, else the eid; "" if none. From the index, no certificate
 * parsed. */
bool fk_store_signer(struct fk_store *s, const uint8_t *issuer, size_t len, char *name, size_t namelen);

/* foocks-sync's merge mode (SPEC § 9.4): what a shared backend (a keybox,
 * a pgp.cert.d) holds is never taken away -- it gets the union of its copy
 * and what the rules keep, while the index keeps what the rules keep. */
void fk_store_set_merge(struct fk_store *s, bool merge);

/* The journal's entries to CB rather than to the index (foocks-sync: to
 * syslog; nobody follows its journal). */
typedef void (*fk_journal_cb)(void *ctx, int level, const char *event, const struct fk_fpr *fpr,
                              const char *detail);
void fk_store_set_journal(struct fk_store *s, fk_journal_cb cb, void *ctx);

/* The least serious entries kept (§ 10; FK_INFO until told): never less
 * than notice, which a follower needs. */
void fk_store_set_log_level(struct fk_store *s, int level);

/* FPR deleted, from the index and the backend (foocks-sync's mirror mode):
 * the journal says "deleted", reason CODE. False if it was not stored. */
bool fk_store_forget(struct fk_store *s, const struct fk_rules *rules, const struct fk_fpr *fpr, int64_t now,
                     const char *code);

/* The SHA-256 of the copy of FPR served, if stored. */
bool fk_store_served(struct fk_store *s, const struct fk_fpr *fpr, uint8_t out[32]);

/* Statistics (/pks/stats, SPEC § 6.1). */
struct fk_stats {
    long certificates;
    long status[5];       /* L, U, E, R, B */
    long version[8];      /* by key version */
    long depth[16];       /* Linked, by depth (the last: 15 and more) */
    long certifications;  /* kept, counted for links */
    long events_day;      /* journal entries in the last 24 hours */
    long submitted_day;   /* of which submissions */
    long deleted_day;     /* of which deletions by the rules */
};

/* The letters of CLUERB a server gives: never C, a person's own (SPEC § 2). */
#define FK_STATUSES "LUERB"
bool fk_store_stats(struct fk_store *s, int64_t now, struct fk_stats *out);

/* Propagation (§ 9.2). The outbox: what is to be passed on to a peer, the
 * submission as received. */
struct fk_outbox {
    long long id;
    char peer[256]; /* the peer's host: who it is */
    char url[4400]; /* where it goes, peers= included */
    char *body;     /* malloc'd */
    size_t len;
    int64_t created;
    int tries;
};

bool fk_store_outbox_add(struct fk_store *s, const char *peer, const char *url, const char *body, size_t len,
                         int64_t now);
/* The next one due at NOW, if any; free OUT->body. */
bool fk_store_outbox_next(struct fk_store *s, int64_t now, struct fk_outbox *out);
/* Delivered (journal: "passed on"), or tried again later (1 minute,
 * doubling, at most 6 hours) as long as the next try falls within
 * RETRY_FOR of its creation; otherwise "dropped", with WHY. */
void fk_store_outbox_result(struct fk_store *s, const struct fk_outbox *o, bool delivered, const char *why,
                            int64_t now, int64_t retry_for);
long fk_store_outbox_count(struct fk_store *s);

/* How far SOURCE's journal (a peer, or the server foocks-sync follows) has
 * been taken in: its identity ("" never) and the last sequence number. */
bool fk_store_followed(struct fk_store *s, const char *source, char journal[33], int64_t *seq);
void fk_store_set_followed(struct fk_store *s, const char *source, const char *journal, int64_t seq,
                           int64_t now);

/* An entry of the journal, from outside the store (propagation). */
void fk_store_journal(struct fk_store *s, int64_t now, const char *event, const struct fk_fpr *fpr,
                      const char *detail);

/* What the store knows of the certificate FPR. */
struct fk_status {
    bool found;
    int state; /* enum fsq_state */
    int depth; /* -1: unlinked */
    int64_t first_seen;
    int64_t unreachable_since; /* 0: linked */
    int refusal;               /* enum fk_refusal: Broken when not 0 */
    char status;               /* L, U, E, R or B of CLUERB (SPEC § 2) */
};

bool fk_store_status(struct fk_store *s, const struct fk_fpr *fpr, struct fk_status *out);

/* The certificate whose primary key or subkey has this fingerprint or key
 * ID (8, 20 or 32 bytes), as stored, binary. Free with free(). */
bool fk_store_get(struct fk_store *s, const uint8_t *id, size_t len, uint8_t **out, size_t *outlen);

/* When the copy served of the certificate FPR last changed, 0 when it is
 * not stored (Last-Modified, [draft-ietf-openpgp-hkp-02] § 7.3). */
int64_t fk_store_updated(struct fk_store *s, const uint8_t *fpr, size_t len);

/* The fingerprints of the certificates whose primary key or a subkey has
 * this fingerprint or key ID (8, 20 or 32 bytes), at most MAX. */
size_t fk_store_find_id(struct fk_store *s, const uint8_t *id, size_t len, struct fk_fpr *out, size_t max);

/* The fingerprints of the certificates carrying the email address, eid,
 * name or whole uid TEXT (exact; the address case-insensitive), at most
 * MAX. */
enum fk_ident { FK_IDENT_EMAIL = 1, FK_IDENT_EID = 2, FK_IDENT_FN = 3, FK_IDENT_UID = 4 /* whole */ };
size_t fk_store_search(struct fk_store *s, enum fk_ident kind, const char *text,
                       struct fk_fpr *out, size_t max);

/* A text search (SPEC § 6): an email address, case-insensitive, and if it
 * finds nothing, a whole uid and a part of an eid of at least
 * FK_EID_PART_MIN characters, both case-sensitive. At most MAX
 * fingerprints; *OVER when more certificates match. */
#define FK_EID_PART_MIN 4
size_t fk_store_find_text(struct fk_store *s, const char *text, struct fk_fpr *out, size_t max, bool *over);

/* What HKP's search= SEARCH names (SPEC § 6): 0x and a long key ID or a
 * fingerprint, and nothing else; otherwise fk_store_find_text(). Up to MAX
 * fingerprints in OUT, their number in *N. Returns 0, or an HTTP status
 * with WHY: 400 for a bad search (0x and a short key ID among them), 413
 * for more than MAX certificates. */
int fk_store_resolve(struct fk_store *s, const char *search, struct fk_fpr *out, size_t max, size_t *n,
                     const char **why);

/* Everywhere, for an admin: a key ID of any length or a fingerprint, 0x
 * or not, short key IDs too, and the text search; up to MAX, *OVER when
 * more certificates match. */
size_t fk_store_find_any(struct fk_store *s, const char *search, struct fk_fpr *out, size_t max, bool *over);

#endif /* FOOCKS_STORE_H */
