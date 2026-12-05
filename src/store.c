/* store.c - the SQLite store (SPEC.md § 4, § 7).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * A submission, certificate by certificate: merge it with the stored copy,
 * bring its issuers from the store, apply § 3 to it alone, rebuild it from
 * what is kept, and write it with every certification's verdict. A
 * certificate that arrives may be the issuer others were waiting for:
 * their certifications are judged again. Then § 5.1 over the whole store,
 * from the stored verdicts, without verifying anything again.
 */
#include "store.h"
#include "backend.h"

#include <openssl/evp.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>


struct fk_store {
    sqlite3 *db;
    int64_t now; /* the time of the run in progress, for statuses */
    sqlite3_int64 *pending;    /* changed in this run: collisions looked for after § 5.1 */
    int prev_refusal;          /* load(): the stored certificate's refusal */
    size_t n_pending, size_pending;
    uint8_t received[32]; /* load(): the stored certificate's "received" */
    struct fk_backend *be;
    char location[4200];
};

static const char schema[] =
    "PRAGMA foreign_keys = ON;"
    "PRAGMA journal_mode = WAL;"
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);"
    "INSERT OR IGNORE INTO meta VALUES ('schema', '1');"
    /* A certificate as the rules left it, and what the store knows of it. */
    "CREATE TABLE IF NOT EXISTS cert ("
    "  id INTEGER PRIMARY KEY,"
    "  fpr BLOB UNIQUE NOT NULL,"
    "  version INTEGER NOT NULL,"
    "  state INTEGER NOT NULL,"   /* enum fsq_state, when last judged */
    "  created INTEGER NOT NULL,"
    "  expires INTEGER NOT NULL," /* 0: does not expire */
    "  pgpid INTEGER NOT NULL,"
    "  data BLOB NOT NULL,"
    "  first_seen INTEGER NOT NULL,"
    "  updated INTEGER NOT NULL,"
    "  depth INTEGER NOT NULL DEFAULT -1,"
    "  unreachable_since INTEGER,"
    "  tag BLOB," /* the backend's tag of the copy written there */
    "  received BLOB," /* SHA-256 of the last copy received, as received */
    "  revoked_at INTEGER NOT NULL DEFAULT 0,"
    "  refusal INTEGER NOT NULL DEFAULT 0," /* enum fk_refusal, when the rules changed */
    "  refused_since INTEGER);"
    /* Every key of a certificate, primary and subkeys, by key ID. */
    "CREATE TABLE IF NOT EXISTS key ("
    "  keyid BLOB NOT NULL,"
    "  fpr BLOB NOT NULL,"
    "  is_primary INTEGER NOT NULL,"
    "  cert INTEGER NOT NULL REFERENCES cert(id) ON DELETE CASCADE);"
    "CREATE INDEX IF NOT EXISTS key_keyid ON key(keyid);"
    "CREATE INDEX IF NOT EXISTS key_fpr ON key(fpr);"
    "CREATE INDEX IF NOT EXISTS key_cert ON key(cert);"
    /* What a certificate can be searched by (§ 6). */
    "CREATE TABLE IF NOT EXISTS ident ("
    "  kind INTEGER NOT NULL,"
    "  value TEXT NOT NULL,"
    "  cert INTEGER NOT NULL REFERENCES cert(id) ON DELETE CASCADE);"
    "CREATE INDEX IF NOT EXISTS ident_value ON ident(kind, value);"
    "CREATE INDEX IF NOT EXISTS ident_cert ON ident(cert);"
    /* Every certification kept, with its verdict (enum fk_keep). */
    "CREATE TABLE IF NOT EXISTS certification ("
    "  target INTEGER NOT NULL REFERENCES cert(id) ON DELETE CASCADE,"
    "  sig BLOB NOT NULL,"
    "  issuer BLOB NOT NULL,"
    "  issuer_keyid BLOB NOT NULL,"
    "  keep INTEGER NOT NULL,"
    "  created INTEGER NOT NULL,"
    "  arrived INTEGER NOT NULL,"
    "  PRIMARY KEY (target, sig));"
    "CREATE INDEX IF NOT EXISTS certification_issuer ON certification(issuer_keyid, keep);"
    /* The journal (§ 10): certificates by fingerprint only. */
    "CREATE TABLE IF NOT EXISTS journal ("
    "  seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  time INTEGER NOT NULL,"
    "  event TEXT NOT NULL,"
    "  fpr BLOB,"
    "  detail TEXT NOT NULL DEFAULT '');"
    "CREATE INDEX IF NOT EXISTS journal_time ON journal(time);"
    /* Propagation (§ 9.2): what is to be passed on, peer by peer, and how
     * far each peer's journal has been read. */
    "CREATE TABLE IF NOT EXISTS outbox ("
    "  id INTEGER PRIMARY KEY,"
    "  peer TEXT NOT NULL,"
    "  url TEXT NOT NULL,"
    "  body BLOB NOT NULL,"
    "  created INTEGER NOT NULL,"
    "  next_try INTEGER NOT NULL,"
    "  tries INTEGER NOT NULL DEFAULT 0);"
    "CREATE INDEX IF NOT EXISTS outbox_next ON outbox(next_try);"
    "CREATE TABLE IF NOT EXISTS peer (host TEXT PRIMARY KEY, caught_up INTEGER NOT NULL);";

static sqlite3_stmt *prep(struct fk_store *s, const char *sql);
static char letter(int state, int refusal, int64_t expires, int depth, int64_t now);

const char *fk_outcome_name(enum fk_outcome o)
{
    switch (o) {
    case FK_NEW: return "new";
    case FK_UPDATED: return "updated";
    case FK_UNCHANGED: return "unchanged";
    case FK_REFUSED: return "refused";
    case FK_REMOVED: return "removed";
    case FK_FAILED: return "failed";
    case FK_DELETED: return "deleted";
    }
    return "?";
}

struct fk_store *fk_store_open(const char *location, char *err, size_t errlen)
{
    char index[4200];
    struct fk_backend *be = fk_backend_open(location, index, sizeof index, err, errlen);
    if (!be)
        return NULL;
    struct fk_store *s = calloc(1, sizeof *s);
    if (!s)
        abort();
    s->be = be;
    snprintf(s->location, sizeof s->location, "%s", location);
    char *msg = NULL;
    if (sqlite3_open_v2(index, &s->db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK
        || sqlite3_exec(s->db, schema, NULL, NULL, &msg) != SQLITE_OK) {
        snprintf(err, errlen, "%s: %s", index, msg ? msg : sqlite3_errmsg(s->db));
        sqlite3_free(msg);
        sqlite3_close(s->db);
        fk_backend_close(be);
        free(s);
        return NULL;
    }
    sqlite3_busy_timeout(s->db, 5000);
    /* A new index knows its backend from the start: no first sync to
     * populate it, and what others remove is seen as removed. */
    sqlite3_stmt *st = prep(s, "INSERT INTO meta SELECT 'backend', ? WHERE NOT EXISTS (SELECT 1 FROM cert)"
                               " AND NOT EXISTS (SELECT 1 FROM meta WHERE key = 'backend')");
    if (st) {
        sqlite3_bind_text(st, 1, location, -1, SQLITE_STATIC);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    return s;
}

void fk_store_close(struct fk_store *s)
{
    if (!s)
        return;
    sqlite3_close(s->db);
    fk_backend_close(s->be);
    free(s->pending);
    free(s);
}

/* ----- small helpers ----- */

static sqlite3_stmt *prep(struct fk_store *s, const char *sql)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s->db, sql, -1, &st, NULL) != SQLITE_OK) {
        fprintf(stderr, "foocks: store: %s: %s\n", sql, sqlite3_errmsg(s->db));
        return NULL;
    }
    return st;
}

static bool exec(struct fk_store *s, const char *sql)
{
    char *msg = NULL;
    if (sqlite3_exec(s->db, sql, NULL, NULL, &msg) == SQLITE_OK)
        return true;
    fprintf(stderr, "foocks: store: %s: %s\n", sql, msg ? msg : "?");
    sqlite3_free(msg);
    return false;
}

static const uint8_t *keyid_of(const uint8_t *fpr, size_t len)
{
    return len == 20 ? fpr + 12 : fpr;
}

/* One entry of the journal (§ 10). */
static void journal(struct fk_store *s, int64_t now, const char *event, const struct fk_fpr *fpr,
                    const char *detail)
{
    sqlite3_stmt *st = prep(s, "INSERT INTO journal (time, event, fpr, detail) VALUES (?, ?, ?, ?)");
    if (!st)
        return;
    sqlite3_bind_int64(st, 1, now);
    sqlite3_bind_text(st, 2, event, -1, SQLITE_STATIC);
    if (fpr && fpr->len)
        sqlite3_bind_blob(st, 3, fpr->b, fpr->len, SQLITE_STATIC);
    sqlite3_bind_text(st, 4, detail ? detail : "", -1, SQLITE_STATIC);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

/* The stored copy of FPR: its row id and certificate, or 0. */
static sqlite3_int64 load(struct fk_store *s, const uint8_t *fpr, size_t len, fsq_cert **cert,
                          uint8_t **data, size_t *dlen, int64_t *first_seen);

struct one {
    fsq_cert *cert;
};

static void take_one(void *ctx, fsq_cert *cert, const char *error)
{
    struct one *o = ctx;
    (void)error;
    if (!cert)
        return;
    if (o->cert)
        fsq_cert_free(cert); /* a stored copy is one certificate */
    else
        o->cert = cert;
}

static sqlite3_int64 load(struct fk_store *s, const uint8_t *fpr, size_t len, fsq_cert **cert,
                          uint8_t **data, size_t *dlen, int64_t *first_seen)
{
    sqlite3_stmt *st = prep(s, "SELECT id, data, first_seen, received, refusal FROM cert WHERE fpr = ?");
    s->prev_refusal = 0;
    sqlite3_int64 id = 0;
    if (!st)
        return 0;
    sqlite3_bind_blob(st, 1, fpr, (int)len, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) {
        id = sqlite3_column_int64(st, 0);
        const void *b = sqlite3_column_blob(st, 1);
        size_t n = (size_t)sqlite3_column_bytes(st, 1);
        if (first_seen)
            *first_seen = sqlite3_column_int64(st, 2);
        s->prev_refusal = sqlite3_column_int(st, 4);
        if (sqlite3_column_bytes(st, 3) == 32)
            memcpy(s->received, sqlite3_column_blob(st, 3), 32);
        else
            memset(s->received, 0, 32);
        if (cert) {
            struct one o = { NULL };
            fsq_parse(b, n, take_one, &o);
            *cert = o.cert;
        }
        if (data) {
            *data = malloc(n ? n : 1);
            if (!*data)
                abort();
            memcpy(*data, b, n);
            *dlen = n;
        }
    }
    sqlite3_finalize(st);
    return id;
}

/* Bring into RING the certificates that issued the certifications of
 * FACTS, from the store, each once. */
static void bring_issuers(struct fk_store *s, struct fk_ring *ring, const struct fsq_facts *f)
{
    sqlite3_stmt *st = prep(s, "SELECT c.id, c.data FROM key k JOIN cert c ON c.id = k.cert"
                               " WHERE k.keyid = ? AND k.is_primary = 1");
    if (!st)
        return;
    sqlite3_int64 *seen = calloc(f->n_certifications + 1, sizeof *seen);
    size_t n_seen = 0;
    if (!seen)
        abort();
    for (size_t n = 0; n < f->n_certifications; n++) {
        const struct fsq_certification *c = &f->certifications[n];
        if (c->issuer_len != 8 && c->issuer_len != 20 && c->issuer_len != 32)
            continue;
        sqlite3_reset(st);
        sqlite3_bind_blob(st, 1, c->issuer_len == 8 ? c->issuer : keyid_of(c->issuer, c->issuer_len), 8,
                          SQLITE_STATIC);
        while (sqlite3_step(st) == SQLITE_ROW) {
            sqlite3_int64 id = sqlite3_column_int64(st, 0);
            bool dup = false;
            for (size_t k = 0; k < n_seen; k++)
                dup |= seen[k] == id;
            if (dup)
                continue;
            seen[n_seen++] = id;
            struct one o = { NULL };
            fsq_parse(sqlite3_column_blob(st, 1), (size_t)sqlite3_column_bytes(st, 1), take_one, &o);
            if (o.cert)
                fk_ring_take(ring, o.cert);
        }
    }
    free(seen);
    sqlite3_finalize(st);
}

/* What a uid can be searched by: the address of "Name <address>" or of a
 * bare address, in lower case; the eid; the name of FN:. */
static void add_idents(sqlite3_stmt *st, sqlite3_int64 cert, const struct fsq_uid *u)
{
    char buf[1024];
    size_t len = u->len < sizeof buf - 1 ? u->len : sizeof buf - 1;
    memcpy(buf, u->value, len);
    buf[len] = 0;
    int kind = 0;
    const char *value = NULL;
    if (!strncmp(buf, "UID:urn:eid:", 12) && buf[12]) {
        kind = FK_IDENT_EID, value = buf + 12;
    } else if (!strncmp(buf, "FN:", 3) && buf[3]) {
        kind = FK_IDENT_FN, value = buf + 3;
    } else {
        char *lt = strrchr(buf, '<'), *gt = lt ? strchr(lt, '>') : NULL;
        if (lt && gt && memchr(lt, '@', (size_t)(gt - lt))) {
            *gt = 0;
            value = lt + 1;
        } else if (strchr(buf, '@') && !strchr(buf, ' ')) {
            value = buf;
        }
        if (value) {
            kind = FK_IDENT_EMAIL;
            for (char *p = (char *)value; *p; p++)
                if (*p >= 'A' && *p <= 'Z')
                    *p += 'a' - 'A';
        }
    }
    /* The whole uid, in lower case, for HKP's text searches. */
    char whole[1024];
    size_t wl = u->len < sizeof whole - 1 ? u->len : sizeof whole - 1;
    for (size_t i = 0; i < wl; i++)
        whole[i] = (u->value[i] >= 'A' && u->value[i] <= 'Z') ? (char)(u->value[i] + 'a' - 'A') : (char)u->value[i];
    whole[wl] = 0;
    sqlite3_reset(st);
    sqlite3_bind_int(st, 1, FK_IDENT_UID);
    sqlite3_bind_text(st, 2, whole, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, cert);
    sqlite3_step(st);
    if (!kind)
        return;
    sqlite3_reset(st);
    sqlite3_bind_int(st, 1, kind);
    sqlite3_bind_text(st, 2, value, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 3, cert);
    sqlite3_step(st);
}

/* ----- one certificate ----- */

struct verdict {
    uint8_t id[32];
    int keep;
    uint8_t issuer[32];
    size_t issuer_len;
    int64_t created;
};

static void pending_add(struct fk_store *s, sqlite3_int64 id)
{
    if (s->n_pending == s->size_pending) {
        s->size_pending = s->size_pending ? 2 * s->size_pending : 64;
        if (!(s->pending = realloc(s->pending, s->size_pending * sizeof *s->pending)))
            abort();
    }
    s->pending[s->n_pending++] = id;
}

static int by_id(const void *a, const void *b)
{
    sqlite3_int64 x = *(const sqlite3_int64 *)a, y = *(const sqlite3_int64 *)b;
    return (x > y) - (x < y);
}

/* Collisions (§ 8) of the certificates changed or newly linked in this
 * run: an email address, or an eid, on two different certificates both
 * Linked. One entry per pair. */
static void collisions(struct fk_store *s, int64_t now)
{
    if (!s->n_pending)
        return;
    qsort(s->pending, s->n_pending, sizeof *s->pending, by_id);
    static const struct {
        const char *kind;
        int ident;
    } kinds[] = { { "email", FK_IDENT_EMAIL }, { "eid", FK_IDENT_EID } };
    /* Linked: live, not broken, not expired, depth >= 0. CROSS JOIN keeps
     * the order written: left to itself, SQLite read "o" first, by kind
     * alone -- every email address of the store for each certificate
     * changed, an import quadratic in the size of the store. */
    sqlite3_stmt *st = prep(s, "SELECT DISTINCT me.cert, mc.fpr, c.id, c.fpr FROM ident me"
                               " CROSS JOIN cert mc ON mc.id = me.cert"
                               " CROSS JOIN ident o ON o.kind = me.kind AND o.value = me.value AND o.cert != me.cert"
                               " JOIN cert c ON c.id = o.cert"
                               " WHERE me.cert = ?1 AND me.kind = ?2"
                               " AND mc.depth >= 0 AND mc.refusal = 0 AND mc.state = 0"
                               " AND (mc.expires = 0 OR mc.expires > ?3)"
                               " AND c.depth >= 0 AND c.refusal = 0 AND c.state = 0"
                               " AND (c.expires = 0 OR c.expires > ?3)");
    for (size_t i = 0; i < s->n_pending; i++) {
        if (i && s->pending[i] == s->pending[i - 1])
            continue;
        for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++) {
            sqlite3_reset(st);
            sqlite3_bind_int64(st, 1, s->pending[i]);
            sqlite3_bind_int(st, 2, kinds[k].ident);
            sqlite3_bind_int64(st, 3, now);
            while (sqlite3_step(st) == SQLITE_ROW) {
                sqlite3_int64 other = sqlite3_column_int64(st, 2);
                /* Both changed in this run: written once, by the first. */
                if (other < s->pending[i]
                    && bsearch(&other, s->pending, s->n_pending, sizeof *s->pending, by_id))
                    continue;
                struct fk_fpr me = { 0 };
                me.len = (uint8_t)sqlite3_column_bytes(st, 1);
                memcpy(me.b, sqlite3_column_blob(st, 1), me.len);
                const uint8_t *o = sqlite3_column_blob(st, 3);
                int ol = sqlite3_column_bytes(st, 3);
                /* "email: <FPR> (L) with <FPR> (L)" */
                char detail[200];
                int n = snprintf(detail, sizeof detail, "%s: ", kinds[k].kind);
                for (size_t x = 0; x < me.len; x++)
                    n += snprintf(detail + n, sizeof detail - n, "%02X", me.b[x]);
                n += snprintf(detail + n, sizeof detail - n, " (L) with ");
                for (int x = 0; x < ol && n < (int)sizeof detail - 8; x++)
                    n += snprintf(detail + n, sizeof detail - n, "%02X", o[x]);
                snprintf(detail + n, sizeof detail - n, " (L)");
                journal(s, now, "collision", &me, detail);
            }
        }
    }
    sqlite3_finalize(st);
    s->n_pending = 0;
}

static void st_mark_refusal(struct fk_store *s, sqlite3_int64 id, int refusal, int64_t now)
{
    sqlite3_stmt *st = prep(s, "UPDATE cert SET refusal = ?1, refused_since = coalesce(refused_since, ?3)"
                               " WHERE id = ?2");
    sqlite3_bind_int(st, 1, refusal);
    sqlite3_bind_int64(st, 2, id);
    sqlite3_bind_int64(st, 3, now);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

/* Judge INCOMING (NULL: the stored copy of FPR alone, again) and store the
 * result. Takes INCOMING. */
static enum fk_outcome process(struct fk_store *s, const struct fk_rules *rules, const fsq_policy *policy,
                               int64_t now, fsq_cert *incoming, const uint8_t *raw, size_t raw_len,
                               const struct fk_fpr *fpr, char *why, size_t whylen)
{
    enum fk_outcome outcome = FK_REFUSED;
    fsq_cert *stored = NULL;
    uint8_t *old = NULL;
    size_t old_len = 0;
    int64_t first_seen = now;
    sqlite3_int64 id = load(s, fpr->b, fpr->len, NULL, &old, &old_len, &first_seen);

    /* The backend's copy, if another program changed it: merged too. */
    uint8_t *theirs = NULL;
    size_t theirs_len = 0;
    bool external = false;
    if (fk_backend_separate(s->be) && fk_backend_get(s->be, fpr, &theirs, &theirs_len)
        && !(id && theirs_len == old_len && !memcmp(theirs, old, old_len))) {
        struct one o = { NULL };
        fsq_parse(theirs, theirs_len, take_one, &o);
        if (o.cert) {
            external = true;
            if (incoming) {
                fsq_cert *m = fsq_cert_merge(o.cert, incoming);
                fsq_cert_free(o.cert);
                fsq_cert_free(incoming);
                incoming = m;
            } else {
                incoming = o.cert;
            }
        }
    }
    free(theirs);

    /* A copy identical to the stored one, or to the last one received,
     * changes nothing: no need to judge it again (a peer passing on what we
     * already have, a resubmission). */
    uint8_t received[32] = { 0 };
    bool have_received = false;
    if (incoming && raw) {
        /* The bytes as received: serializing the parsed certificate would
         * have Sequoia verify every signature first. */
        unsigned int n = 0;
        have_received = EVP_Digest(raw, raw_len, received, &n, EVP_sha256(), NULL);
        bool same = id && !external
                    && ((raw_len == old_len && !memcmp(raw, old, old_len))
                        || (have_received && !memcmp(received, s->received, 32)));
        if (same) {
            fsq_cert_free(incoming);
            free(old);
            snprintf(why, whylen, "%s", "");
            return FK_UNCHANGED;
        }
    }
    if (id) {
        struct one o = { NULL };
        fsq_parse(old, old_len, take_one, &o);
        stored = o.cert;
    }

    fsq_cert *merged = NULL;
    if (incoming && stored) {
        merged = fsq_cert_merge(stored, incoming);
        fsq_cert_free(incoming);
        fsq_cert_free(stored);
    } else {
        merged = incoming ? incoming : stored;
    }
    if (!merged) {
        snprintf(why, whylen, "nothing to judge");
        free(old);
        return FK_REFUSED;
    }

    struct fk_ring ring = { 0 };
    fk_ring_take(&ring, merged);
    const struct fsq_facts *f = fsq_cert_facts(merged, policy, now);
    if (f)
        bring_issuers(s, &ring, f);
    fk_rules_apply_to(&ring, rules, policy, now, 0);
    struct fk_entry *e = &ring.e[0];
    f = e->facts;
    int refusal = e->refusal;
    if (refusal != FK_ACCEPTED) {
        snprintf(why, whylen, "%s", fk_refusal_name(refusal));
        if (!id) {
            if (external)
                fk_backend_del(s->be, fpr); /* refused: not left where others read */
            goto out;
        }
        /* Stored, and refused now (the rules changed, or it lost what made
         * it acceptable): marked, unlinked, deleted at the end of the
         * grace period (§ 3.2, § 5.2). Stored as it now is when it can be
         * rebuilt (a revoked eid uid must not be forgotten). */
        st_mark_refusal(s, id, refusal, now);
        if (!s->prev_refusal)
            journal(s, now, "broken", fpr, fk_refusal_name(refusal));
        if (refusal != FK_FORMAT)
            goto out;
    }

    /* A revoked certificate is kept stripped (§ 5.2): primary key,
     * revocation, and the live uids that make the PGP ID format (eid, FN:,
     * an address), so that stripping does not break it. */
    int strip = f->state == FSQ_REVOKED;
    if (strip)
        for (size_t u = 0; u < f->n_uids; u++) {
            const struct fsq_uid *x = &f->uids[u];
            bool eid = x->len > 12 && !memcmp(x->value, "UID:urn:eid:", 12);
            bool fn = x->len > 3 && !memcmp(x->value, "FN:", 3);
            bool mail = memchr(x->value, '@', x->len) != NULL;
            e->keep_uid[u] = e->keep_uid[u] && !x->revoked && (eid || fn || mail);
        }

    /* Arrival times, for the grace period of unverified certifications. */
    sqlite3_stmt *arr = id ? prep(s, "SELECT arrived FROM certification WHERE target = ? AND sig = ?") : NULL;

    /* The verdicts, by certification id: the rebuild renumbers them. */
    struct verdict *v = calloc(f->n_certifications + 1, sizeof *v);
    uint8_t *keep = calloc(f->n_certifications + 1, 1);
    if (!v || !keep)
        abort();
    size_t nv = 0;
    for (size_t n = 0; n < f->n_certifications; n++) {
        const struct fsq_certification *c = &f->certifications[n];
        keep[n] = e->keep[n] != FK_DROP && !strip;
        if (keep[n] && e->keep[n] == FK_UNVERIFIED && arr) {
            /* Its issuer did not come within the grace period: dropped. */
            sqlite3_reset(arr);
            sqlite3_bind_int64(arr, 1, id);
            sqlite3_bind_blob(arr, 2, c->id, 32, SQLITE_STATIC);
            if (sqlite3_step(arr) == SQLITE_ROW && sqlite3_column_int64(arr, 0) + rules->unlinked_retention <= now)
                keep[n] = 0;
        }
        if (!keep[n])
            continue;
        memcpy(v[nv].id, c->id, 32);
        v[nv].keep = e->keep[n];
        memcpy(v[nv].issuer, c->issuer, c->issuer_len);
        v[nv].issuer_len = c->issuer_len;
        v[nv].created = c->created;
        nv++;
    }
    sqlite3_finalize(arr);
    bool pgpid = e->pgpid;
    fsq_cert *rebuilt = fsq_cert_rebuild(merged, policy, now, e->keep_uid, keep, strip, rules->max_attributes);
    free(keep);
    uint8_t *data = NULL;
    size_t dlen = 0;
    const struct fsq_facts *rf = rebuilt ? fsq_cert_facts(rebuilt, policy, now) : NULL;
    if (!rf || fsq_cert_serialize(rebuilt, 0, &data, &dlen)) {
        snprintf(why, whylen, "cannot be rebuilt");
        free(v);
        fsq_cert_free(rebuilt);
        goto out;
    }

    outcome = !id ? FK_NEW : (dlen == old_len && !memcmp(data, old, dlen)) ? FK_UNCHANGED : FK_UPDATED;
    exec(s, "SAVEPOINT one"); /* undone if the backend refuses it */

    /* The certificate. */
    sqlite3_stmt *st;
    if (id) {
        st = prep(s, "UPDATE cert SET version = ?, state = ?, created = ?, expires = ?, pgpid = ?,"
                     " data = ?, updated = ?7, revoked_at = ?, refusal = ?9,"
                     " refused_since = CASE WHEN ?9 = 0 THEN NULL ELSE coalesce(refused_since, ?7) END"
                     " WHERE id = ?");
        sqlite3_bind_int64(st, 10, id);
    } else {
        st = prep(s, "INSERT INTO cert (version, state, created, expires, pgpid, data, updated,"
                     " revoked_at, refusal, fpr, first_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
        sqlite3_bind_blob(st, 10, rf->fpr, (int)rf->fpr_len, SQLITE_STATIC);
        sqlite3_bind_int64(st, 11, first_seen);
    }
    sqlite3_bind_int64(st, 8, rf->revoked_at);
    sqlite3_bind_int(st, 9, refusal);
    sqlite3_bind_int(st, 1, rf->version);
    sqlite3_bind_int(st, 2, rf->state);
    sqlite3_bind_int64(st, 3, rf->created);
    sqlite3_bind_int64(st, 4, rf->expires);
    sqlite3_bind_int(st, 5, pgpid);
    sqlite3_bind_blob(st, 6, data, (int)dlen, SQLITE_STATIC);
    sqlite3_bind_int64(st, 7, now);
    sqlite3_step(st);
    sqlite3_finalize(st);
    if (!id)
        id = sqlite3_last_insert_rowid(s->db);
    if (have_received) {
        st = prep(s, "UPDATE cert SET received = ? WHERE id = ?");
        sqlite3_bind_blob(st, 1, received, 32, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, id);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }

    /* Its keys and idents, anew. */
    st = prep(s, "DELETE FROM key WHERE cert = ?");
    sqlite3_bind_int64(st, 1, id);
    sqlite3_step(st);
    sqlite3_finalize(st);
    st = prep(s, "INSERT INTO key (keyid, fpr, is_primary, cert) VALUES (?, ?, ?, ?)");
    for (size_t k = 0; k <= rf->n_subkeys; k++) {
        const uint8_t *kf = k ? rf->subkeys[k - 1].fpr : rf->fpr;
        size_t kl = k ? rf->subkeys[k - 1].fpr_len : rf->fpr_len;
        sqlite3_reset(st);
        sqlite3_bind_blob(st, 1, keyid_of(kf, kl), 8, SQLITE_STATIC);
        sqlite3_bind_blob(st, 2, kf, (int)kl, SQLITE_STATIC);
        sqlite3_bind_int(st, 3, k == 0);
        sqlite3_bind_int64(st, 4, id);
        sqlite3_step(st);
    }
    sqlite3_finalize(st);
    st = prep(s, "DELETE FROM ident WHERE cert = ?");
    sqlite3_bind_int64(st, 1, id);
    sqlite3_step(st);
    sqlite3_finalize(st);
    st = prep(s, "INSERT INTO ident (kind, value, cert) VALUES (?, ?, ?)");
    for (size_t u = 0; u < rf->n_uids; u++)
        if (rf->uids[u].bound && !rf->uids[u].revoked)
            add_idents(st, id, &rf->uids[u]);
    sqlite3_finalize(st);

    /* Collisions are looked for after § 5.1, when statuses are known. */
    if (outcome == FK_NEW || outcome == FK_UPDATED)
        pending_add(s, id);

    /* Its certifications, keeping their arrival times. */
    st = prep(s, "CREATE TEMP TABLE IF NOT EXISTS arrived_before (sig BLOB PRIMARY KEY, arrived INTEGER)");
    sqlite3_step(st);
    sqlite3_finalize(st);
    exec(s, "DELETE FROM arrived_before");
    st = prep(s, "INSERT INTO arrived_before SELECT sig, arrived FROM certification WHERE target = ?");
    sqlite3_bind_int64(st, 1, id);
    sqlite3_step(st);
    sqlite3_finalize(st);
    st = prep(s, "DELETE FROM certification WHERE target = ?");
    sqlite3_bind_int64(st, 1, id);
    sqlite3_step(st);
    sqlite3_finalize(st);
    st = prep(s, "INSERT INTO certification (target, sig, issuer, issuer_keyid, keep, created, arrived)"
                 " VALUES (?, ?, ?, ?, ?, ?,"
                 " coalesce((SELECT arrived FROM arrived_before WHERE sig = ?2), ?7))");
    for (size_t k = 0; k < nv; k++) {
        sqlite3_reset(st);
        sqlite3_bind_int64(st, 1, id);
        sqlite3_bind_blob(st, 2, v[k].id, 32, SQLITE_STATIC);
        sqlite3_bind_blob(st, 3, v[k].issuer, (int)v[k].issuer_len, SQLITE_STATIC);
        sqlite3_bind_blob(st, 4, v[k].issuer_len == 8 ? v[k].issuer : keyid_of(v[k].issuer, v[k].issuer_len),
                          8, SQLITE_STATIC);
        sqlite3_bind_int(st, 5, v[k].keep);
        sqlite3_bind_int64(st, 6, v[k].created);
        sqlite3_bind_int64(st, 7, now);
        sqlite3_step(st);
    }
    sqlite3_finalize(st);

    /* The backend's copy. */
    if (fk_backend_separate(s->be) && (outcome != FK_UNCHANGED || external)) {
        uint8_t tag[64];
        size_t taglen = 0;
        if (!fk_backend_put(s->be, fpr, data, dlen, tag, &taglen, why, whylen)) {
            exec(s, "ROLLBACK TO one");
            exec(s, "RELEASE one");
            outcome = FK_FAILED;
            free(v);
            free(data);
            fsq_cert_free(rebuilt);
            goto out;
        }
        st = prep(s, "UPDATE cert SET tag = ? WHERE id = ?");
        sqlite3_bind_blob(st, 1, tag, (int)taglen, SQLITE_STATIC);
        sqlite3_bind_int64(st, 2, id);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
    exec(s, "RELEASE one");
    if (s->prev_refusal && !refusal)
        journal(s, now, "mended", fpr, "");
    free(v);
    free(data);
    fsq_cert_free(rebuilt);
    snprintf(why, whylen, "%s", refusal ? fk_refusal_name(refusal) : "");
out:
    fk_ring_free(&ring);
    free(old);
    return outcome;
}

/* ----- submission ----- */

struct batch {
    fsq_cert **certs;
    struct raw {
        const uint8_t *p; /* the certificate's bytes as received, or NULL */
        size_t len;
    } *raw;
    size_t n, size;
    fk_submit_cb cb;
    void *ctx;
    const uint8_t *chunk; /* set while one chunk is parsed */
    size_t chunk_len;
    const char *from; /* the journal's detail, when not the outcome's reason */
    const struct fk_rules *rules;
    uint8_t **owned; /* filtered copies, freed with the batch */
    size_t n_owned;
};

static void collect(void *ctx, fsq_cert *cert, const char *error)
{
    struct batch *b = ctx;
    if (!cert) {
        if (b->cb)
            b->cb(b->ctx, NULL, FK_REFUSED, error ? error : "unreadable");
        return;
    }
    if (b->n == b->size) {
        b->size = b->size ? 2 * b->size : 64;
        if (!(b->certs = realloc(b->certs, b->size * sizeof *b->certs))
            || !(b->raw = realloc(b->raw, b->size * sizeof *b->raw)))
            abort();
    }
    b->raw[b->n] = (struct raw){ b->chunk, b->chunk_len };
    b->certs[b->n++] = cert;
}

/* DATA, binary, cut into certificates: each begins with a primary key
 * packet. Each piece is parsed alone, so that its bytes as received go
 * with it. False if DATA is not a plain sequence of packets. */
/* One certificate's packets (D, from its primary key on) without those
 * larger than the rules allow (§ 3.1, after
 * draft-dkg-openpgp-abuse-resistant-keystore § 4.1): an oversized
 * signature goes alone; an oversized uid, user attribute or subkey goes
 * with the signatures that follow it. *OUT is D itself when nothing goes.
 * -1 if the primary key itself is too large, 1 if packets went, 0 else. */
static int filter_sizes(const uint8_t *d, size_t len, const struct fk_rules *r, uint8_t **out, size_t *olen)
{
    size_t off = 0, body, blen, n = 0;
    int tag, dropped = 0;
    bool skipping = false, first = true;
    uint8_t *copy = NULL;
    *out = (uint8_t *)d, *olen = len;
    while (off < len) {
        size_t at = off;
        if (!fk_packet(d, len, &off, &tag, &body, &blen))
            break; /* the parser will say what is wrong */
        bool keep = true;
        if (first && (tag == 6 || tag == 5)) {
            if (blen > r->max_packet_size)
                return -1;
        } else if (tag == 13 || tag == 14 || tag == 17) {
            skipping = blen > (tag == 17 ? r->max_attribute_size : r->max_packet_size);
            keep = !skipping;
        } else if (tag == 2) {
            keep = !skipping && blen <= r->max_packet_size;
        } else {
            keep = !skipping;
        }
        first = false;
        if (!keep && !copy) { /* the first packet to go: copy what came before */
            if (!(copy = malloc(len ? len : 1)))
                abort();
            memcpy(copy, d, at);
            n = at;
        }
        if (!keep)
            dropped = 1;
        else if (copy) {
            memcpy(copy + n, d + at, off - at);
            n += off - at;
        }
    }
    if (copy)
        *out = copy, *olen = n;
    return dropped;
}

/* Parse one certificate's packets, filtered by size; RAW, as received, for
 * the "unchanged" shortcut (NULL: none). */
static void parse_piece(struct batch *b, const uint8_t *d, size_t len, const uint8_t *raw, size_t raw_len)
{
    uint8_t *f;
    size_t flen;
    int r = b->rules ? filter_sizes(d, len, b->rules, &f, &flen) : (f = (uint8_t *)d, flen = len, 0);
    if (r < 0) {
        if (b->cb)
            b->cb(b->ctx, NULL, FK_REFUSED, "a primary key packet larger than max_packet_size");
        return;
    }
    if (f != d) {
        if (!(b->owned = realloc(b->owned, (b->n_owned + 1) * sizeof *b->owned)))
            abort();
        b->owned[b->n_owned++] = f;
    }
    b->chunk = raw, b->chunk_len = raw_len;
    fsq_parse(f, flen, collect, b);
    b->chunk = NULL, b->chunk_len = 0;
}

static bool collect_pieces(struct batch *b, const uint8_t *data, size_t len)
{
    size_t off = 0, start = 0, body, blen;
    int tag;
    bool any = false;
    while (off < len) {
        size_t at = off;
        if (!fk_packet(data, len, &off, &tag, &body, &blen))
            return false;
        if ((tag == 6 || tag == 5) && at > start) {
            parse_piece(b, data + start, at - start, data + start, at - start);
            start = at;
            any = true;
        }
    }
    if (len > start)
        parse_piece(b, data + start, len - start, data + start, len - start);
    return any || len > 0;
}

/* The certificates waiting for the issuer whose key ID is KEYID. */
static size_t waiting(struct fk_store *s, const uint8_t *keyid, struct fk_fpr *out, size_t max)
{
    sqlite3_stmt *st = prep(s, "SELECT DISTINCT c.fpr FROM certification x JOIN cert c ON c.id = x.target"
                               " WHERE x.issuer_keyid = ? AND x.keep = ?");
    size_t n = 0;
    if (!st)
        return 0;
    sqlite3_bind_blob(st, 1, keyid, 8, SQLITE_STATIC);
    sqlite3_bind_int(st, 2, FK_UNVERIFIED);
    while (n < max && sqlite3_step(st) == SQLITE_ROW) {
        size_t len = (size_t)sqlite3_column_bytes(st, 0);
        if (len != 20 && len != 32)
            continue;
        out[n].len = (uint8_t)len;
        memcpy(out[n].b, sqlite3_column_blob(st, 0), len);
        n++;
    }
    sqlite3_finalize(st);
    return n;
}

/* The work of one batch, under the transaction and the backend's lock:
 * each certificate of B, then those that waited for one of the arrivals,
 * then § 5.1. Returns how many changed the store. */
static long run_batch(struct fk_store *s, const struct fk_rules *rules, const fsq_policy *policy,
                      int64_t now, struct batch *b)
{
    long changed = 0;
    struct fk_fpr *arrived = calloc(b->n + 1, sizeof *arrived);
    size_t n_arrived = 0;
    if (!arrived)
        abort();
    for (size_t i = 0; i < b->n; i++) {
        struct fk_fpr fpr = { 0 };
        size_t flen = 0;
        bool f = !fsq_cert_fingerprint(b->certs[i], fpr.b, &flen);
        fpr.len = (uint8_t)flen;
        char why[256] = "";
        enum fk_outcome o = f ? process(s, rules, policy, now, b->certs[i], b->raw[i].p, b->raw[i].len, &fpr,
                                        why, sizeof why)
                              : (fsq_cert_free(b->certs[i]), FK_REFUSED);
        if (o == FK_NEW || o == FK_UPDATED) {
            changed++;
            arrived[n_arrived++] = fpr;
        }
        if (b->cb)
            b->cb(b->ctx, f ? &fpr : NULL, o, why);
        journal(s, now, fk_outcome_name(o), f ? &fpr : NULL, *why ? why : b->from);
    }
    b->n = 0;

    /* Those who waited for one of the arrivals are judged again. */
    struct fk_fpr wait[256];
    for (size_t i = 0; i < n_arrived; i++) {
        size_t nw = waiting(s, keyid_of(arrived[i].b, arrived[i].len), wait, 256);
        for (size_t k = 0; k < nw; k++) {
            char why[256];
            process(s, rules, policy, now, NULL, NULL, 0, &wait[k], why, sizeof why);
        }
    }
    free(arrived);
    return fk_store_reach(s, rules, now) ? changed : -1;
}

static bool begin(struct fk_store *s)
{
    char err[512];
    if (!exec(s, "BEGIN IMMEDIATE"))
        return false;
    if (!fk_backend_lock(s->be, err, sizeof err)) {
        fprintf(stderr, "foocks: store: %s\n", err);
        exec(s, "ROLLBACK");
        return false;
    }
    return true;
}

/* The backend first: if the index then fails, the next sync finds the
 * backend ahead and catches up. */
static bool end(struct fk_store *s, bool ok)
{
    char err[512];
    if (ok && !fk_backend_commit(s->be, err, sizeof err)) {
        fprintf(stderr, "foocks: store: %s\n", err);
        ok = false;
    }
    ok = ok && exec(s, "COMMIT");
    if (!ok)
        exec(s, "ROLLBACK");
    fk_backend_unlock(s->be);
    return ok;
}

static void free_batch(struct batch *b)
{
    for (size_t i = 0; i < b->n; i++)
        fsq_cert_free(b->certs[i]);
    free(b->certs);
    free(b->raw);
    for (size_t i = 0; i < b->n_owned; i++)
        free(b->owned[i]);
    free(b->owned);
}

long fk_store_submit(struct fk_store *s, const struct fk_rules *rules, const fsq_policy *policy,
                     int64_t now, const uint8_t *data, size_t len, fk_submit_cb cb, void *ctx)
{
    s->now = now;
    struct batch b = { .cb = cb, .ctx = ctx, .rules = rules };
    uint8_t *bin = NULL;
    size_t blen = 0;
    int unwrapped = fsq_unwrap(data, len, &bin, &blen);
    if (unwrapped) {
        if (cb)
            cb(ctx, NULL, FK_REFUSED,
               unwrapped == -2 ? "a secret key: never send it to a key server; nothing was kept"
                               : "unreadable: armor, message or size");
        return 0;
    }
    if (!collect_pieces(&b, bin, blen)) {
        /* Not a plain sequence of packets: parsed whole, no bytes kept. */
        free_batch(&b);
        b = (struct batch){ .cb = cb, .ctx = ctx, .rules = rules };
        if (fsq_parse(bin, blen, collect, &b) < 0) {
            if (cb)
                cb(ctx, NULL, FK_REFUSED, "unreadable");
            fsq_bytes_free(bin, blen);
            return 0;
        }
    }
    if (!begin(s)) {
        fsq_bytes_free(bin, blen);
        free_batch(&b);
        return -1;
    }
    long changed = run_batch(s, rules, policy, now, &b);
    free_batch(&b);
    fsq_bytes_free(bin, blen);
    return end(s, changed >= 0) ? changed : -1;
}

/* ----- synchronisation with the backend ----- */

struct scan {
    struct fk_store *s;
    struct batch *b;
    sqlite3_stmt *seen, *tag;
};

/* A certificate of the backend: known with the same tag, or to judge. */
static void scanned(void *ctx, const struct fk_fpr *fpr, const uint8_t *data, size_t len,
                    const uint8_t *tag, size_t taglen)
{
    struct scan *sc = ctx;
    sqlite3_reset(sc->seen);
    sqlite3_bind_blob(sc->seen, 1, fpr->b, fpr->len, SQLITE_TRANSIENT);
    sqlite3_step(sc->seen);
    sqlite3_reset(sc->tag);
    sqlite3_bind_blob(sc->tag, 1, fpr->b, fpr->len, SQLITE_STATIC);
    if (sqlite3_step(sc->tag) == SQLITE_ROW && (size_t)sqlite3_column_bytes(sc->tag, 0) == taglen
        && !memcmp(sqlite3_column_blob(sc->tag, 0), tag, taglen))
        return;
    parse_piece(sc->b, data, len, NULL, 0);
}

long fk_store_sync(struct fk_store *s, const struct fk_rules *rules, const fsq_policy *policy,
                   int64_t now, fk_submit_cb cb, void *ctx)
{
    s->now = now;
    if (!fk_backend_separate(s->be))
        return 0;
    if (!begin(s))
        return -1;
    long changed = 0;
    bool ok = true;

    /* First use of this backend: it gets every certificate of the index. */
    sqlite3_stmt *st = prep(s, "SELECT value FROM meta WHERE key = 'backend'");
    bool known = sqlite3_step(st) == SQLITE_ROW && !strcmp((const char *)sqlite3_column_text(st, 0), s->location);
    sqlite3_finalize(st);
    if (!known) {
        st = prep(s, "SELECT id, fpr, data FROM cert");
        sqlite3_stmt *up = prep(s, "UPDATE cert SET tag = ? WHERE id = ?");
        while (ok && sqlite3_step(st) == SQLITE_ROW) {
            struct fk_fpr f = { 0 };
            f.len = (uint8_t)sqlite3_column_bytes(st, 1);
            memcpy(f.b, sqlite3_column_blob(st, 1), f.len);
            uint8_t tag[64];
            size_t taglen = 0;
            char err[512];
            if (!fk_backend_put(s->be, &f, sqlite3_column_blob(st, 2), (size_t)sqlite3_column_bytes(st, 2), tag,
                                &taglen, err, sizeof err)) {
                /* The index holds what the backend holds: out of both. */
                if (cb)
                    cb(ctx, &f, FK_FAILED, err);
                journal(s, now, "failed", &f, err);
                sqlite3_stmt *del = prep(s, "DELETE FROM cert WHERE id = ?");
                sqlite3_bind_int64(del, 1, sqlite3_column_int64(st, 0));
                sqlite3_step(del);
                sqlite3_finalize(del);
                continue;
            }
            sqlite3_reset(up);
            sqlite3_bind_blob(up, 1, tag, (int)taglen, SQLITE_STATIC);
            sqlite3_bind_int64(up, 2, sqlite3_column_int64(st, 0));
            sqlite3_step(up);
        }
        sqlite3_finalize(st);
        sqlite3_finalize(up);
        st = prep(s, "INSERT OR REPLACE INTO meta VALUES ('backend', ?)");
        sqlite3_bind_text(st, 1, s->location, -1, SQLITE_STATIC);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }

    /* What others added or changed is judged; what they removed goes. */
    struct batch b = { .cb = cb, .ctx = ctx, .from = "from the backend", .rules = rules };
    exec(s, "CREATE TEMP TABLE IF NOT EXISTS seen (fpr BLOB PRIMARY KEY)");
    exec(s, "DELETE FROM seen");
    struct scan sc = { s, &b, prep(s, "INSERT OR IGNORE INTO seen VALUES (?)"),
                       prep(s, "SELECT tag FROM cert WHERE fpr = ?") };
    ok = ok && fk_backend_scan(s->be, scanned, &sc);
    sqlite3_finalize(sc.seen);
    sqlite3_finalize(sc.tag);
    if (ok && known) {
        st = prep(s, "SELECT fpr FROM cert WHERE fpr NOT IN (SELECT fpr FROM seen)");
        while (sqlite3_step(st) == SQLITE_ROW) {
            struct fk_fpr f = { 0 };
            f.len = (uint8_t)sqlite3_column_bytes(st, 0);
            memcpy(f.b, sqlite3_column_blob(st, 0), f.len);
            if (cb)
                cb(ctx, &f, FK_REMOVED, "removed from the backend by another program");
            journal(s, now, "removed", &f, "from the backend, by another program");
            changed++;
        }
        sqlite3_finalize(st);
        exec(s, "DELETE FROM cert WHERE fpr NOT IN (SELECT fpr FROM seen)");
    }
    if (ok) {
        long n = run_batch(s, rules, policy, now, &b);
        ok = n >= 0;
        changed += n;
    }
    free_batch(&b);
    return end(s, ok) ? changed : -1;
}

/* ----- cleaning (§ 3.3, § 5.2) ----- */

/* The rules that decide what is kept of a certificate: when they change,
 * every certificate is judged again. */
static void rules_hash(const struct fk_rules *r, char out[65])
{
    char *text = NULL;
    size_t len = 0;
    FILE *m = open_memstream(&text, &len);
    if (!m)
        abort();
    fprintf(m, "pgpid_only=%d accept_sha1=%d max_certs_per_uid=%u blocked=", r->pgpid_only, r->accept_sha1,
            r->max_certs_per_uid);
    for (size_t i = 0; i < r->n_blocked; i++)
        for (size_t k = 0; k < r->blocked[i].len; k++)
            fprintf(m, "%02x", r->blocked[i].b[k]);
    fclose(m);
    uint8_t h[32];
    unsigned int n = 0;
    EVP_Digest(text, len, h, &n, EVP_sha256(), NULL);
    for (int i = 0; i < 32; i++)
        sprintf(out + 2 * i, "%02x", h[i]);
    free(text);
}

/* Judge again, from the stored copies, the certificates SQL selects (one
 * column: the fingerprint). */
static void judge_again(struct fk_store *s, const struct fk_rules *rules, const fsq_policy *policy,
                        int64_t now, const char *sql, int64_t bind)
{
    sqlite3_stmt *st = prep(s, sql);
    if (!st)
        return;
    if (bind)
        sqlite3_bind_int64(st, 1, bind);
    size_t n = 0, size = 0;
    struct fk_fpr *list = NULL;
    while (sqlite3_step(st) == SQLITE_ROW) {
        size_t len = (size_t)sqlite3_column_bytes(st, 0);
        if (len != 20 && len != 32)
            continue;
        if (n == size) {
            size = size ? 2 * size : 256;
            if (!(list = realloc(list, size * sizeof *list)))
                abort();
        }
        list[n].len = (uint8_t)len;
        memcpy(list[n].b, sqlite3_column_blob(st, 0), len);
        n++;
    }
    sqlite3_finalize(st);
    for (size_t i = 0; i < n; i++) {
        char why[256];
        process(s, rules, policy, now, NULL, NULL, 0, &list[i], why, sizeof why);
    }
    free(list);
}

long fk_store_clean(struct fk_store *s, const struct fk_rules *rules, const fsq_policy *policy, int64_t now,
                    fk_submit_cb cb, void *ctx)
{
    s->now = now;
    if (!begin(s))
        return -1;
    long deleted = 0;

    /* Rules changed: every certificate judged again. Otherwise only those
     * holding a certification whose issuer has not come in time. */
    char hash[65];
    rules_hash(rules, hash);
    sqlite3_stmt *st = prep(s, "SELECT value FROM meta WHERE key = 'rules'");
    bool same = sqlite3_step(st) == SQLITE_ROW && !strcmp((const char *)sqlite3_column_text(st, 0), hash);
    sqlite3_finalize(st);
    if (!same) {
        judge_again(s, rules, policy, now, "SELECT fpr FROM cert ORDER BY id", 0);
        st = prep(s, "INSERT OR REPLACE INTO meta VALUES ('rules', ?)");
        sqlite3_bind_text(st, 1, hash, -1, SQLITE_STATIC);
        sqlite3_step(st);
        sqlite3_finalize(st);
    } else {
        char sql[256];
        snprintf(sql, sizeof sql,
                 "SELECT DISTINCT c.fpr FROM certification x JOIN cert c ON c.id = x.target"
                 " WHERE x.keep = %d AND x.arrived <= ?",
                 FK_UNVERIFIED);
        judge_again(s, rules, policy, now, sql, now - rules->unlinked_retention);
    }

    /* The journal keeps its entries log_retention (§ 10). */
    st = prep(s, "DELETE FROM journal WHERE time < ?");
    sqlite3_bind_int64(st, 1, now - rules->log_retention);
    sqlite3_step(st);
    sqlite3_finalize(st);

    /* What has had its time goes; then what it carried may become
     * unlinked, and starts its own grace period. */
    bool ok = fk_store_reach(s, rules, now);
    st = prep(s, "SELECT id, fpr, state, expires, revoked_at, depth, coalesce(unreachable_since, 0), refusal,"
                 " coalesce(refused_since, 0) FROM cert");
    sqlite3_stmt *del = prep(s, "DELETE FROM cert WHERE id = ?");
    while (ok && sqlite3_step(st) == SQLITE_ROW) {
        int state = sqlite3_column_int(st, 2);
        int64_t expires = sqlite3_column_int64(st, 3), revoked_at = sqlite3_column_int64(st, 4);
        int depth = sqlite3_column_int(st, 5), refusal = sqlite3_column_int(st, 7);
        int64_t since = sqlite3_column_int64(st, 6), refused_since = sqlite3_column_int64(st, 8);
        char why[128] = "";
        switch (letter(state, refusal, expires, depth, now)) {
        case 'R':
            if (revoked_at + rules->revoked_retention <= now)
                snprintf(why, sizeof why, "revoked, its retention over");
            break;
        case 'B':
            if (refusal == FK_FORMAT ? refused_since + rules->broken_retention <= now
                                     : refused_since + rules->unlinked_retention <= now)
                snprintf(why, sizeof why, "broken (%s), its retention over", fk_refusal_name(refusal));
            break;
        case 'E':
            if (expires + rules->expired_retention <= now)
                snprintf(why, sizeof why, "expired, its retention over");
            break;
        case 'U':
            if (since && since + rules->unlinked_retention <= now)
                snprintf(why, sizeof why, "unlinked, its retention over");
            break;
        }
        if (!*why)
            continue;
        struct fk_fpr f = { 0 };
        f.len = (uint8_t)sqlite3_column_bytes(st, 1);
        memcpy(f.b, sqlite3_column_blob(st, 1), f.len);
        sqlite3_reset(del);
        sqlite3_bind_int64(del, 1, sqlite3_column_int64(st, 0));
        sqlite3_step(del);
        fk_backend_del(s->be, &f);
        deleted++;
        if (cb)
            cb(ctx, &f, FK_DELETED, why);
        journal(s, now, "deleted", &f, why);
    }
    sqlite3_finalize(st);
    sqlite3_finalize(del);
    if (ok && deleted)
        ok = fk_store_reach(s, rules, now);
    return end(s, ok) ? deleted : -1;
}

/* ----- § 5.1 ----- */

static size_t find_row(const sqlite3_int64 *ids, size_t n, sqlite3_int64 id)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ids[mid] < id)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < n && ids[lo] == id ? lo : FK_NONE;
}

bool fk_store_reach(struct fk_store *s, const struct fk_rules *rules, int64_t now)
{
    size_t n = 0, size = 1024;
    sqlite3_int64 *ids = malloc(size * sizeof *ids);
    struct fk_node *nodes = malloc(size * sizeof *nodes);
    if (!ids || !nodes)
        abort();
    int *before = malloc(size * sizeof *before);
    uint8_t *unset = malloc(size);
    if (!before || !unset)
        abort();
    sqlite3_stmt *st = prep(s, "SELECT id, fpr, state, expires, refusal, depth, unreachable_since IS NULL"
                               " FROM cert ORDER BY id");
    if (!st)
        return false;
    while (sqlite3_step(st) == SQLITE_ROW) {
        if (n == size) {
            size *= 2;
            if (!(ids = realloc(ids, size * sizeof *ids)) || !(nodes = realloc(nodes, size * sizeof *nodes))
                || !(before = realloc(before, size * sizeof *before)) || !(unset = realloc(unset, size)))
                abort();
        }
        ids[n] = sqlite3_column_int64(st, 0);
        before[n] = sqlite3_column_int(st, 5);
        unset[n] = (uint8_t)sqlite3_column_int(st, 6);
        struct fk_node *nd = &nodes[n];
        memset(nd, 0, sizeof *nd);
        nd->accepted = sqlite3_column_int(st, 4) == FK_ACCEPTED;
        nd->state = sqlite3_column_int(st, 2);
        nd->expires = sqlite3_column_int64(st, 3);
        if (nd->state == FSQ_LIVE && nd->expires > 0 && nd->expires <= now)
            nd->state = FSQ_EXPIRED; /* time passed since it was judged */
        nd->root = fk_is_root(rules, sqlite3_column_blob(st, 1), (size_t)sqlite3_column_bytes(st, 1));
        n++;
    }
    sqlite3_finalize(st);

    size_t n_edges = 0, esize = 4096;
    struct fk_edge *edges = malloc(esize * sizeof *edges);
    if (!edges)
        abort();
    st = prep(s, "SELECT k.cert, x.target, x.created FROM certification x"
                 " JOIN key k ON k.keyid = x.issuer_keyid AND k.is_primary = 1"
                 " WHERE x.keep = ? AND (length(x.issuer) = 8 OR k.fpr = x.issuer)");
    sqlite3_bind_int(st, 1, FK_COUNTED);
    while (sqlite3_step(st) == SQLITE_ROW) {
        size_t src = find_row(ids, n, sqlite3_column_int64(st, 0));
        size_t dst = find_row(ids, n, sqlite3_column_int64(st, 1));
        if (src == FK_NONE || dst == FK_NONE || src == dst)
            continue;
        if (n_edges == esize) {
            esize *= 2;
            if (!(edges = realloc(edges, esize * sizeof *edges)))
                abort();
        }
        edges[n_edges++] = (struct fk_edge){ src, dst, sqlite3_column_int64(st, 2) };
    }
    sqlite3_finalize(st);

    fk_walk(nodes, n, edges, n_edges, rules);

    st = prep(s, "UPDATE cert SET depth = ?1,"
                 " unreachable_since = CASE WHEN ?1 >= 0 THEN NULL"
                 " ELSE coalesce(unreachable_since, ?2) END WHERE id = ?3 RETURNING fpr");
    for (size_t i = 0; i < n; i++) {
        bool now_linked = nodes[i].depth >= 0, was_linked = before[i] >= 0;
        if (nodes[i].depth == before[i] && (now_linked || !unset[i]))
            continue; /* nothing to write */
        sqlite3_reset(st);
        sqlite3_bind_int(st, 1, nodes[i].depth);
        sqlite3_bind_int64(st, 2, now);
        sqlite3_bind_int64(st, 3, ids[i]);
        if (sqlite3_step(st) == SQLITE_ROW && now_linked != was_linked) {
            struct fk_fpr f = { 0 };
            f.len = (uint8_t)sqlite3_column_bytes(st, 0);
            memcpy(f.b, sqlite3_column_blob(st, 0), f.len);
            char depth[32] = "";
            if (now_linked)
                snprintf(depth, sizeof depth, "depth %d", nodes[i].depth);
            sqlite3_reset(st); /* finish the statement before the next one */
            journal(s, now, now_linked ? "linked" : "unlinked", &f, depth);
            if (now_linked)
                pending_add(s, ids[i]);
        }
    }
    sqlite3_finalize(st);

    collisions(s, now);
    free(before);
    free(unset);
    free(edges);
    free(nodes);
    free(ids);
    return true;
}

/* ----- propagation (§ 9.2) ----- */

void fk_store_journal(struct fk_store *s, int64_t now, const char *event, const struct fk_fpr *fpr,
                      const char *detail)
{
    journal(s, now, event, fpr, detail);
}

bool fk_store_outbox_add(struct fk_store *s, const char *peer, const char *url, const char *body, size_t len,
                         int64_t now)
{
    sqlite3_stmt *st = prep(s, "INSERT INTO outbox (peer, url, body, created, next_try) VALUES (?, ?, ?, ?, ?)");
    if (!st)
        return false;
    sqlite3_bind_text(st, 1, peer, -1, SQLITE_STATIC);
    sqlite3_bind_text(st, 2, url, -1, SQLITE_STATIC);
    sqlite3_bind_blob(st, 3, body, (int)len, SQLITE_STATIC);
    sqlite3_bind_int64(st, 4, now);
    sqlite3_bind_int64(st, 5, now);
    bool ok = sqlite3_step(st) == SQLITE_DONE;
    sqlite3_finalize(st);
    return ok;
}

bool fk_store_outbox_next(struct fk_store *s, int64_t now, struct fk_outbox *out)
{
    sqlite3_stmt *st = prep(s, "SELECT id, peer, url, body, created, tries FROM outbox WHERE next_try <= ?"
                               " ORDER BY next_try, id LIMIT 1");
    bool found = false;
    if (!st)
        return false;
    sqlite3_bind_int64(st, 1, now);
    if (sqlite3_step(st) == SQLITE_ROW) {
        out->id = sqlite3_column_int64(st, 0);
        snprintf(out->peer, sizeof out->peer, "%s", (const char *)sqlite3_column_text(st, 1));
        snprintf(out->url, sizeof out->url, "%s", (const char *)sqlite3_column_text(st, 2));
        out->len = (size_t)sqlite3_column_bytes(st, 3);
        if (!(out->body = malloc(out->len + 1)))
            abort();
        memcpy(out->body, sqlite3_column_blob(st, 3), out->len);
        out->body[out->len] = 0;
        out->created = sqlite3_column_int64(st, 4);
        out->tries = sqlite3_column_int(st, 5);
        found = true;
    }
    sqlite3_finalize(st);
    return found;
}

void fk_store_outbox_result(struct fk_store *s, const struct fk_outbox *o, bool delivered, const char *why,
                            int64_t now, int64_t retry_for)
{
    char detail[512];
    sqlite3_stmt *st;
    /* Again later: 1 minute, doubling, at most 6 hours; not past retry_for. */
    int64_t wait = 60;
    for (int i = 0; i < o->tries && wait < 6 * 3600; i++)
        wait *= 2;
    if (wait > 6 * 3600)
        wait = 6 * 3600;
    if (delivered || now + wait > o->created + retry_for) {
        st = prep(s, "DELETE FROM outbox WHERE id = ?");
        sqlite3_bind_int64(st, 1, o->id);
        sqlite3_step(st);
        sqlite3_finalize(st);
        if (delivered)
            snprintf(detail, sizeof detail, "to %s%s%s%s", o->peer, why && *why ? " (" : "", why ? why : "",
                     why && *why ? ")" : "");
        else
            snprintf(detail, sizeof detail, "to %s, after %d tries: %s", o->peer, o->tries + 1, why ? why : "");
        journal(s, now, delivered ? "passed on" : "dropped", NULL, detail);
        return;
    }
    st = prep(s, "UPDATE outbox SET tries = tries + 1, next_try = ? WHERE id = ?");
    sqlite3_bind_int64(st, 1, now + wait);
    sqlite3_bind_int64(st, 2, o->id);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

long fk_store_outbox_count(struct fk_store *s)
{
    sqlite3_stmt *st = prep(s, "SELECT count(*) FROM outbox");
    long n = st && sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int64(st, 0) : 0;
    sqlite3_finalize(st);
    return n;
}

int64_t fk_store_caught_up(struct fk_store *s, const char *peer)
{
    sqlite3_stmt *st = prep(s, "SELECT caught_up FROM peer WHERE host = ?");
    int64_t t = 0;
    if (!st)
        return 0;
    sqlite3_bind_text(st, 1, peer, -1, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW)
        t = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return t;
}

void fk_store_set_caught_up(struct fk_store *s, const char *peer, int64_t t)
{
    sqlite3_stmt *st = prep(s, "INSERT OR REPLACE INTO peer VALUES (?, ?)");
    sqlite3_bind_text(st, 1, peer, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, t);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

/* ----- reading ----- */

bool fk_store_stats(struct fk_store *s, int64_t now, struct fk_stats *out)
{
    memset(out, 0, sizeof *out);
    sqlite3_stmt *st = prep(s, "SELECT state, refusal, expires, depth, version FROM cert");
    if (!st)
        return false;
    while (sqlite3_step(st) == SQLITE_ROW) {
        int depth = sqlite3_column_int(st, 3), version = sqlite3_column_int(st, 4);
        char l = letter(sqlite3_column_int(st, 0), sqlite3_column_int(st, 1), sqlite3_column_int64(st, 2), depth,
                        now);
        out->certificates++;
        out->status[strchr(FK_STATUSES, l) - FK_STATUSES]++;
        if (version >= 0 && version < 8)
            out->version[version]++;
        if (l == 'L')
            out->depth[depth < 15 ? depth : 15]++;
    }
    sqlite3_finalize(st);
    st = prep(s, "SELECT count(*) FROM certification WHERE keep = ?");
    sqlite3_bind_int(st, 1, FK_COUNTED);
    if (sqlite3_step(st) == SQLITE_ROW)
        out->certifications = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    st = prep(s, "SELECT count(*), sum(event IN ('new', 'updated', 'unchanged', 'refused', 'failed')),"
                 " sum(event = 'deleted') FROM journal WHERE time > ?");
    sqlite3_bind_int64(st, 1, now - 86400);
    if (sqlite3_step(st) == SQLITE_ROW) {
        out->events_day = sqlite3_column_int64(st, 0);
        out->submitted_day = sqlite3_column_int64(st, 1);
        out->deleted_day = sqlite3_column_int64(st, 2);
    }
    sqlite3_finalize(st);
    return true;
}

long fk_store_log(struct fk_store *s, int64_t from, int64_t to, long limit, fk_log_cb cb, void *ctx)
{
    sqlite3_stmt *st = prep(s, "SELECT seq, time, event, fpr, detail FROM journal"
                               " WHERE time <= ?1 AND time >= ?2 ORDER BY seq DESC LIMIT ?3");
    if (!st)
        return -1;
    sqlite3_bind_int64(st, 1, from);
    sqlite3_bind_int64(st, 2, to);
    sqlite3_bind_int64(st, 3, limit);
    long n = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        struct fk_fpr f = { 0 };
        int len = sqlite3_column_bytes(st, 3);
        if (len == 20 || len == 32) {
            f.len = (uint8_t)len;
            memcpy(f.b, sqlite3_column_blob(st, 3), (size_t)len);
        }
        cb(ctx, sqlite3_column_int64(st, 0), sqlite3_column_int64(st, 1), (const char *)sqlite3_column_text(st, 2),
           f.len ? &f : NULL, (const char *)sqlite3_column_text(st, 4));
        n++;
    }
    sqlite3_finalize(st);
    return n;
}

/* LUERB (SPEC § 2): the first that applies of Broken, Revoked, Expired,
 * Unlinked, Linked. */
static char letter(int state, int refusal, int64_t expires, int depth, int64_t now)
{
    if (refusal)
        return 'B';
    if (state == FSQ_REVOKED)
        return 'R';
    if (state == FSQ_EXPIRED || (expires > 0 && expires <= now))
        return 'E';
    return depth >= 0 ? 'L' : 'U';
}

bool fk_store_status(struct fk_store *s, const struct fk_fpr *fpr, struct fk_status *out)
{
    memset(out, 0, sizeof *out);
    out->depth = -1;
    sqlite3_stmt *st = prep(s, "SELECT state, depth, first_seen, coalesce(unreachable_since, 0), expires, refusal,"
                               " strftime('%s', 'now')"
                               " FROM cert WHERE fpr = ?");
    if (!st)
        return false;
    sqlite3_bind_blob(st, 1, fpr->b, fpr->len, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) {
        out->found = true;
        out->state = sqlite3_column_int(st, 0);
        out->depth = sqlite3_column_int(st, 1);
        out->first_seen = sqlite3_column_int64(st, 2);
        out->unreachable_since = sqlite3_column_int64(st, 3);
        out->refusal = sqlite3_column_int(st, 5);
        out->status = letter(out->state, out->refusal, sqlite3_column_int64(st, 4), out->depth,
                             s->now ? s->now : sqlite3_column_int64(st, 6));
    }
    sqlite3_finalize(st);
    return true;
}

bool fk_store_get(struct fk_store *s, const uint8_t *id, size_t len, uint8_t **out, size_t *outlen)
{
    sqlite3_stmt *st = prep(s, len == 8 ? "SELECT c.data FROM key k JOIN cert c ON c.id = k.cert WHERE k.keyid = ?"
                                        : "SELECT c.data FROM key k JOIN cert c ON c.id = k.cert WHERE k.fpr = ?");
    bool found = false;
    if (!st)
        return false;
    sqlite3_bind_blob(st, 1, id, (int)len, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) {
        size_t n = (size_t)sqlite3_column_bytes(st, 0);
        *out = malloc(n ? n : 1);
        if (!*out)
            abort();
        memcpy(*out, sqlite3_column_blob(st, 0), n);
        *outlen = n;
        found = true;
    }
    sqlite3_finalize(st);
    return found;
}

size_t fk_store_find_id(struct fk_store *s, const uint8_t *id, size_t len, struct fk_fpr *out, size_t max)
{
    sqlite3_stmt *st = prep(s, len == 8 ? "SELECT DISTINCT c.fpr FROM key k JOIN cert c ON c.id = k.cert WHERE k.keyid = ?"
                                        : "SELECT DISTINCT c.fpr FROM key k JOIN cert c ON c.id = k.cert WHERE k.fpr = ?");
    size_t n = 0;
    if (!st)
        return 0;
    sqlite3_bind_blob(st, 1, id, (int)len, SQLITE_STATIC);
    while (n < max && sqlite3_step(st) == SQLITE_ROW) {
        size_t l = (size_t)sqlite3_column_bytes(st, 0);
        if (l != 20 && l != 32)
            continue;
        out[n].len = (uint8_t)l;
        memcpy(out[n].b, sqlite3_column_blob(st, 0), l);
        n++;
    }
    sqlite3_finalize(st);
    return n;
}

size_t fk_store_search(struct fk_store *s, enum fk_ident kind, const char *text, struct fk_fpr *out, size_t max)
{
    sqlite3_stmt *st = prep(s, "SELECT DISTINCT c.fpr FROM ident i JOIN cert c ON c.id = i.cert"
                               " WHERE i.kind = ? AND i.value = ?");
    size_t n = 0;
    if (!st)
        return 0;
    char low[1024];
    snprintf(low, sizeof low, "%s", text);
    if (kind == FK_IDENT_EMAIL || kind == FK_IDENT_UID)
        for (char *p = low; *p; p++)
            if (*p >= 'A' && *p <= 'Z')
                *p += 'a' - 'A';
    sqlite3_bind_int(st, 1, kind);
    sqlite3_bind_text(st, 2, low, -1, SQLITE_STATIC);
    while (n < max && sqlite3_step(st) == SQLITE_ROW) {
        size_t len = (size_t)sqlite3_column_bytes(st, 0);
        if (len != 20 && len != 32)
            continue;
        out[n].len = (uint8_t)len;
        memcpy(out[n].b, sqlite3_column_blob(st, 0), len);
        n++;
    }
    sqlite3_finalize(st);
    return n;
}
