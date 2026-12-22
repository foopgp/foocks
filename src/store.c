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
#include "util.h"

#include <openssl/evp.h>
#include <sqlite3.h>
#include <ctype.h>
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
    /* /pks/stats reads every certificate: kept until the next write, and
     * a minute at most through writes on a large store. */
    struct fk_stats stats;
    int64_t stats_at;
    bool stats_valid, stats_stale;
    /* foocks-sync's merge mode: the backend gets the union of its own copy
     * and what the rules keep, never less than it had. */
    bool merge;
    /* foocks-sync's journal: syslog, not the index. */
    fk_journal_cb jcb;
    void *jctx;
    int log_level; /* the least serious entries kept (§ 10) */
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
    "  updated INTEGER NOT NULL," /* when the copy served (data) last changed */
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

/* Schema 2 (foocks 0.0.2), over schema 1 -- a new index is made in schema 1
 * and brought here at once, so that there is one path. What it adds:
 *  - cert.served, the SHA-256 of the copy served (cert.data);
 *  - the journal's identity (meta 'journal'), and per entry the status and
 *    served copy after the event, and the members of its JSON that are
 *    data (SPEC § 10);
 *  - the fingerprint tree (SPEC § 6.2), a Merkle tree over (fingerprint,
 *    served) with three levels of two hex digits: the triggers mark the
 *    leaves a change touches, tree_refresh() recomputes them and their
 *    ancestors when the tree is next read;
 *  - a peer is followed by its journal's identity and sequence number. */
static const char schema2[] =
    "ALTER TABLE cert ADD COLUMN served BLOB;"
    "ALTER TABLE journal ADD COLUMN status TEXT;"
    "ALTER TABLE journal ADD COLUMN served BLOB;"
    "ALTER TABLE journal ADD COLUMN extra TEXT NOT NULL DEFAULT '';"
    "UPDATE journal SET event = 'caught-up' WHERE event = 'caught up';"
    "UPDATE journal SET event = 'passed-on' WHERE event = 'passed on';"
    "ALTER TABLE peer ADD COLUMN journal TEXT NOT NULL DEFAULT '';"
    "ALTER TABLE peer ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;"
    "CREATE TABLE tree (prefix TEXT PRIMARY KEY, count INTEGER NOT NULL, hash BLOB NOT NULL);"
    "CREATE TABLE tree_dirty (prefix TEXT PRIMARY KEY);"
    "CREATE TRIGGER cert_tree_insert AFTER INSERT ON cert BEGIN"
    "  INSERT OR IGNORE INTO tree_dirty VALUES (hex(substr(new.fpr, 1, 3))); END;"
    "CREATE TRIGGER cert_tree_delete AFTER DELETE ON cert BEGIN"
    "  INSERT OR IGNORE INTO tree_dirty VALUES (hex(substr(old.fpr, 1, 3))); END;"
    "CREATE TRIGGER cert_tree_update AFTER UPDATE OF served ON cert WHEN old.served IS NOT new.served BEGIN"
    "  INSERT OR IGNORE INTO tree_dirty VALUES (hex(substr(new.fpr, 1, 3))); END;"
    "INSERT INTO meta VALUES ('journal', lower(hex(randomblob(16))));"
    "UPDATE meta SET value = '2' WHERE key = 'schema';";

/* Schema 3: reachability kept up to date by what changed (SPEC § 5.1),
 * and the cleaning run by indexes rather than by reading every
 * certificate. The triggers note in reach_dirty every certificate whose
 * standing or counted certifications changed, in reach_gone the key ID of
 * every certificate deleted (what it certified must be looked at again);
 * fk_store_reach() starts from there. 1 is FK_COUNTED. */
static const char schema3[] =
    "CREATE INDEX cert_expires ON cert(expires);"
    "CREATE INDEX cert_unreachable ON cert(unreachable_since);"
    "CREATE INDEX cert_refused ON cert(refused_since);"
    "CREATE INDEX cert_revoked ON cert(revoked_at);"
    "CREATE INDEX certification_waiting ON certification(keep, arrived);"
    "CREATE TABLE reach_dirty (cert INTEGER PRIMARY KEY);"
    "CREATE TABLE reach_gone (keyid BLOB PRIMARY KEY);"
    "CREATE TRIGGER cert_reach_insert AFTER INSERT ON cert BEGIN"
    "  INSERT OR IGNORE INTO reach_dirty VALUES (new.id); END;"
    "CREATE TRIGGER cert_reach_update AFTER UPDATE OF state, expires, refusal ON cert"
    "  WHEN old.state IS NOT new.state OR old.expires IS NOT new.expires OR old.refusal IS NOT new.refusal BEGIN"
    "  INSERT OR IGNORE INTO reach_dirty VALUES (new.id); END;"
    "CREATE TRIGGER cert_reach_delete AFTER DELETE ON cert BEGIN"
    "  INSERT OR IGNORE INTO reach_gone VALUES"
    "  (CASE length(old.fpr) WHEN 20 THEN substr(old.fpr, 13, 8) ELSE substr(old.fpr, 1, 8) END); END;"
    "CREATE TRIGGER certification_reach_insert AFTER INSERT ON certification WHEN new.keep = 1 BEGIN"
    "  INSERT OR IGNORE INTO reach_dirty VALUES (new.target); END;"
    "CREATE TRIGGER certification_reach_delete AFTER DELETE ON certification WHEN old.keep = 1 BEGIN"
    "  INSERT OR IGNORE INTO reach_dirty VALUES (old.target); END;"
    "UPDATE meta SET value = '3' WHERE key = 'schema';";

/* Schema 4 (foocks 0.0.4): the journal's entries by syslog's levels
 * (§ 10). The entries already written get the level of their event; the
 * collisions written so far were all between Linked certificates. */
static const char schema4[] =
    "ALTER TABLE journal ADD COLUMN level INTEGER NOT NULL DEFAULT 5;"
    "UPDATE journal SET level = CASE"
    "  WHEN event = 'failed' THEN 3"
    "  WHEN event IN ('collision', 'broken', 'dropped') THEN 4"
    "  WHEN event IN ('unchanged', 'passed-on', 'caught-up') THEN 6"
    "  ELSE 5 END;"
    "UPDATE meta SET value = '4' WHERE key = 'schema';";

/* Schema 5 (foocks 0.0.7): a part of an eid is searched (SPEC § 6), by a
 * trigram index that keeps case, of the eid identities, kept up to date by
 * triggers. 2 is FK_IDENT_EID. The whole uids are indexed in their case
 * from now on: the rejudging of FK_RULES_VERSION 7 rewrites them. */
static const char schema5[] =
    "CREATE VIRTUAL TABLE eid_part USING fts5(value, tokenize = 'trigram case_sensitive 1');"
    "INSERT INTO eid_part (rowid, value) SELECT rowid, value FROM ident WHERE kind = 2;"
    "CREATE TRIGGER ident_eid_insert AFTER INSERT ON ident WHEN new.kind = 2 BEGIN"
    "  INSERT INTO eid_part (rowid, value) VALUES (new.rowid, new.value); END;"
    "CREATE TRIGGER ident_eid_delete AFTER DELETE ON ident WHEN old.kind = 2 BEGIN"
    "  DELETE FROM eid_part WHERE rowid = old.rowid; END;"
    "UPDATE meta SET value = '5' WHERE key = 'schema';";

static sqlite3_stmt *prep(struct fk_store *s, const char *sql);
static bool exec(struct fk_store *s, const char *sql);
static bool migrate(struct fk_store *s, char *err, size_t errlen);
static void tree_refresh(struct fk_store *s);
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
    s->log_level = FK_INFO;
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
    if (!migrate(s, err, errlen)) {
        sqlite3_close(s->db);
        fk_backend_close(be);
        free(s);
        return NULL;
    }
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
        fprintf(stderr, "%sfoocks: store: %s: %s\n", fk_prio(FK_ERR), sql, sqlite3_errmsg(s->db));
        return NULL;
    }
    return st;
}

static bool exec(struct fk_store *s, const char *sql)
{
    char *msg = NULL;
    if (sqlite3_exec(s->db, sql, NULL, NULL, &msg) == SQLITE_OK)
        return true;
    fprintf(stderr, "%sfoocks: store: %s: %s\n", fk_prio(FK_ERR), sql, msg ? msg : "?");
    sqlite3_free(msg);
    return false;
}

static void sha256(const uint8_t *p, size_t len, uint8_t out[32])
{
    unsigned n = 32;
    EVP_Digest(p, len, out, &n, EVP_sha256(), NULL);
}

static void hex_to(char *out, const uint8_t *b, size_t n, const char *digits)
{
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[b[i] >> 4];
        out[2 * i + 1] = digits[b[i] & 15];
    }
    out[2 * n] = 0;
}
#define UPPER "0123456789ABCDEF"
#define LOWER "0123456789abcdef"

/* Bring the index to schema 5, in one transaction. */
static bool migrate(struct fk_store *s, char *err, size_t errlen)
{
    sqlite3_stmt *st = prep(s, "SELECT value FROM meta WHERE key = 'schema'");
    int v = st && sqlite3_step(st) == SQLITE_ROW ? sqlite3_column_int(st, 0) : 0;
    sqlite3_finalize(st);
    if (v == 5)
        return true;
    if (v < 1 || v > 4) {
        snprintf(err, errlen, "index schema %d: not one this foocks knows", v);
        return false;
    }
    char *msg = NULL;
    if (sqlite3_exec(s->db, "BEGIN IMMEDIATE", NULL, NULL, &msg) != SQLITE_OK
        || (v == 1 && sqlite3_exec(s->db, schema2, NULL, NULL, &msg) != SQLITE_OK)
        || (v <= 2 && sqlite3_exec(s->db, schema3, NULL, NULL, &msg) != SQLITE_OK)
        || (v <= 3 && sqlite3_exec(s->db, schema4, NULL, NULL, &msg) != SQLITE_OK)
        || sqlite3_exec(s->db, schema5, NULL, NULL, &msg) != SQLITE_OK) {
        snprintf(err, errlen, "index, to schema 5: %s", msg ? msg : sqlite3_errmsg(s->db));
        sqlite3_free(msg);
        exec(s, "ROLLBACK");
        return false;
    }
    if (v == 1) {
        sqlite3_stmt *sel = prep(s, "SELECT id, data FROM cert");
        sqlite3_stmt *up = prep(s, "UPDATE cert SET served = ? WHERE id = ?");
        while (sel && up && sqlite3_step(sel) == SQLITE_ROW) {
            uint8_t h[32];
            sha256(sqlite3_column_blob(sel, 1), (size_t)sqlite3_column_bytes(sel, 1), h);
            sqlite3_reset(up);
            sqlite3_bind_blob(up, 1, h, 32, SQLITE_TRANSIENT);
            sqlite3_bind_int64(up, 2, sqlite3_column_int64(sel, 0));
            sqlite3_step(up);
        }
        sqlite3_finalize(sel);
        sqlite3_finalize(up);
        tree_refresh(s);
    }
    /* No 'reach' in meta yet: the next reachability is a whole walk. */
    return exec(s, "COMMIT");
}

static const uint8_t *keyid_of(const uint8_t *fpr, size_t len)
{
    return len == 20 ? fpr + 12 : fpr;
}

/* The level of EVENT (§ 10): info never changes the copy served. A
 * collision's depends on the statuses: collisions() says it. */
static int event_level(const char *event)
{
    if (!strcmp(event, "failed"))
        return FK_ERR;
    if (!strcmp(event, "broken") || !strcmp(event, "dropped") || !strcmp(event, "collision"))
        return FK_WARNING;
    if (!strcmp(event, "unchanged") || !strcmp(event, "passed-on") || !strcmp(event, "caught-up"))
        return FK_INFO;
    return FK_NOTICE;
}

/* One entry of the journal (§ 10) at LEVEL, with the certificate's status
 * and served copy as they are after the event (none when it is not
 * stored), and EXTRA: further members of the entry's JSON object, already
 * written ("\"reason\": \"...\"", ...), or NULL. Below log_level, not
 * kept -- never what is notice or above, as a follower needs every
 * change. */
static void journal_l(struct fk_store *s, int64_t now, int level, const char *event, const struct fk_fpr *fpr,
                      const char *detail, const char *extra)
{
    if (level > s->log_level && level > FK_NOTICE)
        return;
    if (s->jcb) {
        s->jcb(s->jctx, level, event, fpr, detail ? detail : "");
        return;
    }
    char status[2] = "";
    uint8_t served[32];
    bool have_served = false;
    if (fpr && fpr->len) {
        sqlite3_stmt *q = prep(s, "SELECT state, refusal, expires, depth, served FROM cert WHERE fpr = ?");
        if (q) {
            sqlite3_bind_blob(q, 1, fpr->b, fpr->len, SQLITE_STATIC);
            if (sqlite3_step(q) == SQLITE_ROW) {
                status[0] = letter(sqlite3_column_int(q, 0), sqlite3_column_int(q, 1),
                                   sqlite3_column_int64(q, 2), sqlite3_column_int(q, 3), now);
                if (sqlite3_column_bytes(q, 4) == 32) {
                    memcpy(served, sqlite3_column_blob(q, 4), 32);
                    have_served = true;
                }
            }
            sqlite3_finalize(q);
        }
    }
    sqlite3_stmt *st = prep(s, "INSERT INTO journal (time, event, fpr, detail, status, served, extra, level)"
                               " VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
    if (!st)
        return;
    sqlite3_bind_int64(st, 1, now);
    sqlite3_bind_text(st, 2, event, -1, SQLITE_STATIC);
    if (fpr && fpr->len)
        sqlite3_bind_blob(st, 3, fpr->b, fpr->len, SQLITE_STATIC);
    sqlite3_bind_text(st, 4, detail ? detail : "", -1, SQLITE_STATIC);
    if (*status)
        sqlite3_bind_text(st, 5, status, 1, SQLITE_STATIC);
    if (have_served)
        sqlite3_bind_blob(st, 6, served, 32, SQLITE_STATIC);
    sqlite3_bind_text(st, 7, extra ? extra : "", -1, SQLITE_STATIC);
    sqlite3_bind_int(st, 8, level);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

static void journal_x(struct fk_store *s, int64_t now, const char *event, const struct fk_fpr *fpr,
                      const char *detail, const char *extra)
{
    journal_l(s, now, event_level(event), event, fpr, detail, extra);
}

static void journal(struct fk_store *s, int64_t now, const char *event, const struct fk_fpr *fpr,
                    const char *detail)
{
    journal_x(s, now, event, fpr, detail, NULL);
}

/* A "reason" member: a code that does not change, for programs. */
static void reason(char *out, size_t len, const char *code)
{
    snprintf(out, len, "\"reason\": \"%s\"", code);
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
    sqlite3_stmt *st = prep(s, "SELECT c.id, c.data, coalesce(c.depth, -1) FROM key k JOIN cert c ON c.id = k.cert"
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
            if (!o.cert)
                continue;
            fk_ring_take(ring, o.cert);
            ring->e[ring->n - 1].depth = sqlite3_column_int(st, 2); /* Linked or not, for § 3.3 */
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
    /* The whole uid, as it is, for the text searches (SPEC § 6). */
    sqlite3_reset(st);
    sqlite3_bind_int(st, 1, FK_IDENT_UID);
    sqlite3_bind_text(st, 2, (const char *)u->value, (int)len, SQLITE_TRANSIENT); /* buf is cut above */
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
 * run: an email address, or an eid, on two different certificates. One
 * entry per pair: a warning when both are Linked, a notice otherwise (a
 * new certificate beside the revoked or expired one it follows, say). */
static void collisions(struct fk_store *s, int64_t now)
{
    if (!s->n_pending)
        return;
    qsort(s->pending, s->n_pending, sizeof *s->pending, by_id);
    static const struct {
        const char *kind;
        int ident;
    } kinds[] = { { "email", FK_IDENT_EMAIL }, { "eid", FK_IDENT_EID } };
    /* CROSS JOIN keeps the order written: left to itself, SQLite read "o"
     * first, by kind alone -- every email address of the store for each
     * certificate changed, an import quadratic in the size of the store. */
    sqlite3_stmt *st = prep(s, "SELECT DISTINCT me.cert, mc.fpr, c.id, c.fpr,"
                               " mc.state, mc.refusal, mc.expires, mc.depth,"
                               " c.state, c.refusal, c.expires, c.depth FROM ident me"
                               " CROSS JOIN cert mc ON mc.id = me.cert"
                               " CROSS JOIN ident o ON o.kind = me.kind AND o.value = me.value AND o.cert != me.cert"
                               " JOIN cert c ON c.id = o.cert"
                               " WHERE me.cert = ?1 AND me.kind = ?2");
    for (size_t i = 0; i < s->n_pending; i++) {
        if (i && s->pending[i] == s->pending[i - 1])
            continue;
        for (size_t k = 0; k < sizeof kinds / sizeof *kinds; k++) {
            sqlite3_reset(st);
            sqlite3_bind_int64(st, 1, s->pending[i]);
            sqlite3_bind_int(st, 2, kinds[k].ident);
            while (sqlite3_step(st) == SQLITE_ROW) {
                sqlite3_int64 other = sqlite3_column_int64(st, 2);
                /* Both changed in this run: written once, by the first. */
                if (other < s->pending[i]
                    && bsearch(&other, s->pending, s->n_pending, sizeof *s->pending, by_id))
                    continue;
                char ml = letter(sqlite3_column_int(st, 4), sqlite3_column_int(st, 5),
                                 sqlite3_column_int64(st, 6), sqlite3_column_int(st, 7), now);
                char ol = letter(sqlite3_column_int(st, 8), sqlite3_column_int(st, 9),
                                 sqlite3_column_int64(st, 10), sqlite3_column_int(st, 11), now);
                struct fk_fpr me = { 0 };
                me.len = (uint8_t)sqlite3_column_bytes(st, 1);
                memcpy(me.b, sqlite3_column_blob(st, 1), me.len);
                const uint8_t *o = sqlite3_column_blob(st, 3);
                int olen = sqlite3_column_bytes(st, 3);
                /* "email: <FPR> (L) with <FPR> (U)" */
                char detail[200];
                int n = snprintf(detail, sizeof detail, "%s: ", kinds[k].kind);
                for (size_t x = 0; x < me.len; x++)
                    n += snprintf(detail + n, sizeof detail - n, "%02X", me.b[x]);
                n += snprintf(detail + n, sizeof detail - n, " (%c) with ", ml);
                for (int x = 0; x < olen && n < (int)sizeof detail - 8; x++)
                    n += snprintf(detail + n, sizeof detail - n, "%02X", o[x]);
                snprintf(detail + n, sizeof detail - n, " (%c)", ol);
                char extra[200];
                n = snprintf(extra, sizeof extra, "\"kind\": \"%s\", \"with\": \"", kinds[k].kind);
                for (int x = 0; x < olen && n < (int)sizeof extra - 30; x++)
                    n += snprintf(extra + n, sizeof extra - n, "%02X", o[x]);
                snprintf(extra + n, sizeof extra - n, "\", \"with_status\": \"%c\"", ol);
                journal_l(s, now, ml == 'L' && ol == 'L' ? FK_WARNING : FK_NOTICE, "collision", &me, detail,
                          extra);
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
    /* § 3.1: one revocation by the holder per part, the latest, not dated
     * in the future past the clock skew allowed. */
    fsq_cert *trimmed = fsq_cert_trim(merged, policy, now + FK_CLOCK_SKEW);
    if (trimmed) {
        fsq_cert_free(merged);
        merged = trimmed;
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
            if (external && !s->merge)
                fk_backend_del(s->be, fpr); /* refused: not left where others read */
            goto out;
        }
        /* Stored, and refused now (the rules changed, or it lost what made
         * it acceptable): marked, unlinked, deleted at the end of the
         * grace period (§ 3.2, § 5.2). Stored as it now is when it can be
         * rebuilt (a revoked eid uid must not be forgotten). */
        st_mark_refusal(s, id, refusal, now);
        if (!s->prev_refusal) {
            char extra[64];
            reason(extra, sizeof extra, fk_refusal_code(refusal));
            journal_x(s, now, "broken", fpr, fk_refusal_name(refusal), extra);
        }
        if (!fk_refusal_mendable(refusal))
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
                     " data = ?, updated = CASE WHEN data IS ?6 THEN updated ELSE ?7 END,"
                     " revoked_at = ?, refusal = ?9,"
                     " refused_since = CASE WHEN ?9 = 0 THEN NULL ELSE coalesce(refused_since, ?7) END,"
                     " served = ?12 WHERE id = ?10");
        sqlite3_bind_int64(st, 10, id);
    } else {
        st = prep(s, "INSERT INTO cert (version, state, created, expires, pgpid, data, updated,"
                     " revoked_at, refusal, fpr, first_seen, served)"
                     " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
        sqlite3_bind_blob(st, 10, rf->fpr, (int)rf->fpr_len, SQLITE_STATIC);
        sqlite3_bind_int64(st, 11, first_seen);
    }
    uint8_t served[32];
    sha256(data, dlen, served);
    sqlite3_bind_blob(st, 12, served, 32, SQLITE_STATIC);
    sqlite3_bind_int64(st, 8, rf->revoked_at);
    sqlite3_bind_int(st, 9, refusal);
    sqlite3_bind_int(st, 1, rf->version);
    sqlite3_bind_int(st, 2, rf->state);
    sqlite3_bind_int64(st, 3, rf->created);
    /* No expiry named: the one lent (§ 5.2), from its creation. */
    sqlite3_bind_int64(st, 4, rf->expires || !rules->assumed_validity ? rf->expires
                                                                      : rf->created + rules->assumed_validity);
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
        uint8_t *put = data, *united = NULL;
        size_t putlen = dlen, ulen = 0;
        if (s->merge) {
            /* What the backend holds stays: its copy merged with the
             * rebuilt one, nothing stripped. */
            uint8_t *mine = NULL;
            size_t mlen = 0;
            if (fk_backend_get(s->be, fpr, &mine, &mlen)) {
                struct one o = { NULL };
                fsq_parse(mine, mlen, take_one, &o);
                fsq_cert *u = o.cert ? fsq_cert_merge(o.cert, rebuilt) : NULL;
                if (u && !fsq_cert_serialize(u, 0, &united, &ulen)) {
                    put = united;
                    putlen = ulen;
                }
                fsq_cert_free(u);
                fsq_cert_free(o.cert);
                free(mine);
            }
        }
        bool written = fk_backend_put(s->be, fpr, put, putlen, tag, &taglen, why, whylen);
        if (united)
            fsq_bytes_free(united, ulen);
        if (!written) {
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

/* FPR judged again, with nothing new: what changes the copy served is in
 * the journal like any other change, so that a journal's follower misses
 * none. */
static void rejudge(struct fk_store *s, const struct fk_rules *rules, const fsq_policy *policy, int64_t now,
                    const struct fk_fpr *fpr, const char *because)
{
    char why[256] = "";
    enum fk_outcome o = process(s, rules, policy, now, NULL, NULL, 0, fpr, why, sizeof why);
    if (o == FK_UPDATED || o == FK_FAILED) {
        char extra[64];
        reason(extra, sizeof extra, "rejudged");
        journal_x(s, now, fk_outcome_name(o), fpr, o == FK_FAILED ? why : because, extra);
    }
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
        for (size_t k = 0; k < nw; k++)
            rejudge(s, rules, policy, now, &wait[k], "an issuer arrived");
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
        fprintf(stderr, "%sfoocks: store: %s\n", fk_prio(FK_ERR), err);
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
        fprintf(stderr, "%sfoocks: store: %s\n", fk_prio(FK_ERR), err);
        ok = false;
    }
    if (ok)
        tree_refresh(s); /* in the same transaction: a reader never waits for it */
    s->stats_stale = true;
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
    fprintf(m, "version=%d pgpid_only=%d accept_sha1=%d max_certs_per_uid=%u assumed_validity=%lld blocked=",
            FK_RULES_VERSION, r->pgpid_only, r->accept_sha1, r->max_certs_per_uid,
            (long long)r->assumed_validity);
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
    for (size_t i = 0; i < n; i++)
        rejudge(s, rules, policy, now, &list[i], "the rules changed");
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
    /* Only those whose retention may be over, through the indexes: not
     * every certificate (§ 5.2; the letter decides below). */
    st = prep(s, "SELECT id, fpr, state, expires, revoked_at, depth, coalesce(unreachable_since, 0), refusal,"
                 " coalesce(refused_since, 0) FROM cert"
                 " WHERE refused_since <= ?1 OR (revoked_at > 0 AND revoked_at <= ?2)"
                 " OR (expires > 0 AND expires <= ?3) OR unreachable_since <= ?4");
    int64_t broken_min = rules->broken_retention < rules->unlinked_retention ? rules->broken_retention
                                                                              : rules->unlinked_retention;
    sqlite3_bind_int64(st, 1, now - broken_min);
    sqlite3_bind_int64(st, 2, now - rules->revoked_retention);
    sqlite3_bind_int64(st, 3, now - rules->expired_retention);
    sqlite3_bind_int64(st, 4, now - rules->unlinked_retention);
    sqlite3_stmt *del = prep(s, "DELETE FROM cert WHERE id = ?");
    while (ok && sqlite3_step(st) == SQLITE_ROW) {
        int state = sqlite3_column_int(st, 2);
        int64_t expires = sqlite3_column_int64(st, 3), revoked_at = sqlite3_column_int64(st, 4);
        int depth = sqlite3_column_int(st, 5), refusal = sqlite3_column_int(st, 7);
        int64_t since = sqlite3_column_int64(st, 6), refused_since = sqlite3_column_int64(st, 8);
        char why[128] = "";
        char l = letter(state, refusal, expires, depth, now);
        switch (l) {
        case 'R':
            if (revoked_at + rules->revoked_retention <= now)
                snprintf(why, sizeof why, "revoked, its retention over");
            break;
        case 'B':
            if (fk_refusal_mendable(refusal) ? refused_since + rules->broken_retention <= now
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
        char extra[64];
        reason(extra, sizeof extra, l == 'R' ? "revoked-retention" : l == 'B' ? "broken-retention"
                                    : l == 'E' ? "expired-retention" : "unlinked-retention");
        journal_x(s, now, "deleted", &f, why, extra);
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

/* ----- reachability (§ 5.1) ----- */

/* What the walk is governed by beside the certificates: when it changes,
 * every depth is computed again. */
static void reach_hash(const struct fk_rules *r, char out[65])
{
    char *text = NULL;
    size_t len = 0;
    FILE *m = open_memstream(&text, &len);
    if (!m)
        abort();
    fprintf(m, "max_depth=%u expired_certifiers_count=%d roots=", r->max_depth, r->expired_certifiers_count);
    for (size_t i = 0; i < r->n_roots; i++) {
        for (size_t k = 0; k < r->roots[i].len; k++)
            fprintf(m, "%02x", r->roots[i].b[k]);
        fputc(',', m);
    }
    fclose(m);
    uint8_t h[32];
    sha256((const uint8_t *)text, len, h);
    hex_to(out, h, 32, LOWER);
    free(text);
}

/* The whole store as a graph: its certificates (IDS, NODES, their stored
 * depth in BEFORE, unreachable_since unset in UNSET) and the counted
 * certifications between them. */
struct graph {
    size_t n, n_edges;
    sqlite3_int64 *ids;
    struct fk_node *nodes;
    int *before;
    uint8_t *unset;
    struct fk_edge *edges;
};

static void graph_free(struct graph *g)
{
    free(g->ids);
    free(g->nodes);
    free(g->before);
    free(g->unset);
    free(g->edges);
}

static bool graph_load(struct fk_store *s, const struct fk_rules *rules, int64_t now, struct graph *g)
{
    size_t size = 1024;
    memset(g, 0, sizeof *g);
    g->ids = malloc(size * sizeof *g->ids);
    g->nodes = malloc(size * sizeof *g->nodes);
    g->before = malloc(size * sizeof *g->before);
    g->unset = malloc(size);
    if (!g->ids || !g->nodes || !g->before || !g->unset)
        abort();
    sqlite3_stmt *st = prep(s, "SELECT id, fpr, state, expires, refusal, depth, unreachable_since IS NULL"
                               " FROM cert ORDER BY id");
    if (!st)
        return false;
    while (sqlite3_step(st) == SQLITE_ROW) {
        size_t n = g->n;
        if (n == size) {
            size *= 2;
            if (!(g->ids = realloc(g->ids, size * sizeof *g->ids))
                || !(g->nodes = realloc(g->nodes, size * sizeof *g->nodes))
                || !(g->before = realloc(g->before, size * sizeof *g->before))
                || !(g->unset = realloc(g->unset, size)))
                abort();
        }
        g->ids[n] = sqlite3_column_int64(st, 0);
        g->before[n] = sqlite3_column_int(st, 5);
        g->unset[n] = (uint8_t)sqlite3_column_int(st, 6);
        struct fk_node *nd = &g->nodes[n];
        memset(nd, 0, sizeof *nd);
        nd->accepted = sqlite3_column_int(st, 4) == FK_ACCEPTED;
        nd->state = sqlite3_column_int(st, 2);
        nd->expires = sqlite3_column_int64(st, 3);
        if (nd->state == FSQ_LIVE && nd->expires > 0 && nd->expires <= now)
            nd->state = FSQ_EXPIRED; /* time passed since it was judged */
        nd->root = fk_is_root(rules, sqlite3_column_blob(st, 1), (size_t)sqlite3_column_bytes(st, 1));
        g->n++;
    }
    sqlite3_finalize(st);

    size_t esize = 4096;
    if (!(g->edges = malloc(esize * sizeof *g->edges)))
        abort();
    st = prep(s, "SELECT k.cert, x.target, x.created FROM certification x"
                 " JOIN key k ON k.keyid = x.issuer_keyid AND k.is_primary = 1"
                 " WHERE x.keep = ? AND (length(x.issuer) = 8 OR k.fpr = x.issuer)");
    if (!st)
        return false;
    sqlite3_bind_int(st, 1, FK_COUNTED);
    while (sqlite3_step(st) == SQLITE_ROW) {
        size_t src = find_row(g->ids, g->n, sqlite3_column_int64(st, 0));
        size_t dst = find_row(g->ids, g->n, sqlite3_column_int64(st, 1));
        if (src == FK_NONE || dst == FK_NONE || src == dst)
            continue;
        if (g->n_edges == esize) {
            esize *= 2;
            if (!(g->edges = realloc(g->edges, esize * sizeof *g->edges)))
                abort();
        }
        g->edges[g->n_edges++] = (struct fk_edge){ src, dst, sqlite3_column_int64(st, 2) };
    }
    sqlite3_finalize(st);
    fk_walk(g->nodes, g->n, g->edges, g->n_edges, rules);
    return true;
}

/* Write a certificate's new depth; the journal says when it became linked
 * or unlinked. */
static void depth_write(struct fk_store *s, sqlite3_stmt *st, sqlite3_int64 id, int depth, int before, bool unset,
                        int64_t now)
{
    bool now_linked = depth >= 0, was_linked = before >= 0;
    if (depth == before && (now_linked || !unset))
        return; /* nothing to write */
    sqlite3_reset(st);
    sqlite3_bind_int(st, 1, depth);
    sqlite3_bind_int64(st, 2, now);
    sqlite3_bind_int64(st, 3, id);
    if (sqlite3_step(st) == SQLITE_ROW && now_linked != was_linked) {
        struct fk_fpr f = { 0 };
        f.len = (uint8_t)sqlite3_column_bytes(st, 0);
        memcpy(f.b, sqlite3_column_blob(st, 0), f.len);
        char d[32] = "";
        if (now_linked)
            snprintf(d, sizeof d, "depth %d", depth);
        sqlite3_reset(st); /* finish the statement before the next one */
        journal(s, now, now_linked ? "linked" : "unlinked", &f, d);
        if (now_linked)
            pending_add(s, id);
    }
}

#define DEPTH_UPDATE "UPDATE cert SET depth = ?1, unreachable_since = CASE WHEN ?1 >= 0 THEN NULL" \
                     " ELSE coalesce(unreachable_since, ?2) END WHERE id = ?3 RETURNING fpr"

static void reach_done(struct fk_store *s, int64_t now)
{
    exec(s, "DELETE FROM reach_dirty");
    exec(s, "DELETE FROM reach_gone");
    sqlite3_stmt *st = prep(s, "INSERT OR REPLACE INTO meta VALUES ('reach_at', ?)");
    if (st) {
        sqlite3_bind_int64(st, 1, now);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

/* Every depth, from the whole graph: when what governs the walk changed. */
static bool reach_full(struct fk_store *s, const struct fk_rules *rules, int64_t now)
{
    struct graph g;
    if (!graph_load(s, rules, now, &g)) {
        graph_free(&g);
        return false;
    }
    sqlite3_stmt *st = prep(s, DEPTH_UPDATE);
    for (size_t i = 0; st && i < g.n; i++)
        depth_write(s, st, g.ids[i], g.nodes[i].depth, g.before[i], g.unset[i], now);
    sqlite3_finalize(st);
    graph_free(&g);
    reach_done(s, now);
    return true;
}

long fk_store_reach_check(struct fk_store *s, const struct fk_rules *rules, int64_t now)
{
    struct graph g;
    if (!graph_load(s, rules, now, &g)) {
        graph_free(&g);
        return -1;
    }
    long wrong = 0;
    for (size_t i = 0; i < g.n; i++)
        if (g.nodes[i].depth != g.before[i])
            wrong++;
    graph_free(&g);
    return wrong;
}

/* ----- reachability, from what changed -----
 *
 * Breadth-first distances kept up to date under changes, as for a
 * shortest-path tree (Ramalingam and Reps): the certificates that changed
 * (reach_dirty), those certified by a certificate deleted (reach_gone) and
 * those whose expiry passed since the last time are the seeds. Then
 *  1. D: the seeds and, downstream, every certificate whose depth may have
 *     rested on one of them (an edge u -> v with depth(v) = depth(u) + 1);
 *     the others keep a depth that a path outside D still gives them;
 *  2. each certificate of D gets the best depth its certifiers outside D
 *     give it (0 for a root);
 *  3. depth by depth, from 0, each certificate passes its depth + 1 on to
 *     those it certifies when that is better -- inside D or out of it, as
 *     an addition may shorten paths anywhere downstream.
 * The work is that of the certificates concerned, not of the store. A
 * whole walk (fk_store_reach_check) must give the same depths. */

struct rnode {
    sqlite3_int64 id;
    int before, depth;
    bool exists, in_d, unset;
    struct fk_node n; /* state, expiry, accepted, root: as the walk sees them */
    uint8_t fpr[32];
    uint8_t fpr_len;
};

struct reach {
    struct fk_store *s;
    const struct fk_rules *rules;
    int64_t now;
    struct rnode *v;
    size_t n, size;
    size_t *slot; /* open addressing, by id: index + 1, 0 empty */
    size_t cap;
    sqlite3_stmt *node, *out, *in;
};

struct redge {
    sqlite3_int64 id;
    int64_t created;
};

static size_t rslot(const struct reach *r, sqlite3_int64 id)
{
    return (size_t)((uint64_t)id * 0x9E3779B97F4A7C15ull >> 7) & (r->cap - 1);
}

static void rgrow(struct reach *r)
{
    size_t cap = r->cap ? 2 * r->cap : 1024;
    size_t *slot = calloc(cap, sizeof *slot);
    if (!slot)
        abort();
    free(r->slot);
    r->slot = slot;
    r->cap = cap;
    for (size_t i = 0; i < r->n; i++) {
        size_t h = rslot(r, r->v[i].id);
        while (r->slot[h])
            h = (h + 1) & (r->cap - 1);
        r->slot[h] = i + 1;
    }
}

/* The certificate ID, read from the store the first time. */
static size_t rget(struct reach *r, sqlite3_int64 id)
{
    if (r->cap) {
        size_t h = rslot(r, id);
        while (r->slot[h]) {
            if (r->v[r->slot[h] - 1].id == id)
                return r->slot[h] - 1;
            h = (h + 1) & (r->cap - 1);
        }
    }
    if (2 * (r->n + 1) > r->cap)
        rgrow(r);
    if (r->n == r->size && !(r->v = realloc(r->v, (r->size = r->size ? 2 * r->size : 256) * sizeof *r->v)))
        abort();
    struct rnode *x = &r->v[r->n];
    memset(x, 0, sizeof *x);
    x->id = id;
    x->before = x->depth = -1;
    sqlite3_reset(r->node);
    sqlite3_bind_int64(r->node, 1, id);
    if (sqlite3_step(r->node) == SQLITE_ROW) {
        x->exists = true;
        x->fpr_len = (uint8_t)sqlite3_column_bytes(r->node, 0);
        memcpy(x->fpr, sqlite3_column_blob(r->node, 0), x->fpr_len);
        x->n.state = sqlite3_column_int(r->node, 1);
        x->n.expires = sqlite3_column_int64(r->node, 2);
        if (x->n.state == FSQ_LIVE && x->n.expires > 0 && x->n.expires <= r->now)
            x->n.state = FSQ_EXPIRED;
        x->n.accepted = sqlite3_column_int(r->node, 3) == FK_ACCEPTED;
        x->n.root = fk_is_root(r->rules, x->fpr, x->fpr_len);
        x->before = x->depth = sqlite3_column_int(r->node, 4);
        x->unset = sqlite3_column_int(r->node, 5);
    }
    size_t h = rslot(r, id);
    while (r->slot[h])
        h = (h + 1) & (r->cap - 1);
    r->slot[h] = r->n + 1;
    return r->n++;
}

static bool can_be_target(const struct rnode *x)
{
    return x->exists && x->n.accepted && (x->n.state == FSQ_LIVE || x->n.state == FSQ_EXPIRED);
}

static bool is_root(const struct rnode *x)
{
    return x->exists && x->n.root && x->n.accepted && x->n.state == FSQ_LIVE;
}

/* What X certifies (OUT) or who certifies X (IN), counted certifications. */
static size_t redges(struct reach *r, size_t x, bool out, struct redge **e, size_t *size)
{
    sqlite3_stmt *st = out ? r->out : r->in;
    const struct rnode *v = &r->v[x];
    size_t n = 0;
    if (!v->exists)
        return 0;
    sqlite3_reset(st);
    if (out) {
        sqlite3_bind_blob(st, 1, keyid_of(v->fpr, v->fpr_len), 8, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, v->fpr, v->fpr_len, SQLITE_TRANSIENT);
    } else {
        sqlite3_bind_int64(st, 1, v->id);
    }
    while (sqlite3_step(st) == SQLITE_ROW) {
        sqlite3_int64 id = sqlite3_column_int64(st, 0);
        if (id == v->id)
            continue;
        if (n == *size && !(*e = realloc(*e, (*size = *size ? 2 * *size : 64) * sizeof **e)))
            abort();
        (*e)[n++] = (struct redge){ id, sqlite3_column_int64(st, 1) };
    }
    return n;
}

struct queue {
    size_t *v;
    size_t n, size;
};

static void qpush(struct queue *q, size_t x)
{
    if (q->n == q->size && !(q->v = realloc(q->v, (q->size = q->size ? 2 * q->size : 256) * sizeof *q->v)))
        abort();
    q->v[q->n++] = x;
}

static bool reach_incremental(struct fk_store *s, const struct fk_rules *rules, int64_t now)
{
    struct reach r = { .s = s, .rules = rules, .now = now };
    r.node = prep(s, "SELECT fpr, state, expires, refusal, depth, unreachable_since IS NULL FROM cert WHERE id = ?");
    r.out = prep(s, "SELECT target, created FROM certification"
                    " WHERE issuer_keyid = ?1 AND keep = 1 AND (length(issuer) = 8 OR issuer = ?2)");
    r.in = prep(s, "SELECT k.cert, x.created FROM certification x"
                   " JOIN key k ON k.keyid = x.issuer_keyid AND k.is_primary = 1"
                   " WHERE x.target = ?1 AND x.keep = 1 AND (length(x.issuer) = 8 OR k.fpr = x.issuer)");
    if (!r.node || !r.out || !r.in) {
        sqlite3_finalize(r.node);
        sqlite3_finalize(r.out);
        sqlite3_finalize(r.in);
        return false;
    }
    struct queue d = { 0 };
    struct redge *e = NULL;
    size_t esize = 0;

    /* The seeds. */
    int64_t since = 0;
    sqlite3_stmt *st = prep(s, "SELECT value FROM meta WHERE key = 'reach_at'");
    if (st && sqlite3_step(st) == SQLITE_ROW)
        since = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    st = prep(s, "SELECT cert FROM reach_dirty"
                 " UNION SELECT target FROM certification WHERE keep = 1"
                 "   AND issuer_keyid IN (SELECT keyid FROM reach_gone)"
                 " UNION SELECT id FROM cert WHERE expires > ?1 AND expires <= ?2");
    sqlite3_bind_int64(st, 1, since);
    sqlite3_bind_int64(st, 2, now);
    while (st && sqlite3_step(st) == SQLITE_ROW) {
        size_t x = rget(&r, sqlite3_column_int64(st, 0));
        if (!r.v[x].in_d) {
            r.v[x].in_d = true;
            qpush(&d, x);
        }
    }
    sqlite3_finalize(st);

    /* 1. Downstream of the seeds, what may have rested on them. */
    for (size_t i = 0; i < d.n; i++) {
        size_t u = d.v[i];
        int du = r.v[u].before;
        if (du < 0)
            continue;
        size_t n = redges(&r, u, true, &e, &esize);
        for (size_t k = 0; k < n; k++) {
            size_t w = rget(&r, e[k].id);
            if (!r.v[w].in_d && r.v[w].before == du + 1) {
                r.v[w].in_d = true;
                qpush(&d, w);
            }
        }
    }

    /* 2. Each of D from its certifiers outside D. */
    unsigned max = rules->max_depth;
    struct queue *bucket = calloc(max + 1, sizeof *bucket);
    if (!bucket)
        abort();
    for (size_t i = 0; i < d.n; i++) {
        size_t v = d.v[i];
        int best = -1;
        if (is_root(&r.v[v])) {
            best = 0;
        } else if (can_be_target(&r.v[v])) {
            size_t n = redges(&r, v, false, &e, &esize);
            for (size_t k = 0; k < n; k++) {
                size_t u = rget(&r, e[k].id);
                const struct rnode *x = &r.v[u];
                v = d.v[i]; /* rget may move r.v */
                if (x->in_d || x->depth < 0 || (unsigned)x->depth >= max || !fk_carries(&x->n, e[k].created, rules))
                    continue;
                if (best < 0 || x->depth + 1 < best)
                    best = x->depth + 1;
            }
        }
        r.v[v].depth = best;
        if (best >= 0)
            qpush(&bucket[best], v);
    }

    /* 3. Depth by depth, what each passes on. */
    for (unsigned depth = 0; depth < max; depth++) {
        for (size_t i = 0; i < bucket[depth].n; i++) {
            size_t u = bucket[depth].v[i];
            if (r.v[u].depth != (int)depth)
                continue; /* bettered since */
            size_t n = redges(&r, u, true, &e, &esize);
            for (size_t k = 0; k < n; k++) {
                size_t w = rget(&r, e[k].id);
                if (!fk_carries(&r.v[u].n, e[k].created, rules) || !can_be_target(&r.v[w]) || is_root(&r.v[w]))
                    continue;
                if (r.v[w].depth < 0 || (int)depth + 1 < r.v[w].depth) {
                    r.v[w].depth = (int)depth + 1;
                    qpush(&bucket[depth + 1], w);
                }
            }
        }
    }

    st = prep(s, DEPTH_UPDATE);
    for (size_t i = 0; st && i < r.n; i++)
        if (r.v[i].exists)
            depth_write(s, st, r.v[i].id, r.v[i].depth, r.v[i].before, r.v[i].unset, now);
    sqlite3_finalize(st);

    for (unsigned k = 0; k <= max; k++)
        free(bucket[k].v);
    free(bucket);
    free(d.v);
    free(e);
    free(r.v);
    free(r.slot);
    sqlite3_finalize(r.node);
    sqlite3_finalize(r.out);
    sqlite3_finalize(r.in);
    reach_done(s, now);
    return true;
}

bool fk_store_reach(struct fk_store *s, const struct fk_rules *rules, int64_t now)
{
    char hash[65];
    reach_hash(rules, hash);
    sqlite3_stmt *st = prep(s, "SELECT value FROM meta WHERE key = 'reach'");
    bool same = st && sqlite3_step(st) == SQLITE_ROW && !strcmp((const char *)sqlite3_column_text(st, 0), hash);
    sqlite3_finalize(st);
    bool ok;
    if (same) {
        ok = reach_incremental(s, rules, now);
    } else {
        ok = reach_full(s, rules, now);
        st = prep(s, "INSERT OR REPLACE INTO meta VALUES ('reach', ?)");
        if (st) {
            sqlite3_bind_text(st, 1, hash, -1, SQLITE_STATIC);
            sqlite3_step(st);
            sqlite3_finalize(st);
        }
    }
    if (ok)
        collisions(s, now);
    return ok;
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
        journal(s, now, delivered ? "passed-on" : "dropped", NULL, detail);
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

bool fk_store_followed(struct fk_store *s, const char *source, char journal[33], int64_t *seq)
{
    sqlite3_stmt *st = prep(s, "SELECT journal, seq FROM peer WHERE host = ?");
    bool found = false;
    *journal = 0;
    *seq = 0;
    if (!st)
        return false;
    sqlite3_bind_text(st, 1, source, -1, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW) {
        snprintf(journal, 33, "%s", sqlite3_column_text(st, 0));
        *seq = sqlite3_column_int64(st, 1);
        found = true;
    }
    sqlite3_finalize(st);
    return found;
}

void fk_store_set_followed(struct fk_store *s, const char *source, const char *journal, int64_t seq,
                           int64_t now)
{
    sqlite3_stmt *st = prep(s, "INSERT OR REPLACE INTO peer (host, caught_up, journal, seq) VALUES (?, ?, ?, ?)");
    if (!st)
        return;
    sqlite3_bind_text(st, 1, source, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, now);
    sqlite3_bind_text(st, 3, journal, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 4, seq);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

/* ----- reading ----- */

static bool stats_read(struct fk_store *s, int64_t now, struct fk_stats *out);

bool fk_store_stats(struct fk_store *s, int64_t now, struct fk_stats *out)
{
    if (s->stats_valid && (!s->stats_stale || (s->stats.certificates > 50000 && now - s->stats_at < 60))) {
        *out = s->stats;
        return true;
    }
    if (!stats_read(s, now, out))
        return false;
    s->stats = *out;
    s->stats_at = now;
    s->stats_valid = true;
    s->stats_stale = false;
    return true;
}

static bool stats_read(struct fk_store *s, int64_t now, struct fk_stats *out)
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

static long log_rows(struct fk_store *s, sqlite3_stmt *st, fk_log_cb cb, void *ctx)
{
    long n = 0;
    while (st && sqlite3_step(st) == SQLITE_ROW) {
        struct fk_fpr f = { 0 };
        int len = sqlite3_column_bytes(st, 3);
        if (len == 20 || len == 32) {
            f.len = (uint8_t)len;
            memcpy(f.b, sqlite3_column_blob(st, 3), (size_t)len);
        }
        const unsigned char *status = sqlite3_column_text(st, 5);
        struct fk_log_entry e = {
            .seq = sqlite3_column_int64(st, 0),
            .time = sqlite3_column_int64(st, 1),
            .event = (const char *)sqlite3_column_text(st, 2),
            .fpr = f.len ? &f : NULL,
            .detail = (const char *)sqlite3_column_text(st, 4),
            .status = status && *status ? (char)*status : 0,
            .served = sqlite3_column_bytes(st, 6) == 32 ? sqlite3_column_blob(st, 6) : NULL,
            .extra = (const char *)sqlite3_column_text(st, 7),
            .level = sqlite3_column_int(st, 8),
        };
        cb(ctx, &e);
        n++;
    }
    sqlite3_finalize(st);
    (void)s;
    return n;
}

#define LOG_COLUMNS "SELECT seq, time, event, fpr, detail, status, served, extra, level FROM journal"

long fk_store_log(struct fk_store *s, int64_t from, int64_t to, int min_level, long limit, fk_log_cb cb,
                  void *ctx)
{
    sqlite3_stmt *st = prep(s, LOG_COLUMNS " WHERE time <= ?1 AND time >= ?2 AND level <= ?4"
                               " ORDER BY seq DESC LIMIT ?3");
    if (!st)
        return -1;
    sqlite3_bind_int64(st, 1, from);
    sqlite3_bind_int64(st, 2, to);
    sqlite3_bind_int64(st, 3, limit);
    sqlite3_bind_int(st, 4, min_level);
    return log_rows(s, st, cb, ctx);
}

long fk_store_log_after(struct fk_store *s, int64_t after, int min_level, long limit, fk_log_cb cb, void *ctx)
{
    sqlite3_stmt *st = prep(s, LOG_COLUMNS " WHERE seq > ?1 AND level <= ?3 ORDER BY seq LIMIT ?2");
    if (!st)
        return -1;
    sqlite3_bind_int64(st, 1, after);
    sqlite3_bind_int64(st, 2, limit);
    sqlite3_bind_int(st, 3, min_level);
    return log_rows(s, st, cb, ctx);
}

bool fk_store_journal_id(struct fk_store *s, char id[33], int64_t *first_seq, int64_t *last_seq)
{
    sqlite3_stmt *st = prep(s, "SELECT (SELECT value FROM meta WHERE key = 'journal'),"
                               " coalesce((SELECT min(seq) FROM journal), 0),"
                               " coalesce((SELECT seq FROM sqlite_sequence WHERE name = 'journal'), 0)");
    bool ok = st && sqlite3_step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 0) == 32;
    if (ok) {
        memcpy(id, sqlite3_column_text(st, 0), 32);
        id[32] = 0;
        *first_seq = sqlite3_column_int64(st, 1);
        *last_seq = sqlite3_column_int64(st, 2);
    }
    sqlite3_finalize(st);
    return ok;
}

/* ----- the fingerprint tree (SPEC § 6.2) ----- */

/* The fingerprints that begin with PREFIX (0 to 6 hex digits, even): from
 * LO, below HI unless the prefix is all F (no HI then). */
static bool prefix_range(const char *prefix, uint8_t lo[3], int *lolen, uint8_t hi[3], bool *has_hi)
{
    size_t n = strlen(prefix);
    if (n % 2 || n > 6)
        return false;
    for (size_t i = 0; i < n / 2; i++) {
        unsigned v;
        if (!isxdigit((unsigned char)prefix[2 * i]) || !isxdigit((unsigned char)prefix[2 * i + 1])
            || sscanf(prefix + 2 * i, "%2x", &v) != 1)
            return false;
        lo[i] = hi[i] = (uint8_t)v;
    }
    *lolen = (int)(n / 2);
    *has_hi = false;
    for (int i = *lolen - 1; i >= 0; i--)
        if (hi[i] != 0xFF) {
            hi[i]++;
            *has_hi = true;
            for (int k = i + 1; k < *lolen; k++)
                hi[k] = 0;
            break;
        }
    return true;
}


/* The certificates below PREFIX, in fingerprint order, with their served
 * copy's SHA-256: ST, prepared by entries_stmt(), bound to PREFIX. */
static sqlite3_stmt *entries_stmt(struct fk_store *s)
{
    return prep(s, "SELECT fpr, served FROM cert WHERE fpr >= ?1 AND fpr < ?2"
                   " AND length(served) = 32 ORDER BY fpr");
}

static bool entries_bind(sqlite3_stmt *st, const char *prefix)
{
    uint8_t lo[3], hi[3];
    int lolen;
    bool has_hi;
    if (!st || !prefix_range(prefix, lo, &lolen, hi, &has_hi))
        return false;
    /* No upper bound (all F): 33 bytes FF, above any fingerprint. A bound
     * that may be NULL would cost the index: a scan of every certificate
     * for each leaf. */
    static const uint8_t above[33] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                       0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                       0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    sqlite3_reset(st);
    sqlite3_bind_blob(st, 1, lo, lolen, SQLITE_TRANSIENT);
    if (has_hi)
        sqlite3_bind_blob(st, 2, hi, lolen, SQLITE_TRANSIENT);
    else
        sqlite3_bind_blob(st, 2, above, sizeof above, SQLITE_STATIC);
    return true;
}

/* What a recomputation of the tree uses, prepared once. */
struct tree_stmts {
    sqlite3_stmt *entries, *children, *put, *del;
    EVP_MD_CTX *md;
};

static void tree_put(struct tree_stmts *t, const char *prefix, long long count, const uint8_t h[32])
{
    sqlite3_stmt *st = count ? t->put : t->del;
    sqlite3_reset(st);
    sqlite3_bind_text(st, 1, prefix, -1, SQLITE_TRANSIENT);
    if (count) {
        sqlite3_bind_int64(st, 2, count);
        sqlite3_bind_blob(st, 3, h, 32, SQLITE_TRANSIENT);
    }
    sqlite3_step(st);
}

/* A leaf: SHA-256 of "<FINGERPRINT> <sha256>\n" for each certificate,
 * in fingerprint order (fingerprint in upper case, sha256 in lower). */
static void tree_leaf(struct tree_stmts *t, const char *prefix)
{
    if (!entries_bind(t->entries, prefix))
        return;
    EVP_DigestInit_ex(t->md, EVP_sha256(), NULL);
    long long count = 0;
    while (sqlite3_step(t->entries) == SQLITE_ROW) {
        char line[64 + 1 + 64 + 2];
        int fl = sqlite3_column_bytes(t->entries, 0);
        if (fl > 32)
            continue;
        hex_to(line, sqlite3_column_blob(t->entries, 0), (size_t)fl, UPPER);
        line[2 * fl] = ' ';
        hex_to(line + 2 * fl + 1, sqlite3_column_blob(t->entries, 1), 32, LOWER);
        strcat(line, "\n");
        EVP_DigestUpdate(t->md, line, strlen(line));
        count++;
    }
    uint8_t h[32];
    unsigned n = 32;
    EVP_DigestFinal_ex(t->md, h, &n);
    tree_put(t, prefix, count, h);
}

/* A node above: SHA-256 of "<PREFIX> <count> <sha256>\n" for each child
 * not empty, in prefix order; its count is theirs. */
static void tree_inner(struct tree_stmts *t, const char *prefix)
{
    sqlite3_stmt *st = t->children;
    sqlite3_reset(st);
    sqlite3_bind_text(st, 1, prefix, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(st, 2, (int)strlen(prefix) + 2);
    EVP_DigestInit_ex(t->md, EVP_sha256(), NULL);
    long long count = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        char line[8 + 24 + 64 + 3], hash[65];
        hex_to(hash, sqlite3_column_blob(st, 2), 32, LOWER);
        snprintf(line, sizeof line, "%s %lld %s\n", sqlite3_column_text(st, 0), sqlite3_column_int64(st, 1), hash);
        EVP_DigestUpdate(t->md, line, strlen(line));
        count += sqlite3_column_int64(st, 1);
    }
    uint8_t h[32];
    unsigned n = 32;
    EVP_DigestFinal_ex(t->md, h, &n);
    tree_put(t, prefix, count, h);
}

#define CHILDREN_SQL "SELECT prefix, count, hash FROM tree WHERE length(prefix) = ?2" \
                     " AND prefix >= ?1 AND prefix < ?1 || 'G' ORDER BY prefix"

static int by_prefix(const void *a, const void *b)
{
    return strcmp(a, b);
}

/* The leaves the triggers marked, then their ancestors, level by level.
 * At the end of every write, and before every reading (nothing to do,
 * then, but to see there is nothing). */
static void tree_refresh(struct fk_store *s)
{
    sqlite3_stmt *st = prep(s, "SELECT prefix FROM tree_dirty WHERE length(prefix) = 6");
    char (*p)[7] = NULL;
    size_t n = 0, size = 0;
    while (st && sqlite3_step(st) == SQLITE_ROW) {
        if (n == size && !(p = realloc(p, (size = size ? 2 * size : 64) * sizeof *p)))
            abort();
        snprintf(p[n++], 7, "%s", sqlite3_column_text(st, 0));
    }
    sqlite3_finalize(st);
    if (!n) {
        free(p);
        return;
    }
    struct tree_stmts t = {
        entries_stmt(s),
        prep(s, CHILDREN_SQL),
        prep(s, "INSERT OR REPLACE INTO tree VALUES (?, ?, ?)"),
        prep(s, "DELETE FROM tree WHERE prefix = ?"),
        EVP_MD_CTX_new(),
    };
    if (!t.entries || !t.children || !t.put || !t.del || !t.md)
        abort();
    exec(s, "SAVEPOINT tree");
    for (size_t i = 0; i < n; i++)
        tree_leaf(&t, p[i]);
    for (int level = 4; level >= 0; level -= 2) {
        for (size_t i = 0; i < n; i++)
            p[i][level] = 0;
        qsort(p, n, sizeof *p, by_prefix);
        size_t u = 0;
        for (size_t i = 0; i < n; i++)
            if (!u || strcmp(p[u - 1], p[i]))
                memcpy(p[u++], p[i], sizeof *p);
        n = u;
        for (size_t i = 0; i < n; i++)
            tree_inner(&t, p[i]);
    }
    exec(s, "DELETE FROM tree_dirty");
    exec(s, "RELEASE tree");
    sqlite3_finalize(t.entries);
    sqlite3_finalize(t.children);
    sqlite3_finalize(t.put);
    sqlite3_finalize(t.del);
    EVP_MD_CTX_free(t.md);
    free(p);
}

bool fk_store_tree_node(struct fk_store *s, const char *prefix, long long *count, uint8_t hash[32])
{
    tree_refresh(s);
    *count = 0;
    sha256((const uint8_t *)"", 0, hash); /* empty */
    sqlite3_stmt *st = prep(s, "SELECT count, hash FROM tree WHERE prefix = ?");
    if (!st)
        return false;
    sqlite3_bind_text(st, 1, prefix, -1, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 1) == 32) {
        *count = sqlite3_column_int64(st, 0);
        memcpy(hash, sqlite3_column_blob(st, 1), 32);
    }
    sqlite3_finalize(st);
    return true;
}

long fk_store_tree_children(struct fk_store *s, const char *prefix, fk_tree_cb cb, void *ctx)
{
    tree_refresh(s);
    sqlite3_stmt *st = prep(s, CHILDREN_SQL);
    if (!st)
        return -1;
    sqlite3_bind_text(st, 1, prefix, -1, SQLITE_STATIC);
    sqlite3_bind_int(st, 2, (int)strlen(prefix) + 2);
    long n = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        cb(ctx, (const char *)sqlite3_column_text(st, 0), sqlite3_column_int64(st, 1), sqlite3_column_blob(st, 2));
        n++;
    }
    sqlite3_finalize(st);
    return n;
}

long fk_store_tree_entries(struct fk_store *s, const char *prefix, fk_entry_cb cb, void *ctx)
{
    sqlite3_stmt *st = entries_stmt(s);
    if (!entries_bind(st, prefix)) {
        sqlite3_finalize(st);
        return -1;
    }
    long n = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        struct fk_fpr f = { 0 };
        f.len = (uint8_t)sqlite3_column_bytes(st, 0);
        if (f.len != 20 && f.len != 32)
            continue;
        memcpy(f.b, sqlite3_column_blob(st, 0), f.len);
        cb(ctx, &f, sqlite3_column_blob(st, 1));
        n++;
    }
    sqlite3_finalize(st);
    return n;
}

long fk_store_tree_statuses(struct fk_store *s, const char *prefix, int64_t now, fk_status_entry_cb cb, void *ctx)
{
    sqlite3_stmt *st = prep(s, "SELECT fpr, served, state, refusal, expires, depth FROM cert"
                               " WHERE fpr >= ?1 AND fpr < ?2 AND length(served) = 32 ORDER BY fpr");
    if (!entries_bind(st, prefix)) {
        sqlite3_finalize(st);
        return -1;
    }
    long n = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        struct fk_fpr f = { 0 };
        f.len = (uint8_t)sqlite3_column_bytes(st, 0);
        if (f.len != 20 && f.len != 32)
            continue;
        memcpy(f.b, sqlite3_column_blob(st, 0), f.len);
        cb(ctx, &f, sqlite3_column_blob(st, 1),
           letter(sqlite3_column_int(st, 2), sqlite3_column_int(st, 3), sqlite3_column_int64(st, 4),
                  sqlite3_column_int(st, 5), now));
        n++;
    }
    sqlite3_finalize(st);
    return n;
}

void fk_store_set_merge(struct fk_store *s, bool merge)
{
    s->merge = merge;
}

void fk_store_set_journal(struct fk_store *s, fk_journal_cb cb, void *ctx)
{
    s->jcb = cb;
    s->jctx = ctx;
}

void fk_store_set_log_level(struct fk_store *s, int level)
{
    s->log_level = level;
}

bool fk_store_forget(struct fk_store *s, const struct fk_rules *rules, const struct fk_fpr *fpr, int64_t now,
                     const char *code)
{
    s->now = now;
    if (!begin(s))
        return false;
    sqlite3_stmt *st = prep(s, "DELETE FROM cert WHERE fpr = ?");
    bool ok = st != NULL;
    if (st) {
        sqlite3_bind_blob(st, 1, fpr->b, fpr->len, SQLITE_STATIC);
        ok = sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(s->db) > 0;
        sqlite3_finalize(st);
    }
    if (ok) {
        fk_backend_del(s->be, fpr);
        char extra[64];
        reason(extra, sizeof extra, code);
        journal_x(s, now, "deleted", fpr, code, extra);
        ok = fk_store_reach(s, rules, now);
    }
    return end(s, ok) && ok;
}

bool fk_store_signer(struct fk_store *s, const uint8_t *issuer, size_t len, char *name, size_t namelen)
{
    if (len != 8 && len != 20 && len != 32)
        return false;
    sqlite3_stmt *st = prep(s, "SELECT i.value FROM key k LEFT JOIN ident i ON i.cert = k.cert AND i.kind IN (?2, ?3, ?4)"
                               " WHERE k.keyid = ?1"
                               " ORDER BY CASE i.kind WHEN ?2 THEN 0 WHEN ?3 THEN 1 WHEN ?4 THEN 2 ELSE 3 END LIMIT 1");
    if (!st)
        return false;
    sqlite3_bind_blob(st, 1, len == 8 ? issuer : keyid_of(issuer, len), 8, SQLITE_STATIC);
    sqlite3_bind_int(st, 2, FK_IDENT_FN);
    sqlite3_bind_int(st, 3, FK_IDENT_EMAIL);
    sqlite3_bind_int(st, 4, FK_IDENT_EID);
    bool found = sqlite3_step(st) == SQLITE_ROW;
    if (found)
        snprintf(name, namelen, "%s", sqlite3_column_text(st, 0) ? (const char *)sqlite3_column_text(st, 0) : "");
    sqlite3_finalize(st);
    return found;
}

bool fk_store_served(struct fk_store *s, const struct fk_fpr *fpr, uint8_t out[32])
{
    sqlite3_stmt *st = prep(s, "SELECT served FROM cert WHERE fpr = ?");
    bool ok = false;
    if (!st)
        return false;
    sqlite3_bind_blob(st, 1, fpr->b, fpr->len, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 0) == 32) {
        memcpy(out, sqlite3_column_blob(st, 0), 32);
        ok = true;
    }
    sqlite3_finalize(st);
    return ok;
}

/* CLUERB less C (SPEC § 2): the first that applies of Broken, Revoked, Expired,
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

int64_t fk_store_updated(struct fk_store *s, const uint8_t *fpr, size_t len)
{
    sqlite3_stmt *st = prep(s, "SELECT updated FROM cert WHERE fpr = ?");
    int64_t t = 0;
    if (!st)
        return 0;
    sqlite3_bind_blob(st, 1, fpr, (int)len, SQLITE_STATIC);
    if (sqlite3_step(st) == SQLITE_ROW)
        t = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return t;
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
    if (kind == FK_IDENT_EMAIL)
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

static bool add_fpr(struct fk_fpr *out, size_t *n, size_t max, const void *b, size_t len, bool *over)
{
    if (len != 20 && len != 32)
        return true;
    for (size_t i = 0; i < *n; i++)
        if (out[i].len == len && !memcmp(out[i].b, b, len))
            return true;
    if (*n == max) {
        *over = true;
        return false;
    }
    out[*n].len = (uint8_t)len;
    memcpy(out[*n].b, b, len);
    (*n)++;
    return true;
}

size_t fk_store_find_text(struct fk_store *s, const char *text, struct fk_fpr *out, size_t max, bool *over)
{
    *over = false;
    size_t n = 0;
    if (strchr(text, '@') && (n = fk_store_search(s, FK_IDENT_EMAIL, text, out, max)))
        return n;
    n = fk_store_search(s, FK_IDENT_UID, text, out, max);
    if (strlen(text) < FK_EID_PART_MIN)
        return n;
    /* The part of an eid, as an FTS5 phrase: its quotes doubled. */
    char phrase[2 * 1024 + 3], *w = phrase;
    *w++ = '"';
    for (const char *p = text; *p && w < phrase + sizeof phrase - 3; p++) {
        if (*p == '"')
            *w++ = '"';
        *w++ = *p;
    }
    *w++ = '"';
    *w = 0;
    sqlite3_stmt *st = prep(s, "SELECT DISTINCT c.fpr FROM eid_part e JOIN ident i ON i.rowid = e.rowid"
                               " JOIN cert c ON c.id = i.cert WHERE eid_part MATCH ? LIMIT ?");
    if (!st)
        return n;
    sqlite3_bind_text(st, 1, phrase, -1, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)max + 1);
    while (sqlite3_step(st) == SQLITE_ROW
           && add_fpr(out, &n, max, sqlite3_column_blob(st, 0), (size_t)sqlite3_column_bytes(st, 0), over))
        ;
    sqlite3_finalize(st);
    return n;
}

/* HEX (an even number of hexadecimal digits, at most 64) into ID; its
 * length in bytes, 0 when it is not that. */
static size_t hex_bytes(const char *hex, uint8_t id[32])
{
    size_t len = strlen(hex);
    if (!len || len % 2 || len > 64)
        return 0;
    for (size_t i = 0; i < len; i += 2) {
        if (!isxdigit((unsigned char)hex[i]) || !isxdigit((unsigned char)hex[i + 1]))
            return 0;
        char b[3] = { hex[i], hex[i + 1], 0 };
        id[i / 2] = (uint8_t)strtoul(b, NULL, 16);
    }
    return len / 2;
}

int fk_store_resolve(struct fk_store *s, const char *search, struct fk_fpr *out, size_t max, size_t *n,
                     const char **why)
{
    *n = 0;
    if (!strncmp(search, "0x", 2) || !strncmp(search, "0X", 2)) {
        uint8_t id[32];
        size_t len = hex_bytes(search + 2, id);
        if (len == 4) {
            *why = "short key IDs are refused: give a fingerprint";
            return 400;
        }
        if (len != 8 && len != 20 && len != 32) {
            *why = "0x must be followed by a fingerprint or a long key ID";
            return 400;
        }
        *n = fk_store_find_id(s, id, len, out, max);
        return 0;
    }
    bool over = false;
    *n = fk_store_find_text(s, search, out, max, &over);
    if (over) {
        *why = "too many certificates match: search for more of it";
        return 413;
    }
    return 0;
}

size_t fk_store_find_any(struct fk_store *s, const char *search, struct fk_fpr *out, size_t max, bool *over)
{
    *over = false;
    size_t n = 0;
    uint8_t id[32];
    size_t len = hex_bytes(!strncmp(search, "0x", 2) || !strncmp(search, "0X", 2) ? search + 2 : search, id);
    if (len == 8 || len == 20 || len == 32) {
        n = fk_store_find_id(s, id, len, out, max);
    } else if (len == 4) {
        /* A short key ID: the last 4 bytes of a long one. */
        sqlite3_stmt *st = prep(s, "SELECT DISTINCT c.fpr FROM key k JOIN cert c ON c.id = k.cert"
                                   " WHERE substr(k.keyid, 5, 4) = ? LIMIT ?");
        if (st) {
            sqlite3_bind_blob(st, 1, id, 4, SQLITE_STATIC);
            sqlite3_bind_int64(st, 2, (sqlite3_int64)max + 1);
            while (sqlite3_step(st) == SQLITE_ROW
                   && add_fpr(out, &n, max, sqlite3_column_blob(st, 0), (size_t)sqlite3_column_bytes(st, 0), over))
                ;
            sqlite3_finalize(st);
        }
    }
    struct fk_fpr text[100];
    bool more = false;
    size_t k = fk_store_find_text(s, search, text, sizeof text / sizeof *text, &more);
    *over |= more;
    for (size_t i = 0; i < k && add_fpr(out, &n, max, text[i].b, text[i].len, over); i++)
        ;
    return n;
}

