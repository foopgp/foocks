/* conf.h - the configuration: a directory of flat files (SPEC.md § 11.1).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef FOOCKS_CONF_H
#define FOOCKS_CONF_H

#include "foocks.h"

#include <stdio.h>
#include <sys/socket.h>

#define FK_CONF_DIR "/etc/foocks/conf.d"
#define FK_SYNC_CONF_DIR "/etc/foocks-sync/conf.d"
#define FK_SYNC_STORE "sqlite:/var/lib/foocks-sync/foocks.db" /* a user's: ~/.local/share/foocks-sync */

/* Who reads the configuration: what it may set (a directive of the other
 * program stops it, naming the file and the line), what its reference
 * and its printing show. FK_PROGRAM_FOOCKS until told. */
enum { FK_PROGRAM_FOOCKS, FK_PROGRAM_SYNC };
void fk_conf_program(int program);

struct fk_strlist {
    char **v;
    size_t n;
};

struct fk_fprlist {
    struct fk_fpr *v;
    size_t n;
};

/* Every directive, by its name. Durations in seconds. */
struct fk_conf {
    /* the server */
    char *name;
    struct fk_strlist listen;
    char *store;
    char *templates;
    char *html;
    char *server; /* foocks-sync */
    char *mode;   /* foocks-sync: merge or mirror */
    /* what is kept (§ 3, § 5) */
    struct fk_fprlist root;
    bool pgpid_only;
    bool accept_sha1;
    bool expired_certifiers_count;
    int64_t assumed_validity;
    unsigned max_depth;
    unsigned max_certs_per_uid;
    unsigned max_uids_per_cert;
    unsigned max_attributes_per_cert;
    unsigned max_packet_size;
    unsigned max_attribute_size;
    unsigned max_submission;
    int64_t unlinked_retention;
    int64_t revoked_retention;
    int64_t expired_retention;
    int64_t broken_retention;
    struct fk_strlist blocklist;
    /* propagation (§ 9) */
    struct fk_strlist peer;
    int64_t peer_retry;
    /* request rate (§ 12.2) */
    unsigned rate_post;
    unsigned rate_get;
    int64_t rate_window;
    struct fk_strlist trusted_proxy;
    /* journal and mail (§ 8, § 10) */
    int64_t log_retention;
    int log_level;
    struct fk_fprlist admin;
    char *mail_from;
    char *mail_sign_key;
    char *mta;
    int64_t report_period;
    int64_t clean_period;
};

/* The defaults of every directive. */
void fk_conf_init(struct fk_conf *c);
void fk_conf_free(struct fk_conf *c);

/* Set directive KEY from the text VALUE, as a line of a file would:
 * "KEY = VALUE" replaces (an empty VALUE empties a list), "KEY += VALUE"
 * (APPEND) adds to a list. On error, false and a message in ERR. */
bool fk_conf_set(struct fk_conf *c, const char *key, const char *value, bool append,
                 char *err, size_t errlen);

/* Read every *.conf file of DIR, in the byte order of their names. A
 * directory that does not exist is no error: the defaults stand. On error,
 * false and a message naming the file and line in ERR. */
bool fk_conf_load_dir(struct fk_conf *c, const char *dir, char *err, size_t errlen);

/* The reference: every directive, its default and what it does, as a
 * commented file. */
void fk_conf_reference(FILE *out);

/* Is NAME a directive? */
bool fk_conf_known(const char *name);

/* The configuration in the syntax of the files, every directive or the
 * N_KEYS named in KEYS. */
void fk_conf_print(const struct fk_conf *c, const char *const *keys, size_t n_keys, FILE *out);

/* The configuration as JSON (/pks/conf), without what is secret or local;
 * every directive or the N_KEYS named in KEYS. DESCRIBE adds the
 * description of each. */
void fk_conf_json(const struct fk_conf *c, const char *const *keys, size_t n_keys, bool describe,
                  FILE *out);

/* The fingerprints of every blocklist file (§ 3.4), lines that are not
 * fingerprints (comments, Evil32's notes) skipped. Free OUT->v. */
bool fk_conf_blocklist(const struct fk_conf *c, struct fk_fprlist *out, char *err, size_t errlen);

/* A peer's URL (hkp://HOST[:PORT], hkps://HOST[:PORT]): HOST, in lower
 * case, is who the peer is (SPEC § 9.2); BASE is where to reach it,
 * http://HOST:11371 or https://HOST:443 by default. */
bool fk_peer_parse(const char *url, char *host, size_t hostlen, char *base, size_t baselen);

/* The rules of § 3 and § 5 as the configuration sets them. The lists point
 * into C; the block list is left to the caller (files to read). */
void fk_conf_rules(const struct fk_conf *c, struct fk_rules *r);

/* A listen value -- ADDRESS:PORT, [IPv6]:PORT, *:PORT -- into SS (when
 * not NULL): "*" is "::", every address, IPv4 included where the socket
 * takes both. */
bool fk_listen_parse(const char *v, struct sockaddr_storage *ss, socklen_t *len);

#endif /* FOOCKS_CONF_H */
