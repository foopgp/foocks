/* hkp.h - the HTTP interface of foocksd, without the network (SPEC.md § 6).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * A request in, a response out: foocksd.c does the network and the rate
 * limits, this file the meaning, so that it can be tested alone.
 *
 *   GET  /pks/lookup  op=get (multi-search: up to 100 search=), op=index,
 *                     op=vindex, op=stats; options=mr; draft-ietf-openpgp-hkp-01 § 6.1
 *   POST /pks/add     keytext=...; § 6.2
 *   GET  /pks/conf    keys=a,b      (SPEC § 6.1)
 *   GET  /pks/stats   keys=a,b
 *   GET  /pks/log     from=, to=, limit=
 */
#ifndef FOOCKS_HKP_H
#define FOOCKS_HKP_H

#include "conf.h"
#include "store.h"

#define FK_MULTI_SEARCH 100 /* searches in one op=get */
#define FK_LOG_LIMIT 500    /* entries in one /pks/log */
#define FK_TREE_PAGE 1000   /* certificates listed whole by a node of /pks/fingerprints */
#define FK_CERTS_PAGE 5000  /* certificates /pks/certs gives in one answer */

struct fk_server {
    struct fk_store *store;
    const struct fk_conf *conf;
    const struct fk_rules *rules;
    const fsq_policy *policy;
    const char *index_template; /* key_index.html, or NULL: plain text */
};

struct fk_arg {
    const char *key, *value; /* decoded */
};

struct fk_request {
    const char *method; /* "GET", "POST", ... */
    const char *path;
    const struct fk_arg *args; /* the query string, in order */
    size_t n_args;
    const char *body; /* POST: the form, as received */
    size_t body_len;
};

struct fk_response {
    int status;
    const char *content_type;
    char *body; /* malloc'd */
    size_t len;
    bool multi_search; /* add "X-HKP-Multi-Search: 100" (every op=get) */
    int64_t last_modified; /* op=get: when the newest certificate served last changed, 0: none */
    long changed;      /* POST /pks/add: certificates new or updated */
};

void fk_hkp_handle(struct fk_server *srv, const struct fk_request *rq, int64_t now, struct fk_response *rs);

/* § 9.2: queue RQ (a POST /pks/add that changed the store) for the peers
 * not in its peers= argument. */
void fk_hkp_pass_on(struct fk_server *srv, const struct fk_request *rq, int64_t now);
void fk_response_free(struct fk_response *rs);

#endif /* FOOCKS_HKP_H */
