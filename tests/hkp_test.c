/* hkp_test KEYRING_DIR - the HTTP interface without the network: the test
 * keyring submitted by POST /pks/add, then lookups (get, multi-search,
 * index, text searches), /pks/stats, /pks/conf, /pks/log, and the errors.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "hkp.h"
#include "template.h"
#include "testlib.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int bad, checked;

#define CHECK(cond, what)                                   \
    do {                                                    \
        checked++;                                          \
        if (!(cond)) {                                      \
            bad++;                                          \
            printf("FAIL line %d: %s\n", __LINE__, what);   \
        }                                                   \
    } while (0)

static struct fk_server srv;
static int64_t now;

/* GET PATH?QUERY, the query given as key, value pairs. */
static struct fk_response get(const char *path, const struct fk_arg *args, size_t n)
{
    struct fk_request rq = { "GET", path, args, n, NULL, 0 };
    struct fk_response rs;
    fk_hkp_handle(&srv, &rq, now, &rs);
    return rs;
}

static bool has(const struct fk_response *rs, const char *s)
{
    size_t n = strlen(s);
    for (size_t i = 0; rs->body && i + n <= rs->len; i++)
        if (!memcmp(rs->body + i, s, n))
            return true;
    return false;
}

static void hex(const struct fk_fpr *f, char *out)
{
    out[0] = '0', out[1] = 'x';
    for (size_t i = 0; i < f->len; i++)
        sprintf(out + 2 + 2 * i, "%02X", f->b[i]);
}

static size_t count_certs(const struct fk_response *rs)
{
    struct fk_ring ring = { 0 };
    long n = fk_ring_add(&ring, (const uint8_t *)rs->body, rs->len);
    fk_ring_free(&ring);
    return n < 0 ? 0 : (size_t)n;
}

int main(int argc, char **argv)
{
    if (argc != 2 && argc != 3)
        return 2;
    struct tl_expect ex[TL_MAX];
    size_t nex = tl_read_expected(argv[1], ex, TL_MAX);
    struct fk_fpr roots[2], blocked[16];
    size_t len;
    uint8_t *keyring = tl_slurp(argv[1], "keyring.pgp", &len);

    char path[] = "/tmp/foocks-hkp-test.XXXXXX", location[64], err[512];
    int fd = mkstemp(path);
    close(fd);
    snprintf(location, sizeof location, "sqlite:%s", path);
    struct fk_conf conf;
    fk_conf_init(&conf);
    struct fk_rules rules;
    fk_rules_default(&rules);
    rules.roots = roots;
    rules.n_roots = tl_roots(ex, nex, roots, 2);
    rules.blocked = blocked;
    rules.n_blocked = tl_read_blocklist(argv[1], blocked, 16);
    fsq_policy *policy = fsq_policy_new(0);
    srv = (struct fk_server){ fk_store_open(location, err, sizeof err), &conf, &rules, policy, NULL };
    now = time(NULL);
    const struct tl_expect *r1 = NULL, *r2 = NULL, *ta = NULL, *tz = NULL;
    for (size_t i = 0; i < nex; i++) {
        if (!strcmp(ex[i].label, "A"))
            ta = &ex[i];
        if (!strcmp(ex[i].label, "Z"))
            tz = &ex[i];
        if (!strcmp(ex[i].label, "R1"))
            r1 = &ex[i];
        if (!strcmp(ex[i].label, "R2"))
            r2 = &ex[i];
    }

    /* POST /pks/add, the keyring armored then form-encoded. */
    uint8_t *armored;
    size_t alen;
    fsq_armor(keyring, len, &armored, &alen);
    char *form = malloc(8 + 3 * alen + 1), *p = form;
    p += sprintf(p, "keytext=");
    for (size_t i = 0; i < alen; i++) {
        unsigned char c = armored[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')
            *p++ = (char)c;
        else if (c == ' ')
            *p++ = '+';
        else
            p += sprintf(p, "%%%02X", c);
    }
    *p = 0;
    struct fk_request add = { "POST", "/pks/add", NULL, 0, form, strlen(form) };
    struct fk_response rs;
    fk_hkp_handle(&srv, &add, now, &rs);
    long accepted = 0;
    for (size_t i = 0; i < nex; i++)
        accepted += !ex[i].late && strcmp(ex[i].answer[0], "refused");
    CHECK(rs.status == 200 && rs.changed == accepted, "POST /pks/add: all new");
    CHECK(has(&rs, " refused: block list"), "POST /pks/add: says why BLOCK is refused");
    fk_response_free(&rs);
    fk_hkp_handle(&srv, &add, now, &rs);
    CHECK(rs.status == 200 && rs.changed == 0 && has(&rs, " unchanged"), "POST /pks/add again: unchanged");
    fk_response_free(&rs);

    char h1[70], h2[70];
    hex(&r1->fpr, h1);
    hex(&r2->fpr, h2);

    /* Last-Modified: when the copy served changed, not when it came again. */
    {
        struct fk_response later = { 0 };
        fk_hkp_handle(&srv, &add, now + 100, &later);
        fk_response_free(&later);
        struct fk_arg lm[] = { { "op", "get" }, { "search", h1 } };
        later = get("/pks/lookup", lm, 2);
        CHECK(later.last_modified == now, "op=get: Last-Modified is when it changed, not when it came again unchanged");
        fk_response_free(&later);
    }
    fsq_bytes_free(armored, alen);
    free(form);

    /* op=get by fingerprint, by long key ID; the multi-search header. */
    struct fk_arg a1[] = { { "op", "get" }, { "search", h1 } };
    rs = get("/pks/lookup", a1, 2);
    CHECK(rs.status == 200 && !strcmp(rs.content_type, "application/pgp-keys") && rs.multi_search
              && has(&rs, "-----BEGIN PGP PUBLIC KEY BLOCK-----") && count_certs(&rs) == 1,
          "op=get by fingerprint");
    fk_response_free(&rs);
    char kid[19] = "0x";
    memcpy(kid + 2, h1 + 2 + 24, 16);
    kid[18] = 0;
    struct fk_arg a2[] = { { "op", "get" }, { "search", kid } };
    rs = get("/pks/lookup", a2, 2);
    CHECK(rs.status == 200 && count_certs(&rs) == 1, "op=get by long key ID");
    fk_response_free(&rs);

    /* Multi-search: two fingerprints and a key ID (R1 again), one block;
     * a text search among several refused. */
    struct fk_arg a3[] = { { "op", "get" }, { "search", h1 }, { "search", h2 }, { "search", kid } };
    rs = get("/pks/lookup", a3, 4);
    CHECK(rs.status == 200 && count_certs(&rs) == 2, "multi-search: 3 searches, 2 certificates, one block");
    fk_response_free(&rs);
    struct fk_arg a3t[] = { { "op", "get" }, { "search", h1 }, { "search", "R1@example.org" } };
    rs = get("/pks/lookup", a3t, 3);
    CHECK(rs.status == 400 && rs.multi_search, "multi-search: a text search among several, 400");
    fk_response_free(&rs);

    /* Text searches (SPEC § 6): an address in any case; a whole uid and a
     * part of an eid, case-sensitive, the part from 4 characters on; no
     * name but as a whole FN: uid; nothing; 0x8 refused. */
    static const struct { const char *search; int status; size_t certs; const char *what; } texts[] = {
        { "R1@EXAMPLE.ORG", 200, 1, "an address, any case" },
        { "Test R1 <r1@example.org>", 200, 1, "a whole uid" },
        { "test r1 <r1@example.org>", 404, 0, "a whole uid, another case: nothing" },
        { "u4TESTR2", 200, 1, "a whole eid" },
        { "TESTR2", 200, 1, "a part of an eid" },
        { "testr2", 404, 0, "a part of an eid, another case: nothing" },
        { "u4T", 404, 0, "a part of an eid under 4 characters: nothing" },
        { "FN:Test A", 200, 1, "a name, as its whole FN: uid" },
        { "Test A", 404, 0, "a name alone: nothing" },
    };
    for (size_t t = 0; t < sizeof texts / sizeof *texts; t++) {
        struct fk_arg at[] = { { "op", "get" }, { "search", texts[t].search } };
        rs = get("/pks/lookup", at, 2);
        CHECK(rs.status == texts[t].status && (rs.status != 200 || count_certs(&rs) == texts[t].certs),
              texts[t].what);
        fk_response_free(&rs);
    }
    struct fk_arg a6[] = { { "op", "get" }, { "search", "nobody@example.org" } };
    rs = get("/pks/lookup", a6, 2);
    CHECK(rs.status == 404 && rs.multi_search, "nothing found: 404");
    fk_response_free(&rs);
    struct fk_arg a7[] = { { "op", "get" }, { "search", "0x12345678" } };
    rs = get("/pks/lookup", a7, 2);
    CHECK(rs.status == 400 && has(&rs, "short key IDs"), "short key ID: 400");
    fk_response_free(&rs);
    struct fk_arg many[FK_MULTI_SEARCH + 2];
    many[0] = (struct fk_arg){ "op", "get" };
    for (int i = 1; i <= FK_MULTI_SEARCH + 1; i++)
        many[i] = (struct fk_arg){ "search", h1 };
    rs = get("/pks/lookup", many, FK_MULTI_SEARCH + 2);
    CHECK(rs.status == 413, "101 searches: 413");
    fk_response_free(&rs);

    /* op=index, machine-readable: the two certificates of one address. */
    struct fk_arg a8[] = { { "op", "index" }, { "options", "mr" }, { "search", "coll@example.org" } };
    rs = get("/pks/lookup", a8, 3);
    CHECK(rs.status == 200 && has(&rs, "info:1:2\n") && has(&rs, "uid:UID%3Aurn%3Aeid%3Au4TESTCOLL1:::"),
          "op=index&options=mr");
    fk_response_free(&rs);
    struct fk_arg a9[] = { { "op", "vindex" }, { "search", h1 } };
    rs = get("/pks/lookup", a9, 2);
    CHECK(rs.status == 200 && has(&rs, "uid  UID:urn:eid:u4TESTR1"), "op=vindex, readable");
    fk_response_free(&rs);
    char ha[70], hz[70];
    hex(&ta->fpr, ha);
    hex(&tz->fpr, hz);
    char want_sig[100];
    snprintf(want_sig, sizeof want_sig, "sig  %s  ", h1 + 2);
    struct fk_arg a10[] = { { "op", "vindex" }, { "search", ha } };
    rs = get("/pks/lookup", a10, 2);
    CHECK(rs.status == 200 && has(&rs, want_sig), "op=vindex: A's certification by R1");
    fk_response_free(&rs);
    struct fk_arg a11[] = { { "op", "index" }, { "search", ha } };
    rs = get("/pks/lookup", a11, 2);
    CHECK(rs.status == 200 && !has(&rs, "sig  "), "op=index: no certifications");
    fk_response_free(&rs);
    struct fk_arg a12[] = { { "op", "vindex" }, { "search", hz } };
    rs = get("/pks/lookup", a12, 2);
    CHECK(rs.status == 200 && has(&rs, "  [revocation]"), "op=vindex: R1's certification of Z, revoked");
    fk_response_free(&rs);

    /* For a browser: the template, when there is one (argv[2]). */
    char *page = argc > 2 ? tmpl_load_file(argv[2]) : NULL;
    CHECK(page != NULL, "key_index.html read");
    srv.index_template = page;
    rs = get("/pks/lookup", a10, 2);
    CHECK(rs.status == 200 && !strcmp(rs.content_type, "text/html; charset=utf-8") && has(&rs, "<!DOCTYPE html>")
              && has(&rs, "class=\"fp-status st-L\"") && has(&rs, ">linked<") && has(&rs, "fp-noavatar")
              && has(&rs, "UID:urn:eid:u4TESTA"),
          "op=vindex for a browser: the page, A Linked, no photo");
    fk_response_free(&rs);
    rs = get("/pks/lookup", a12, 2);
    CHECK(rs.status == 200 && has(&rs, "fp-sig rev"), "op=vindex for a browser: Z's certification revoked");
    fk_response_free(&rs);
    struct fk_arg a13[] = { { "op", "index" }, { "options", "mr" }, { "search", ha } };
    rs = get("/pks/lookup", a13, 3);
    CHECK(rs.status == 200 && has(&rs, "info:1:1\n"), "options=mr: machines, template or not");
    fk_response_free(&rs);
    struct fk_arg a14[] = { { "op", "photo" }, { "search", ha } };
    rs = get("/pks/lookup", a14, 2);
    CHECK(rs.status == 404, "op=photo, no photo: 404");
    fk_response_free(&rs);
    srv.index_template = NULL;
    free(page);

    /* The server, read-only. */
    struct fk_arg s1[] = { { "keys", "certificates,status" } };
    rs = get("/pks/stats", s1, 1);
    char want_count[64];
    snprintf(want_count, sizeof want_count, "\"certificates\": %ld", accepted);
    CHECK(rs.status == 200 && has(&rs, want_count) && has(&rs, "\"L\": ") && !has(&rs, "peers"),
          "/pks/stats?keys=");
    fk_response_free(&rs);
    struct fk_arg s3[] = { { "keys", "name,software" } };
    rs = get("/pks/stats", s3, 1);
    CHECK(rs.status == 200 && has(&rs, "\"software\": \"foocks") && has(&rs, "\"name\": ")
              && !has(&rs, "certificates"),
          "/pks/stats?keys=name,software: what every page's footer shows");
    fk_response_free(&rs);
    struct fk_arg s2[] = { { "op", "stats" } };
    rs = get("/pks/lookup", s2, 1);
    CHECK(rs.status == 200 && has(&rs, "\"software\": \"foocks"), "op=stats, the deprecated alias");
    fk_response_free(&rs);
    struct fk_arg c1[] = { { "keys", "max_depth,store" } };
    rs = get("/pks/conf", c1, 1);
    CHECK(rs.status == 200 && has(&rs, "\"max_depth\": 8") && !has(&rs, "store"), "/pks/conf: nothing local");
    fk_response_free(&rs);
    struct fk_arg l1[] = { { "limit", "3" } };
    rs = get("/pks/log", l1, 1);
    CHECK(rs.status == 200 && has(&rs, "\"seq\"") && has(&rs, "\"event\": \"unchanged\""), "/pks/log?limit=3");
    CHECK(has(&rs, "\"level\": \"info\""), "/pks/log: unchanged, info");
    fk_response_free(&rs);
    struct fk_arg l3[] = { { "minlvl", "notice" } };
    rs = get("/pks/log", l3, 1);
    CHECK(rs.status == 200 && !has(&rs, "\"event\": \"unchanged\"") && has(&rs, "\"level\": \"notice\""),
          "/pks/log?minlvl=notice: no unchanged");
    fk_response_free(&rs);
    struct fk_arg l4[] = { { "minlvl", "loud" } };
    rs = get("/pks/log", l4, 1);
    CHECK(rs.status == 400, "/pks/log?minlvl=loud: 400");
    fk_response_free(&rs);
    /* The tree with statuses (§ 6.2): the same hash, a status each. */
    rs = get("/pks/fingerprints", NULL, 0);
    struct fk_arg f1[] = { { "status", "1" } };
    struct fk_response rs2 = get("/pks/fingerprints", f1, 1);
    const char *h = rs.body ? strstr(rs.body, "\"sha256\": \"") : NULL;
    const char *h2s = rs2.body ? strstr(rs2.body, "\"sha256\": \"") : NULL;
    CHECK(rs.status == 200 && !has(&rs, "\"status\""), "/pks/fingerprints: no status unasked");
    CHECK(rs2.status == 200 && has(&rs2, "\"status\": \"L\"") && has(&rs2, "\"status\": \"U\""),
          "/pks/fingerprints?status=1: L and U");
    CHECK(h && h2s && !strncmp(h, h2s, 11 + 64), "/pks/fingerprints?status=1: the same hash");
    fk_response_free(&rs2);
    fk_response_free(&rs);
    /* /pks/certs (§ 6.2): binary by default, armored when asked. */
    rs = get("/pks/certs", NULL, 0);
    CHECK(rs.status == 200 && rs.len > 0 && ((uint8_t)rs.body[0] == 0x99 || (uint8_t)rs.body[0] == 0xC6)
              && !strcmp(rs.content_type, "application/pgp-keys"),
          "/pks/certs: binary, application/pgp-keys");
    size_t binary = rs.len;
    fk_response_free(&rs);
    struct fk_arg c2[] = { { "armor", "1" } };
    rs = get("/pks/certs", c2, 1);
    CHECK(rs.status == 200 && rs.len > binary && has(&rs, "-----BEGIN PGP PUBLIC KEY BLOCK-----"),
          "/pks/certs?armor=1: armored");
    fk_response_free(&rs);
    struct fk_arg c3[] = { { "armor", "yes" } };
    rs = get("/pks/certs", c3, 1);
    CHECK(rs.status == 400, "/pks/certs?armor=yes: 400");
    fk_response_free(&rs);
    struct fk_arg f2[] = { { "status", "yes" } };
    rs = get("/pks/fingerprints", f2, 1);
    CHECK(rs.status == 400, "/pks/fingerprints?status=yes: 400");
    fk_response_free(&rs);
    struct fk_arg l2[] = { { "from", "yesterday" } };
    rs = get("/pks/log", l2, 1);
    CHECK(rs.status == 400, "/pks/log: a bad date, 400");
    fk_response_free(&rs);

    /* Errors. */
    struct fk_request junk = { "POST", "/pks/add", NULL, 0, "keytext=x", 9 };
    fk_hkp_handle(&srv, &junk, now, &rs);
    CHECK(rs.status == 400, "POST /pks/add, nothing readable: 400");
    fk_response_free(&rs);
    struct fk_request none = { "POST", "/pks/add", NULL, 0, "other=1", 7 };
    fk_hkp_handle(&srv, &none, now, &rs);
    CHECK(rs.status == 400, "POST /pks/add without keytext: 400");
    fk_response_free(&rs);
    rs = get("/pks/add", NULL, 0);
    CHECK(rs.status == 405, "GET /pks/add: 405");
    fk_response_free(&rs);
    rs = get("/nothing", NULL, 0);
    CHECK(rs.status == 404, "unknown path: 404");
    fk_response_free(&rs);
    struct fk_arg o1[] = { { "op", "hget" }, { "search", "abc" } };
    rs = get("/pks/lookup", o1, 2);
    CHECK(rs.status == 501, "op=hget: 501");
    fk_response_free(&rs);

    /* Propagation (§ 9.2): a submission that changes the store is queued
     * for every peer not in its peers= list, with the union of the lists. */
    char e[256];
    fk_conf_set(&conf, "name", "A.example", false, e, sizeof e);
    fk_conf_set(&conf, "peer", "hkp://b.example", false, e, sizeof e);
    fk_conf_set(&conf, "peer", "hkps://C.example:8443", true, e, sizeof e);
    fk_conf_set(&conf, "peer", "hkp://a.example", true, e, sizeof e);
    size_t llen;
    uint8_t *late = tl_slurp(argv[1], "late.pgp", &llen);
    char *body = malloc(8 + 3 * llen + 1), *q = body;
    q += sprintf(q, "keytext=");
    for (size_t i = 0; i < llen; i++)
        q += sprintf(q, "%%%02X", late[i]);
    struct fk_arg pa[] = { { "peers", "B.example,x.example" } };
    struct fk_request lr = { "POST", "/pks/add", pa, 1, body, strlen(body) };
    fk_hkp_handle(&srv, &lr, now, &rs);
    CHECK(rs.status == 200 && rs.changed == 1, "GHOST: new");
    fk_response_free(&rs);
    struct fk_outbox ob;
    CHECK(fk_store_outbox_count(srv.store) == 1 && fk_store_outbox_next(srv.store, now, &ob)
              && !strcmp(ob.peer, "c.example")
              && !strcmp(ob.url, "https://c.example:8443/pks/add?peers=b.example,x.example,a.example,c.example")
              && ob.len == strlen(body) && !memcmp(ob.body, body, ob.len),
          "queued for c.example only (b.example had it, a.example is us), as received");
    free(ob.body);
    fk_hkp_handle(&srv, &lr, now, &rs);
    CHECK(rs.changed == 0 && fk_store_outbox_count(srv.store) == 1, "unchanged: nothing more queued");
    fk_response_free(&rs);
    fk_store_outbox_result(srv.store, &ob, true, NULL, now, 7 * 86400);
    CHECK(fk_store_outbox_count(srv.store) == 0, "delivered: out of the queue");
    free(body);
    free(late);

    printf("%d checks, %d differences\n", checked, bad);
    fk_store_close(srv.store);
    unlink(path);
    char aux[64];
    snprintf(aux, sizeof aux, "%s-wal", path);
    unlink(aux);
    snprintf(aux, sizeof aux, "%s-shm", path);
    unlink(aux);
    fk_conf_free(&conf);
    fsq_policy_free(policy);
    free(keyring);
    return bad != 0;
}
