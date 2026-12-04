/* sq_report KEYRING - what the packets say, through foocks_sq.h, in the
 * format of eval/rnp_bench.c, so that tests/keyring/check.py can judge it:
 *   K fpr valid revoked expired
 *   U fpr uidx valid revoked uid
 *   S fpr uidx type issuer_keyid issuer_fpr status created
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "foocks_sq.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct ring {
    fsq_cert **certs;
    const struct fsq_facts **facts;
    size_t n, size;
};

static void add(void *ctx, fsq_cert *cert, const char *error)
{
    struct ring *r = ctx;
    if (!cert) {
        fprintf(stderr, "sq_report: skipped: %s\n", error ? error : "?");
        return;
    }
    if (r->n == r->size) {
        r->size = r->size ? 2 * r->size : 64;
        r->certs = realloc(r->certs, r->size * sizeof *r->certs);
        r->facts = realloc(r->facts, r->size * sizeof *r->facts);
        if (!r->certs || !r->facts)
            abort();
    }
    r->certs[r->n++] = cert;
}

static void hex(const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++)
        printf("%02X", b[i]);
}

/* The certificate of the ring whose fingerprint, or key ID (its last 8
 * bytes, for v4), is ISSUER. */
static size_t find(const struct ring *r, const uint8_t *issuer, size_t len)
{
    for (size_t i = 0; i < r->n; i++) {
        const struct fsq_facts *f = r->facts[i];
        if (!f)
            continue;
        if (len == f->fpr_len && !memcmp(issuer, f->fpr, len))
            return i;
        if (len == 8 && f->fpr_len == 20 && !memcmp(issuer, f->fpr + 12, 8))
            return i;
        if (len == 8 && f->fpr_len == 32 && !memcmp(issuer, f->fpr, 8))
            return i;
    }
    return (size_t)-1;
}

static const char *verdict(int v)
{
    switch (v) {
    case FSQ_VALID: return "valid";
    case FSQ_BAD: return "invalid";
    case FSQ_UNSUPPORTED: return "unsupported";
    case FSQ_REFUSED: return "policy";
    default: return "error";
    }
}

static uint8_t *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    uint8_t *buf = NULL;
    size_t size = 0, n;
    *len = 0;
    do {
        if (*len == size && !(buf = realloc(buf, size = size ? 2 * size : 65536)))
            abort();
        n = fread(buf + *len, 1, size - *len, f);
        *len += n;
    } while (n > 0);
    fclose(f);
    return buf;
}

int main(int argc, char **argv)
{
    size_t len;
    uint8_t *data = argc == 2 ? slurp(argv[1], &len) : NULL;
    if (!data) {
        fprintf(stderr, "Usage: sq_report KEYRING\n");
        return 2;
    }
    int64_t now = time(NULL);
    fsq_policy *p = fsq_policy_new(0);
    struct ring r = { 0 };
    if (fsq_parse(data, len, add, &r) < 0) {
        fprintf(stderr, "sq_report: cannot read %s\n", argv[1]);
        return 1;
    }
    for (size_t i = 0; i < r.n; i++)
        r.facts[i] = fsq_cert_facts(r.certs[i], p, now);

    for (size_t i = 0; i < r.n; i++) {
        const struct fsq_facts *f = r.facts[i];
        if (!f)
            continue;
        printf("K\t");
        hex(f->fpr, f->fpr_len);
        printf("\t%d\t%d\t%d\n", f->state == FSQ_LIVE, f->state == FSQ_REVOKED, f->state == FSQ_EXPIRED);
        for (size_t u = 0; u < f->n_uids; u++) {
            const struct fsq_uid *uid = &f->uids[u];
            printf("U\t");
            hex(f->fpr, f->fpr_len);
            printf("\t%zu\t%d\t%d\t", u, uid->bound, uid->revoked);
            for (size_t k = 0; k < uid->len; k++) {
                uint8_t c = uid->value[k];
                if (c < 0x20 || c == 0x7f || c == '\\')
                    printf("\\x%02x", c);
                else
                    putchar(c);
            }
            putchar('\n');
        }
        for (size_t n = 0; n < f->n_certifications; n++) {
            const struct fsq_certification *c = &f->certifications[n];
            size_t j = find(&r, c->issuer, c->issuer_len);
            const char *v = j == (size_t)-1 ? "nokey"
                : verdict(fsq_certification_verify(r.certs[i], n, r.certs[j], p, now));
            printf("S\t");
            hex(f->fpr, f->fpr_len);
            printf("\t%zu\t%s\t", c->uid,
                   c->type == FSQ_CERTIFICATION_REVOCATION ? "CertificationRevocation" : "GenericCertification");
            /* key ID: the last 8 bytes of a v4 fingerprint, the first 8 of a v6 */
            hex(c->issuer_len == 20 ? c->issuer + 12 : c->issuer, 8);
            putchar('\t');
            if (c->issuer_len > 8)
                hex(c->issuer, c->issuer_len);
            else
                putchar('-');
            printf("\t%s\t%lld\n", v, (long long)c->created);
        }
    }
    for (size_t i = 0; i < r.n; i++)
        fsq_cert_free(r.certs[i]);
    free(r.certs);
    free(r.facts);
    fsq_policy_free(p);
    free(data);
    return 0;
}
