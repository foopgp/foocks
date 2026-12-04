/* reach.c - SPEC.md § 5.1: how far each certificate is from a trust root.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * A breadth-first walk from the roots, through the certifications that
 * count (rules.c), issued by live certificates: a revoked certifier carries
 * nobody, nor an expired one unless expired_certifiers_count says that what
 * it certified before its expiry still counts (§ 5.2).
 */
#include "foocks.h"

#include <stdlib.h>
#include <string.h>

/* Can certification N of entry T, issued by entry S, carry T? */
static bool carries(const struct fk_ring *ring, size_t s, const struct fk_entry *t, size_t n,
                    const struct fk_rules *rules)
{
    const struct fk_entry *src = &ring->e[s];
    if (t->keep[n] != FK_COUNTED || t->issuer[n] != s)
        return false;
    if (src->facts->state == FSQ_LIVE)
        return true;
    return src->facts->state == FSQ_EXPIRED && rules->expired_certifiers_count
        && src->facts->expires > 0
        && t->facts->certifications[n].created < src->facts->expires;
}

void fk_reach(struct fk_ring *ring, const struct fk_rules *rules)
{
    /* The edges, issuer to certified, as one array sorted by issuer
     * (counting sort): first[s] .. first[s + 1] are the certificates S
     * may carry. */
    size_t *first = calloc(ring->n + 1, sizeof *first);
    size_t *queue = malloc((ring->n ? ring->n : 1) * sizeof *queue);
    if (!first || !queue)
        abort();
    size_t n_edges = 0;
    for (size_t t = 0; t < ring->n; t++) {
        const struct fk_entry *e = &ring->e[t];
        if (e->refusal != FK_ACCEPTED)
            continue;
        for (size_t n = 0; n < e->facts->n_certifications; n++)
            if (e->keep[n] == FK_COUNTED && e->issuer[n] != FK_NONE) {
                first[e->issuer[n] + 1]++;
                n_edges++;
            }
    }
    for (size_t s = 0; s < ring->n; s++)
        first[s + 1] += first[s];
    struct edge { size_t target, n; } *edges = malloc((n_edges ? n_edges : 1) * sizeof *edges);
    size_t *fill = malloc((ring->n ? ring->n : 1) * sizeof *fill);
    if (!edges || !fill)
        abort();
    memcpy(fill, first, ring->n * sizeof *fill);
    for (size_t t = 0; t < ring->n; t++) {
        const struct fk_entry *e = &ring->e[t];
        if (e->refusal != FK_ACCEPTED)
            continue;
        for (size_t n = 0; n < e->facts->n_certifications; n++)
            if (e->keep[n] == FK_COUNTED && e->issuer[n] != FK_NONE)
                edges[fill[e->issuer[n]]++] = (struct edge){ t, n };
    }
    free(fill);

    size_t head = 0, tail = 0;
    for (size_t i = 0; i < ring->n; i++) {
        struct fk_entry *e = &ring->e[i];
        e->depth = -1;
        if (e->refusal != FK_ACCEPTED || e->facts->state != FSQ_LIVE)
            continue;
        for (size_t r = 0; r < rules->n_roots; r++) {
            const struct fk_fpr *root = &rules->roots[r];
            if (root->len == e->facts->fpr_len && !memcmp(root->b, e->facts->fpr, root->len)) {
                e->depth = 0;
                queue[tail++] = i;
                break;
            }
        }
    }

    while (head < tail) {
        size_t s = queue[head++];
        int d = ring->e[s].depth;
        if ((unsigned)d >= rules->max_depth)
            continue;
        for (size_t k = first[s]; k < first[s + 1]; k++) {
            struct fk_entry *t = &ring->e[edges[k].target];
            if (t->depth >= 0)
                continue;
            if (t->facts->state != FSQ_LIVE && t->facts->state != FSQ_EXPIRED)
                continue;
            if (carries(ring, s, t, edges[k].n, rules)) {
                t->depth = d + 1;
                queue[tail++] = edges[k].target;
            }
        }
    }
    free(edges);
    free(first);
    free(queue);
}
