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
 *
 * The walk works on a plain graph, so that the ring in memory and the
 * store both feed it.
 */
#include "foocks.h"

#include <stdlib.h>
#include <string.h>

/* Can SRC carry what it certified at CREATED? */
static bool carries(const struct fk_node *src, int64_t created, const struct fk_rules *rules)
{
    if (src->state == FSQ_LIVE)
        return true;
    return src->state == FSQ_EXPIRED && rules->expired_certifiers_count && src->expires > 0
        && created < src->expires;
}

void fk_walk(struct fk_node *nodes, size_t n, const struct fk_edge *edges, size_t n_edges,
             const struct fk_rules *rules)
{
    /* The edges by issuer (counting sort): from first[s] to first[s + 1]. */
    size_t *first = calloc(n + 1, sizeof *first);
    size_t *by_src = malloc((n_edges ? n_edges : 1) * sizeof *by_src);
    size_t *fill = malloc((n ? n : 1) * sizeof *fill);
    size_t *queue = malloc((n ? n : 1) * sizeof *queue);
    if (!first || !by_src || !fill || !queue)
        abort();
    for (size_t k = 0; k < n_edges; k++)
        first[edges[k].src + 1]++;
    for (size_t s = 0; s < n; s++)
        first[s + 1] += first[s];
    memcpy(fill, first, n * sizeof *fill);
    for (size_t k = 0; k < n_edges; k++)
        by_src[fill[edges[k].src]++] = k;
    free(fill);

    size_t head = 0, tail = 0;
    for (size_t i = 0; i < n; i++) {
        nodes[i].depth = -1;
        if (nodes[i].root && nodes[i].accepted && nodes[i].state == FSQ_LIVE) {
            nodes[i].depth = 0;
            queue[tail++] = i;
        }
    }
    while (head < tail) {
        size_t s = queue[head++];
        int d = nodes[s].depth;
        if ((unsigned)d >= rules->max_depth)
            continue;
        for (size_t k = first[s]; k < first[s + 1]; k++) {
            const struct fk_edge *e = &edges[by_src[k]];
            struct fk_node *t = &nodes[e->dst];
            if (t->depth >= 0 || !t->accepted)
                continue;
            if (t->state != FSQ_LIVE && t->state != FSQ_EXPIRED)
                continue;
            if (carries(&nodes[s], e->created, rules)) {
                t->depth = d + 1;
                queue[tail++] = e->dst;
            }
        }
    }
    free(by_src);
    free(first);
    free(queue);
}

bool fk_is_root(const struct fk_rules *rules, const uint8_t *fpr, size_t len)
{
    for (size_t r = 0; r < rules->n_roots; r++)
        if (rules->roots[r].len == len && !memcmp(rules->roots[r].b, fpr, len))
            return true;
    return false;
}

void fk_reach(struct fk_ring *ring, const struct fk_rules *rules)
{
    struct fk_node *nodes = calloc(ring->n ? ring->n : 1, sizeof *nodes);
    size_t n_edges = 0, size = 0;
    struct fk_edge *edges = NULL;
    if (!nodes)
        abort();
    for (size_t t = 0; t < ring->n; t++) {
        const struct fk_entry *e = &ring->e[t];
        nodes[t].accepted = e->refusal == FK_ACCEPTED;
        if (!nodes[t].accepted)
            continue;
        nodes[t].state = e->facts->state;
        nodes[t].expires = e->facts->expires;
        nodes[t].root = fk_is_root(rules, e->facts->fpr, e->facts->fpr_len);
        for (size_t n = 0; n < e->facts->n_certifications; n++) {
            if (e->keep[n] != FK_COUNTED || e->issuer[n] == FK_NONE)
                continue;
            if (n_edges == size) {
                size = size ? 2 * size : 1024;
                if (!(edges = realloc(edges, size * sizeof *edges)))
                    abort();
            }
            edges[n_edges++] = (struct fk_edge){ e->issuer[n], t, e->facts->certifications[n].created };
        }
    }
    fk_walk(nodes, ring->n, edges, n_edges, rules);
    for (size_t t = 0; t < ring->n; t++)
        ring->e[t].depth = nodes[t].depth;
    free(edges);
    free(nodes);
}
