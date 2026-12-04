/* peers.h - propagation over the network (SPEC.md § 9.2).
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef FOOCKS_PEERS_H
#define FOOCKS_PEERS_H

#include "hkp.h"

#include <pthread.h>

/* Deliver what the outbox holds that is due: 2xx and 4xx (but 429) mean
 * delivered (a peer may refuse under its own rules); 429, 5xx and network
 * errors mean later. LOCK guards the store, never held over the network. */
void fk_peers_deliver(struct fk_server *srv, pthread_mutex_t *lock);

/* Catch up with every peer: read its /pks/log since the newest entry taken
 * in before, fetch the certificates it says are new or updated (100 per
 * request), submit them here; what changes here is passed on to the other
 * peers. A peer without /pks/log (not foocks) is skipped. */
void fk_peers_catch_up(struct fk_server *srv, pthread_mutex_t *lock);

#endif /* FOOCKS_PEERS_H */
