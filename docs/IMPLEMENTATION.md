# foocks — implementation notes

How the code is cut, and why. SPEC.md says what foocks does; this file says
where it is done.

## Two languages, one line between them

- **Rust, `sq/`**: what the packets say. Parse, verify signatures, merge two
  copies of a certificate, keep the latest of the holder's revocations of
  each part (latest as of a date the C side gives: SPEC § 3.1), as the
  latest self-signature, rebuild a certificate from the parts the C side
  keeps, serialize. It is a thin layer over Sequoia (SPEC § 12.1) and takes
  no decision of foocks' own.
- **C, `src/`**: every rule of SPEC.md. Which uids and certifications are
  kept (PGP ID format, eid uid, issuers, ceilings), reachability, grace
  periods, retention, the store, HKP, the journal.

So the rules can be read and audited in C alone. The Rust side answers
questions ("is this certification by that certificate valid?", "what does
this certificate hold?") and carries out the C side's choices ("rebuild it
with these uids and these certifications").

The interface is `sq/foocks_sq.h`. Everything crossing it is plain data
(bytes, lengths, integers); objects are opaque handles freed by the side that
made them.

## Signature policy

Sequoia's standard policy, with no cut-off dates for hashes: SHA-1 accepted
or refused at every date (`accept_sha1`), MD5 and RIPEMD-160 refused at every
date (SPEC § 3.1). Built once per process from the configuration, passed to
every call that verifies.

## Store and changes

Every change to the store gets a sequence number, increasing. Reachability
and cleaning read it to know what to recompute; propagation (SPEC § 9, to
come) will read it to know what to send. Nothing else of propagation is
built before its design.

## Order of work

1. `sq/` and its C header; a C test that reads `tests/keyring/` and prints
   what the packets say.
2. `src/rules.c`: § 3 on one certificate; `src/reach.c`: § 5.1. The test:
   the answers of `tests/keyring/expected.tsv`, both `pgpid_only` values.
3. Configuration (`/etc/foocks/conf.d/`, SPEC § 11.1), SQLite store, `foocks` command
   (import, show, clean).
4. `foocksd`: HKP lookup and submission (libmicrohttpd), multi-search.
5. Cleaning runs, grace periods and retention, journal.
6. Deletion by the holder (§ 5.3), other storage backends. The mail is
   foocks-mail's (docs/foocks-mail.md).
7. Debian packaging; keydev.foopgp.org.

## Where it stands

Done: `sq/`; `src/rules.c`, `src/reach.c` (§ 3, § 5.1); `src/conf.c`
(§ 11.1); `src/store.c`, SQLite (§ 4, § 7): a submission is merged with
the stored copy, judged with its issuers brought from the store, rebuilt
and written with every certification's verdict, issuer and arrival time;
an arrival has the certifications that waited for it judged again;
reachability is recomputed from the stored verdicts. `src/backend.c`: the certificates in the index, in a pgp.cert.d or in a
GnuPG keybox, shared with sq and gpg (SPEC § 7.1). Cleaning runs (§ 3.3,
§ 5.2): grace periods, retentions, revoked certificates kept stripped,
everything judged again when the rules change. The journal (§ 10), in
the index: submissions and their outcomes, deletions, removals by other
programs, reachability changes, collisions; certificates by fingerprint
only; kept `log_retention`. `foocks conf`, `import`, `get`, `sync`,
`clean`, `log`. `foocksd` (`src/hkp.c`, the requests without the network;
`src/foocksd.c`, libmicrohttpd around them): HKP lookups (get with
multi-search, index, vindex, stats), `/pks/add`, `/pks/conf`,
`/pks/stats`, `/pks/log`; rate limits per client (IPv6 by /64), the peers
exempt (their names resolved at start and at each cleaning run),
`X-Forwarded-For` from the trusted proxies only; a cleaning run every
`clean_period`; SIGHUP reloads the configuration. Tried with gpg
(`--recv-keys`). Propagation (§ 9.2): `hkp.c` queues a submission that
changed the store, peer by peer, in the index (`outbox`); `src/peers.c`
(libcurl) delivers it from a thread of foocksd, and follows the peers at
start and at each reload (`src/follow.c`, § 9.3, shared with foocks-sync:
the journal from the last sequence number, the fingerprint tree when the
journal cannot say everything). `tests/propagation_test.sh`
runs eight servers on 127.0.0.1 to .8 and one unreachable peer. Tests: `ctest` (rules, store, configuration, the C
interface, the backends with gpg and sq), on the test keyring;
`tests/tree_check.py` reads `/pks/log` and `/pks/fingerprints` as another
program would, from the specification alone, and recomputes every hash.

Since 0.0.2 (index schema 2, migrated from 1 when opened): the journal
has an identity, and its entries the status and served copy after the
event and their data as members (§ 10.1); `cert.served` is the SHA-256 of
the copy served. The fingerprint tree (§ 6.2) is a table, `tree`, one row
per node not empty; triggers on `cert` mark in `tree_dirty` the leaves a
change touches, and the tree is recomputed there and above when it is next
read: a submission pays one insert, a reading of the tree a few hundred
hashes at most. `src/json.c` reads what another server answers.

On keys.foopgp.org's 131 certificates, the store and the rules in memory
give the same answers (126 accepted, 628 certifications counted, the same
depths); importing takes 2.3 s, importing again changes nothing.

The page for a browser (0.0.2): onak-foopgp's template engine
(`src/template.c`, its Mustache subset, without onak's configuration) and
its foopgp template, made a whole page (`templates/key_index.html`), read
once at start and at each reload. Certifiers are named from the index
(`fk_store_signer`: FN:, else email, else eid), no certificate parsed;
photos come from `fsq_cert_attributes`. On five certificates, release
build: 3.96 ms a request with the template, 2.23 ms in plain text. The
static pages are onak-foopgp's (`html/`), plus `faq.html` (English and
French; the others fall back to English) and `spec.html`, made from
SPEC.md at the build by `tools/spec2html.sh` (cmark-gfm, or pandoc;
neither: no page), without onak-foopgp's trust-path form
(foocks has no `/pks/gpgwww`); `openpgp.min.js` (OpenPGP.js 6.3.1, LGPL)
comes with them, minified, as in onak-foopgp. They share one look,
`html/foocks.css` (the EID pages', which keep their own), and one footer,
`html/foocks.js`, which reads the server's name and software from
`/pks/stats`; no CSS library is needed. foocksd serves them
(0.0.3) so that the proxy in front only adds TLS: read from the disk
outside the store's lock (a page does not wait behind a submission), by
`MHD_create_response_from_fd`, after the rate limits.

foocks-sync (`src/foocks-sync.c`, § 9.4) is `src/follow.c` with the
local store: a submission under the local rules for what comes, and, in
mirror mode, `fk_store_forget` for what goes (the last journal entry of a
fingerprint without `sha256`, or, walking the tree, what is here and not
there). In merge mode the store writes to a shared backend the union of
its copy and the rebuilt one (`fk_store_set_merge`), and never deletes from
it, not even what the rules refuse. The configuration table knows which
directives are foocksd's, which foocks-sync's (`fk_conf_program`).
`tests/sync_test.sh`: a mirror in SQLite and in a pgp.cert.d ends with the
server's own tree and follows its deletions; a merge into a GnuPG keyring
keeps the keyring's own certificate and its local signatures, through the
server's deletions; a mirror into a keyring deletes its own certificate.
Run in mirror mode, the merge part fails as it should (39 certificates
kept become 30, 3 local signatures 1).

Not yet: an issuer found by a subkey. The mail and the summaries are
foocks-mail's (docs/foocks-mail.md), which reads the journal.

A cleaning run judges a certificate again only when needed: all of them
when the rules that decide what is kept change (their hash is in the
index, with `FK_RULES_VERSION`, raised when the code's own rules change:
2 for `no-uid`, in 0.0.4; 3 for the ranked ceiling, the clock skew and
certifications kept on every uid, in 0.0.5; 4 for the primary uid kept
under `max_uids_per_cert`, in 0.0.6; 5 for the last live `FN:` uid and
email uid kept under it too, revoked uids cut first, in 0.0.7; 6 for `eids`, two live eid uids
Broken whatever `pgpid_only`, in 0.0.7; 7 to index whole uids in their
case, in 0.0.7), otherwise those holding a certification whose issuer has not come
within the grace period. The certificates whose retention may be over come
through indexes on their dates (schema 3), not by reading them all.

The ceiling per uid (SPEC § 3.3) ranks a certification by its issuer's
status. Linked or not comes from the walk, which itself rests on the
certifications kept: rather than iterate, a submission reads the issuers'
depth as stored (`bring_issuers`), from the last walk. A status that
changes later does not bring back what was dropped; the next submission of
the certificate ranks again. `fk_rules_apply` on a ring alone takes the
depths the caller left in it (-1 at first: everything Unlinked).

The journal's entries carry their level (schema 4, SPEC § 10), so that
`/pks/log?minlvl=` is a condition on a column; the entries from before
were given the level of their event. `log_level` is applied when an entry
is written, never above `notice`: what changes the copy served stays in
the journal. foocks-sync sends each entry to syslog at its level and
masks the rest (`setlogmask`); its run summary is a notice when something
changed, info otherwise.
foocksd's own messages go to stderr; under systemd (`JOURNAL_STREAM`
set) each line begins with `<N>`, its level (sd-daemon(3)), so that
`journalctl -p warning -u foocks` shows the warnings and errors only.

A part of an eid (SPEC § 6) is found by an FTS5 table with the trigram
tokenizer, case kept (schema 5, 0.0.7): `eid_part`, its rowid that of the
eid's row in `ident`, filled by triggers on `ident`, so that every path
that writes identities feeds it. A search asks for 65 certificates at most
and answers 413 past 64, rather than scan for more. The whole uids are
indexed as they are since then, rewritten by the rejudging of rules
version 7.

Reachability (0.0.2, schema 3) is kept up to date from what changed, as
breadth-first distances under changes (Ramalingam and Reps): triggers note
in `reach_dirty` every certificate whose standing or counted
certifications changed, in `reach_gone` the key ID of every certificate
deleted; with those whose expiry passed since the last time, they are the
seeds. D is the seeds and, downstream, every certificate whose depth may
have rested on them (depth(v) = depth(u) + 1); each of D gets the best
depth its certifiers outside D give it; then, depth by depth, every
improvement is passed on, inside D or out of it. The other certificates
keep a depth a path outside D still gives them. A whole walk is made when
the roots, `max_depth` or `expired_certifiers_count` change (their hash,
`reach` in `meta`). `tests/reach_test.c` checks the stored depths against a
whole walk after every step: the test certificates submitted one by one in
40 random orders, cleaning runs months and years apart, rules changed on
the way, and `tests/keyring/reach/` (made by its `make.sh`) for what the
main keyring cannot show: a certifier revoked, a certification revoked, a
certifier expired, each dropping its downstream to a longer path. The test
catches each of the three steps broken on purpose. On 5 000 generated
certificates submitted one at a time, checked every 50: no difference.

With 21 000 certificates (sqlite, release build, the command line, its
start included): a submission that changes nothing 0.022 s (0.21 s with
the whole walk of 0.0.1), seven new certificates 0.17 s (their
signatures), a revocation and its downstream 0.04 s, a cleaning run
0.021 s (0.26 s). The worst case is a certificate near a root, whose
downstream is most of the store: no more than a whole walk. /pks/stats,
which reads every certificate, is kept until the next write, and on a
store of more than 50 000 certificates a minute at most through writes.

## Performance

`tests/rules_bench` on keyrings made by `perfgen` (PGP ID certificates,
each certified by 3 earlier ones at random), on a 2026 laptop (Ed25519
verification by OpenSSL: 0.27 ms, `openssl speed ed25519`), 2026-12-04:

| Certificates | Size | Parse | Rules (§ 3) | Reach (§ 5.1) |
|---|---|---|---|---|
| 131 (keys.foopgp.org) | 3.0 MB | 0.09 s | 0.39 s | < 0.001 s |
| 1 000 | 1.8 MB | 0.18 s | 2.0 s | < 0.001 s |
| 5 000 | 8.9 MB | 0.85 s | 10.3 s | 0.002 s |
| 20 000 | 35.7 MB | 3.2 s | 38.9 s | 0.012 s |

Linear. The rules cost what the signatures cost: about 2 ms per
certificate here, its self-signatures and certifications verified. So the
store keeps every verdict, and a signature is verified once, when it
arrives; a cleaning run recomputes reachability (milliseconds) from the
stored verdicts, not the signatures.

### Backends

`tests/backend_bench.sh` on the same keyrings, through `foocks import`
(seconds; size: index and backend together), 2026-12-04:

| Certificates | Backend | Import | Import again | Add one to the full store | `sync`, nothing changed | Size |
|---|---|---|---|---|---|---|
| 1 000 | sqlite | 4.3 | – | 0.04 | – | 3.0 MB |
| 1 000 | certd | 8.7 | – | 0.04 | 0.06 | 4.8 MB |
| 1 000 | keybox | 4.4 | – | 0.06 | 0.05 | 6.9 MB |
| 5 000 | sqlite | 20.7 | 1.2 | 0.09 | – | 14.7 MB |
| 5 000 | certd | 43.9 | 1.3 | 0.10 | 0.25 | 23.6 MB |
| 5 000 | keybox | 21.4 | 1.3 | 0.17 | 0.18 | 34.4 MB |
| 20 000 | sqlite | 81 | 4.7 | 0.28 | – | 59 MB |
| 20 000 | certd | 182 | – | 0.29 | 0.92 | 95 MB |
| 20 000 | keybox | 86 | – | 0.73 | 0.87 | 138 MB |

- **certd** imports in bulk twice as slowly: a file per certificate, each
  written and synced before its rename, as the draft wants readers never to
  see half a certificate. Once the store is full, adding one costs what it
  costs with sqlite.
- **The fingerprint tree** (0.0.2), sqlite, 20 000 certificates,
  2026-12-05: import 85 s, import again 6.6 s, add one 0.24 s, as before
  it; the whole tree computed from nothing 0.5 s; 1 000 certificates
  submitted again, the tree included, 0.57 s; reading the root or a node
  4 to 10 ms. The tree is recomputed at the end of each write, in its
  transaction, so a reader never waits for it.
- **foocks 0.0.1 imported in quadratic time**: the collision query let
  SQLite scan every email address for each certificate changed (5 000
  certificates: 213 s instead of 23 s). Fixed by keeping its join order.
- **keybox** rewrites the whole file at each submission, as gpg does: adding
  one certificate grows with the store (0.06 s at 1 000, 0.73 s at 20 000).
  Fine at keys.foopgp.org's size; the backend to leave for a large store.
- Both keep the SQLite index beside them, with its own copy of each
  certificate: about twice the room.
- **Import again**: a certificate whose bytes are those stored, or those of
  the last copy received (its SHA-256 is kept), is answered "unchanged" at
  once, without being judged again: 20 000 certificates in 4.7 s instead of
  83 s, keys.foopgp.org's 131 in 0.14 s instead of 1.85 s. What remains is
  parsing. The bytes are compared as received: serializing the parsed
  certificate would make Sequoia verify every signature first (7.3 s for
  5 000 certificates).

## Building

CMake, as onak. The Rust part is built by cargo, offline, from the crates
Debian packages (`librust-sequoia-openpgp-dev` and its dependencies, through
`/usr/share/cargo/registry`), and linked statically into the C programs.
