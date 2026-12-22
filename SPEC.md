# foocks — specification

**foocks** (*certificate and key server*) is the key server of the PGP ID web
of trust. It is meant to replace onak on keys.foopgp.org as soon as it is
ready; it is tried on keydev.foopgp.org first.

Status: **draft 0.7, 2026-12-05.** Implementation started (docs/IMPLEMENTATION.md). The
questions still open are gathered in § 15.

Key words MUST, SHOULD and MAY are used as in [RFC 2119].


## 1. Purpose

A public key server that keeps the certificates of a web of trust **relevant**:
certificates bound to the web by certifications stay; the rest goes, after a
delay. It is not a public pool that stores whatever it receives: the trouble of
the SKS network (poisoned certificates, certificates nobody can delete,
undeletable personal data) came from that model.

foocks:

- answers HKP, so that every OpenPGP client can fetch from and send to it;
- verifies every signature it keeps;
- keeps a certificate only while a path of certifications links it to one of
  its trust roots, after a retention period for newcomers;
- can be restricted to certificates in the PGP ID format (§ 3.2);
- writes a journal of what it receives and what becomes of it, and serves
  it, so that another program can tell the people concerned (§ 8);
- passes the submissions it receives on to its peers, each applying its
  own rules (§ 9).

## 2. Terms

- **Certificate**: an OpenPGP transferable public key ([RFC 4880] § 11.1).
- **eid uid**: a user ID of the form `UID:urn:eid:<eid>` (PGP ID convention,
  [draft-foopgp-openpgp-vcard-01]).
- **Live** (uid, subkey, certificate): not revoked, not expired, bound by a
  valid self-signature.
- **Certification**: a third-party signature (types 0x10–0x13) on a uid.
- **Trust root**: a certificate named in the configuration (`root_fpr`);
  the web starts there. There may be several.
- **Status** of a certificate, one letter of **CLUERB**, a vocabulary
  shared with the PGP ID applications (foodjis): the first that applies in
  the order B > R > E > U > L > C. **C**ertified, weighed by the trust
  one gives to each certifier from one's own certificate, implies Linked;
  it belongs to a person's keyring, and a server, which trusts nobody more
  than another, never gives it. A stored certificate is one of the five
  others, **LUERB**:
  - **B**roken: no live uid left, every one revoked by its holder (§ 3.1),
    or no longer in PGP ID format under `pgpid_only` (§ 3.2), e.g. its
    email uids all revoked;
  - **R**evoked by its holder (§ 5.2);
  - **E**xpired, by its own expiry or, without one, past `assumed_validity`
    (§ 5.2);
  - **U**nlinked, uncertified or unknown: not linked to a trust root, or
    not weighed yet -- a certificate that will be L or C reads U until the
    web is computed;
  - **L**inked to a trust root by a chain of at most `max_depth` valid
    certifications (§ 5.1).
- **Rules**: the configuration items that decide what a server keeps.

## 3. Certificates accepted

### 3.1 Always

- Version 4 keys; version 6 is prepared for (§ 3.5). Version 3 is refused.
- Every self-signature is verified cryptographically; a component without a
  valid binding self-signature is dropped; a certificate whose primary key has
  no valid self-signature is refused.
- Only the **latest** valid self-signature of each component is kept, and
  only its **latest** valid revocation by the holder, if any: a later one
  replaces it, even a soft one after a hard one, which the holder may want
  to soften. As for certifications (§ 3.3), a revocation dated more than
  two hours ahead of the server's clock is not kept: dated in the future,
  it would always pass for the latest. Once its date has come, it can be
  submitted again.
- A certificate whose fingerprint is on the **block list** (§ 3.4) is refused.
- A user ID holding a control character (U+0000 to U+001F, U+007F) is
  dropped, as one that is not UTF-8: it has no way into the store.
- A live certificate needs at least one live uid. Without one it is
  refused; a stored one whose holder revokes every uid becomes **Broken**
  (§ 2), whatever `pgpid_only`: kept as it is for `broken_retention`, a new
  uid mends it (§ 5.2).
- A live certificate may hold at most one live eid uid (§ 3.2): two eids
  name two holders. With more, it is refused; a stored one becomes
  **Broken**, whatever `pgpid_only`, until all but one are revoked: a
  certificate that changes hands revokes the previous eid uid when it gets
  the new one. An eid elsewhere than in a `UID:urn:eid:` uid (the former
  `(u4…)` in a uid with an address) is no eid: foocks ignores it.
- Sizes and counts, against flooding
  ([draft-dkg-openpgp-abuse-resistant-keystore-06] § 2.1, § 2.2, § 4.1):
  - `max_packet_size` (default 32 768 bytes): a larger signature is
    dropped; a larger uid or subkey, with its signatures; a larger primary
    key, the certificate refused. The draft says 8 383; 32 768 lets the
    post-quantum signatures of [RFC 9980] in from now on (SLH-DSA-SHAKE-256s:
    29 792 bytes, SLH-DSA-SHAKE-128f: 17 088, ML-DSA-87+Ed448: 4 741), so
    that accepting them will not mean raising it;
  - `max_attribute_size` (default 65 536 bytes) for user attributes;
  - `max_uids_per_cert` (default 32): past it the last go, revoked uids
    before live ones, never the eid uid, the primary uid, the last live
    `FN:` uid nor the last live uid with an email address, so that the cut
    never takes a certificate out of the PGP ID format (§ 3.2);
    `max_attributes_per_cert` (default 4); as in onak.
- SHA-1: `accept_sha1` (default `false`) accepts or refuses every SHA-1
  signature, whatever its date. No cut-off dates: the libraries' own
  (Sequoia: 2013 for certifications, 2023 for self-signatures; PGPainless:
  2013 for all) are arbitrary and invisible to the people concerned. On
  keys.foopgp.org in 2026-12, refusing SHA-1 costs no certificate and no user
  ID beyond what Sequoia's standard policy already refuses
  (eval/EVALUATION.md, round 5). MD5 and RIPEMD-160 are always refused.
- Weak keys, refused with no option: DSA, ElGamal, and RSA under 2048 bits.
  A certificate whose primary key is one of them is refused; a subkey that
  is one of them is dropped. On keys.foopgp.org in 2026-12: 3 certificates
  refused, 6 losing subkeys, none of them linked to the root.

### 3.2 PGP ID format

`pgpid_only` (default `false`) restricts foocks to certificates in PGP ID
format. It is an option, not the rule: on keys.foopgp.org in 2026-12, half of
the certificates the web of trust authenticates from the root are older
certificates without an eid uid (eval/EVALUATION.md). With `pgpid_only =
true`: one shape of certificate, an eid always present for the collision
checks. A certificate in PGP ID format has, live:

1. exactly one eid uid;
2. at least one uid carrying an email address;
3. a uid `FN:<name>`.

The eid itself is **not checked** beyond being a non-empty value after
`UID:urn:eid:`: today's eids start with `u4` or `u5`, and foocks must accept
the `u6`, `u7`… of tomorrow without a new version. A certificate that loses
one of the three (its email uids all revoked, say) is no longer in PGP ID
format; under `pgpid_only = true` a new one is refused, and a stored one
becomes **Broken** (§ 2): kept as it is, out of the web (it links nobody,
nobody links it), for `broken_retention`, then deleted (§ 5.2).

### 3.3 Where certifications are kept

Certifications are kept on every live uid, and any of them counts for
reachability, whatever the format of the certificate. Which uid a
certification must be on to count for a person is the client's rule, not
the server's: the PGP ID applications count only those on the eid uid.

A certification is kept when its issuer's certificate is on the server and
the signature verifies. One certification per issuer and uid: the latest
(a later revocation of it replaces it). A certification dated more than
two hours ahead of the server's clock is not kept: dated in the future,
it would always pass for the latest. Once its date has come, it can be
submitted again. The holder's revocations follow the same rules (§ 3.1).

A certification whose issuer is not on the server is kept **unverified** and
not counted for reachability. It is verified when the issuer's certificate
arrives, and dropped if it fails. If the issuer does not arrive within
`unlinked_retention` (§ 5.2) of the certification's arrival, the certification is
dropped.

The number of certifications per uid has a ceiling (`max_certs_per_uid`,
255). Past it, those whose issuer has the worst status go first: Broken,
Revoked, Expired (§ 2), then those whose issuer is absent, then
Unlinked, and Linked last; the oldest first among equals. A certification
that arrives is ranked with the others, so it may not be kept at all.
Certifications from throwaway keys are absent or Unlinked: however many
they are, they never push out the certifications of Linked issuers. A
revocation of a certification ranks as its issuer, like the certification
it replaces.

The ranking uses the statuses known when the certificate is judged; a
certification dropped is gone from the stored copy, until it is submitted
again. There is **no** ceiling on the size of a submission: the rules above
bound a certificate's size.

### 3.4 Block list

A file of fingerprints refused whatever they carry. onak's `blacklist`
option, renamed. Its first use was the "Evil32" set (2014): 24 000
certificates generated so that their 32-bit short key IDs collide with those
of real keys of the strong set, to show how unsafe short IDs are. onak ships
the list (`doc/evil32.blacklist`).

### 3.5 Versions and algorithms to come

Version 6 certificates ([RFC 9580]) and post-quantum algorithms
([RFC 9980]) are not accepted at first, but nothing in foocks
may assume version 4:

- fingerprints are of variable length (20 bytes in v4, 32 in v6), and so are
  key IDs and their derivation; the store, the indexes, the journal and HKP
  carry them as such;
- algorithms are numbers foocks does not interpret: it asks the signature
  library whether a signature verifies, and the library's support decides
  what is accepted (§ 12.1);
- a certification the library cannot verify because it does not know the
  algorithm is **not invalid**: it is kept unverified and not counted, like
  one whose issuer is absent (§ 3.3), and verified again when the library
  learns the algorithm;
- packets are kept whole: a field foocks does not understand is never
  rewritten or dropped;
- size thinking allows post-quantum material: an ML-DSA public key or
  signature is a few kilobytes, not a few hundred bytes.

Accepting v6 or a post-quantum algorithm is then a configuration and test
matter, plus what PGP ID decides for its own certificates.

## 4. Submission

`POST /pks/add` (HKP). The `keytext` may hold one armored block or several,
binary data, or a message (`BEGIN PGP MESSAGE`: compressed, literal data,
signed): every block is read, and a message gives the certificates its
literal data holds (the message's own signature is not needed: each
certificate is judged for itself). A submission holding secret key
material is refused whole (400), with a message saying why: sending a
secret key to a public server is an error its sender must learn of. At most 64 MB once unwrapped (a
decompression bomb is refused). For each certificate in the request:

1. parse; refuse what is malformed;
2. refuse block-listed fingerprints;
3. verify, clean and apply § 3;
4. merge with the stored copy (union of packets, then § 3 again: a stored
   copy is never replaced, only merged);
5. store, and write one journal line (§ 10).

The response says, per certificate, new / updated / unchanged / refused and
why. A certificate that is not linked is accepted: `unlinked_retention`
applies to it (§ 5.2).

## 5. Reachability and cleaning

### 5.1 Linked

A certificate is linked when it is a trust root, or when it carries a
kept certification (§ 3.3) issued by a live, linked certificate at depth
at most `max_depth - 1` (default `max_depth = 8`): the depth of a
breadth-first walk from the roots. It is kept up to date from what changed --
the certificates written or deleted, those whose expiry has passed -- so that
a submission costs what it touches, not the size of the store; the whole walk
is made again only when the roots, `max_depth` or `expired_certifiers_count`
change, and must always give the same depths.

### 5.2 Retention and deletion

The retentions apply at the cleaning runs only, never to a submission: a
certificate is accepted whatever they say, and `0` means deleted at the
next cleaning run.

- An Unlinked certificate is kept `unlinked_retention` (default 6 months)
  from its first submission. Unlinked at the end of it, it is deleted. Nobody is told: nothing shows that the addresses it carries
  belong to whoever sent it.
- A certificate that was linked and stops being so (its certifier revoked,
  a root removed) gets the same retention from that moment. The journal
  says so at the start and at the deletion (§ 10), for whoever tells its
  holder (§ 8).
- **Revoked certificates** stay served long enough for clients to learn the
  revocation: deleting one at once would hide it. A revoked certificate is
  kept for `revoked_retention` (default 1 year) after the revocation,
  stripped to its primary key, its revocation and the live uids that make
  the PGP ID format (eid, `FN:`, those carrying an address): no subkey, no
  attribute, no certification. Stripping does not break it.
- A certificate that names **no expiry** is lent one: `assumed_validity`
  (default 5 years, `0` none) from its creation. Past it, the certificate
  is Expired as if it had said so itself: out of the web, then deleted
  after `expired_retention`. Its holder renews it by giving it an expiry.
  A key server that never lets these go keeps strangers for ever: a key
  met once in 2009 still served in 2026, indistinguishable from the people
  the web vouches for today. What is served is the certificate as it is;
  only its status says Expired.
- **Expired certificates** are kept as they are, and served like any other,
  for `expired_retention` (default 2 years) after their expiry, linked or
  not; then deleted. A new self-signature that extends the expiry makes the
  certificate live again. While expired, its certifications do not count for
  reachability (§ 5.1 asks a live issuer), unless
  `expired_certifiers_count` (default `false`) is set: then the
  certifications it made before its expiry still count.
- **Broken certificates** (§ 3.1, § 3.2) are kept as they are for
  `broken_retention` (default 2 months) after they broke, then deleted;
  mending one (a new uid, a new email uid under `pgpid_only`, say) makes it
  Linked or Unlinked again.
- A deleted certificate is **forgotten**: no list of deleted fingerprints is
  kept. It may come back legitimately (a test entity put to use later, a
  holder who gets certified at last), and comes back as a new certificate,
  starting its retention anew.

### 5.3 Deletion by the holder

There is no request to delete a certificate (HKP has none, and foocks
adds none). A holder who wants theirs forgotten revokes it, or breaks it
(revokes every uid, § 3.1), or both, and publishes that: it is then deleted
at the end of `revoked_retention` or `broken_retention` (§ 5.2), here and
on every server that applies the same rules. The revocation is served in
the meantime, which is the point: it must reach those who hold the
certificate.

## 6. Lookup

HKP as in [draft-ietf-openpgp-hkp-01]: `op=get`, `op=index`, `op=vindex`,
with `options=mr`; 404 when nothing is found; CORS. `op=index` shows what
the holder asserts now: revoked user IDs are left out. `op=vindex` shows
everything, revoked user IDs flagged, and, in its text form, the
certifications of each user ID (issuer, date, revocation); the
machine-readable form has no record for them (§ 5.2 of the draft).

Without `options=mr`, `op=index` and `op=vindex` answer a browser with the
page of `key_index.html` (directive `templates`; empty: plain text, the
fastest): one card per certificate, its photos framed in the colour of its
status (§ 2) -- Linked sky blue, Unlinked
yellow, Expired orange, Revoked red, Broken deeper red --, the
fingerprint in two halves (a line each on a phone), and under each user ID
its self-signatures, set apart, then its certifications with the name of
each certifier the store holds. `op=photo&search=0x<fingerprint>&idx=N`
serves the JPEG of the certificate's user attribute N.
The rendering costs about 0.35 ms per certificate
(docs/IMPLEMENTATION.md). foocksd also serves the static pages (search,
PGP → vCard, EID; the questions people ask, the GDPR and how to have one's
data deleted among them, at `/faq.html`, with this server's durations read
from `/pks/conf`; this specification at `/spec.html`, its sections at
`#N.N`; directive `html`) at every path outside `/pks/<op>`:
`/pks/` is the search page, a directory answers its `index.html`, a path
with a component starting with a dot is 404 (§ 14). Every page, these and
the result page, ends with the same footer: the links between them, then
this server's name and software (`/pks/stats?keys=name,software`, which
does not read the store), with a link to the certificate of its admin when
`contact_fpr` names one.

Extension: **multi-search**, several certificates in one `op=get` (§ 6.3).

An answer to `op=get` carries `Last-Modified`: when the newest of the
certificates served last changed in the store, a judgement that changes
nothing leaving it as it was ([draft-ietf-openpgp-hkp-02] § 7.3).

`search=`, in this order:

1. `0x` and 16, 40 or 64 hexadecimal digits, in either case: a long key ID
   or a fingerprint, of a primary key or a subkey; nothing else is tried
   ([draft-ietf-openpgp-hkp-01] § 6.1.7.2: no text search after `0x`).
   `0x` and 8 digits, a short key ID (32 bits), is refused (400).
2. Text with an `@`: an email address, exact, case-insensitive. Found: that
   is the answer.
3. Otherwise, together:
   - a whole user ID, exact and case-sensitive: `FN:Jean Dupont` finds a
     name;
   - from 4 characters on, a part of an eid, case-sensitive, by a trigram
     index (`sRyUhEb` finds `u4sRyUhEbNU5…`).

   More than 64 certificates: 413, rather than a list cut anywhere: a
   part of an eid as common as `0000` must not list the holders of
   millions of u5.

`foocks get`, the admin's, looks everywhere by default: a key ID of any
length or a fingerprint, `0x` or not, and the text search; `--hkp`
answers as `search=` does.

Text searches are case-sensitive but for addresses, against the draft's
SHOULD NOT: an eid is base64url, where case counts, and an address, where
case does not in its domain, is the one search that ignores it.

Not now: VKS (keys.openpgp.org's API), WKD.

### 6.1 The server, read-only

Three paths outside the HKP ones ([draft-ietf-openpgp-hkp-01] § 4.1 leaves
`/pks/*` to implementations), JSON, with CORS:

- `GET /pks/conf`: the configuration, except what is secret or local (the
  file paths). `?keys=accept_sha1,max_depth` returns only
  those items.
- `GET /pks/stats`: the statistics (certificates by state, by version,
  linked by depth, submissions and deletions per day, peers and their
  last exchange). The path is the one [draft-ietf-openpgp-hkp-01] § 6.1.6
  recommends in place of the deprecated `op=stats`, which foocks keeps as an
  alias. `?keys=` filters as above.
- `GET /pks/log`: the journal, in the format of § 10.1. `?after=N`: the
  entries after sequence number N, oldest first -- what a program that
  follows the server asks. Otherwise newest first: `?from=` (default: now)
  and `?to=` (default: none), ISO 8601 dates, going back in time.
  `?minlvl=` (default `debug`: all): only the entries at that level or
  more serious (§ 10), by name or digit, `?minlvl=warning` or `?minlvl=4`.
  `?limit=` (default 500, also the maximum).
- `GET /pks/fingerprints`: the fingerprint tree (§ 6.2). `?status=1`: each
  entry listed with its status.

### 6.2 The fingerprint tree

Every certificate the server serves, by fingerprint, in a Merkle tree a
program can compare with its own copy without downloading everything: it
goes down only where a hash differs. The journal says what changes; the
tree says what is, whatever the journal no longer holds (§ 10: kept 3
years) -- for a follower that starts, or comes back after a long absence
(§ 9.3).

The tree has three levels of two hex digits, fixed: the root, 256 nodes
`AB`, 65 536 nodes `ABCD`, 16.7 million leaves `ABCDEF` -- about 60
certificates a leaf for a billion. v4 and v6 fingerprints share it.

- An **entry** is a certificate: its fingerprint (upper-case hex) and the
  SHA-256 of the copy served (lower-case hex), that is of the binary
  certificate `op=get` returns, armor removed.
- A **leaf** hashes the lines `<fingerprint> <sha256>\n` of its entries, in
  fingerprint order. A **node** above hashes the lines
  `<prefix> <count> <sha256>\n` of its children that are not empty, in
  prefix order; its count is the sum of theirs. An empty node has count 0
  and the hash of nothing (`e3b0c442…`). All hashes are SHA-256.
- `GET /pks/fingerprints[/AB[/CD[/EF]]]` answers a node, JSON:
  `{"format": 1, "journal", "first_seq", "last_seq"` (as `/pks/log`, at the
  time of the answer), `"prefix", "count", "sha256"`, and either
  `"children": [{"prefix", "count", "sha256"}…]` or, at a leaf or when the
  node holds no more than 1 000 certificates, `"entries":
  [{"fingerprint", "sha256"}…]` -- all those below it, which is how a small
  server answers in one request. The hash is the same either way: it is
  that of the fixed tree.
- With `?status=1`, each entry also carries `"status"`, its letter (§ 2),
  read at the time of the answer: it costs a look at each certificate's
  state, so it is asked for. It is not part of any hash: an expiry comes
  with time alone, and Linked or Unlinked changes with other certificates,
  while the copy served stays the same.

A program that has walked the tree reads the journal from the `last_seq`
the root gave: what changed while it walked is there.

`GET /pks/certs[/AB[/CD[/EF]]]` answers every certificate below a node,
when it holds no more than 5 000 (413 otherwise: ask the nodes below):
what a follower holding nothing there fetches in one request rather than
by hundreds with `op=get` -- 257 requests for a million certificates.
Binary by default, the copies served as they are stored: armor adds a
third and costs the server a pass over up to 5 000 certificates, for a
program that reads binary anyway. `?armor=1`: armored, for a person or a
program that wants text. `application/pgp-keys` either way: the type says
what the content is, not how it is written.

### 6.3 Multi-search

An extension to HKP: [draft-ietf-openpgp-hkp-01] has no way to ask for
several certificates at once, so a client refreshing fifty of them makes
fifty requests. With it, it makes one:

```
GET /pks/lookup?op=get&search=0x<id>&search=0x<id>&...[&options=mr]
```

at most 100 long key IDs or fingerprints, the limit stated by the header
field `X-HKP-Multi-Search: 100` on every answer to `op=get`, one armoured
block back. Its specification, enough to implement it as a server or as a
client, is a document of its own: [MULTI-SEARCH](docs/MULTI-SEARCH.md),
served by foocksd at `/multi-search.html`. Implemented by foocks and by
onak-foopgp on keys.foopgp.org; foodjis uses it. It is also proposed for
the draft (§ 15).

## 7. Storage

### 7.1 Index and backends

The **index** is always SQLite: every certificate as the rules left it,
its state, depth, first sight, every certification's verdict, issuer and
arrival, and what certificates are searched by (fingerprint and key ID of
every key, email address, whole user ID, eid with a trigram index of its
parts; the `FN:` names, for the certifiers shown). Every search goes through it,
whatever the backend: a certificate directory has no index but the
fingerprint, a keybox only key IDs and user IDs to scan.

A **backend** holds the certificates themselves, in a form other programs
read and write (`store = BACKEND:LOCATION`, § 11.1):

| Backend | Where | Index | Lock |
|---|---|---|---|
| `sqlite:PATH` (the default: `/var/lib/foocks/foocks.db`) | in the index | PATH | SQLite's |
| `certd:DIR` | Sequoia's pgp.cert.d ([draft-nwjw-openpgp-cert-d-00]): one binary certificate per file, `<2 hex>/<38 hex>` | `DIR/_foocks.sqlite` (§ 3.6 of the draft leaves `_` names to extensions) | flock(2) on `DIR/writelock` |
| `keybox:FILE` | GnuPG's keybox (`pubring.kbx`), version 1 blobs as GnuPG 2.4 writes them | `FILE.foocks.sqlite` | GnuPG's `FILE.lock` |

- Every write merges the backend's copy first (another program may have
  changed it), under the backend's lock, as the draft asks.
- **`foocks sync`** (and foocksd at start and at each cleaning run) reads the
  whole backend: what other programs added or changed is judged as a
  submission (§ 4); what they removed is removed from the index: an admin
  who deletes a certificate with gpg or sq means it.
- A backend used for the first time receives every certificate of the
  index.
- A backend that cannot hold a certificate as it is refuses it, and the
  submission fails (`pks/add`: a 5XX error) with the backend's message;
  nothing is changed to make it fit, and the index does not keep it
  either. A keybox cannot hold what GnuPG 2.4 cannot read: a certificate
  carrying a version 6 signature packet ("packet(2) with unknown version
  6"). It is a limit of that backend, not a rule of foocks: the other
  backends keep such certificates (§ 3.5).
- In a keybox, blobs that are not OpenPGP (gpgsm's X.509) are kept as
  they were.

### 7.2 Backends to come

| Backend | Use |
|---|---|
| flat git | certificates in git, one packet per line, readable diffs |
| keyboxd | GnuPG's store, through its daemon |
| db4 | onak's format, for migration: import first |

**Flat git.** The format studied in November (`flatpgp`): one line per packet,
`<kind> <readable fields> <base64 of the packet>`, canonical order (primary
and its direct signatures, uids and attributes, subkeys; components sorted by
bytes, signatures by creation time then bytes). A new certification adds one
line; two parallel ones merge with `merge=union` and a re-flatten. Sharded by
fingerprint so that a million files do not hurt git. The format gets its own
document.

## 8. Telling people

foocks sends no mail. What happens is in its journal (§ 10), served at
`/pks/log`; telling the people concerned (holders, admins) is the work of
another program that follows the journal: **foocks-mail**
(docs/foocks-mail.md). foocks needs no address, no key and no MTA for it,
and a server without foocks-mail loses only the notices.

A collision changes nothing to what is kept: the certificates involved are
accepted, and passed on like any other (§ 9.2).

## 9. Propagation

### 9.1 No authority over deletion

In a web of trust, no server has the standing to order the others to delete
a certificate. So deletions are **not** propagated: each server applies
its own rules; a holder's revocation (§ 5.3) travels as a submission.

### 9.2 Passing submissions on

The configuration lists the peers, by hand, one URL each:
`hkps?://<host>(:<port>)?`. A peer is its host name: the scheme and port
only say how to reach it (default ports 11371 for hkp, 443 for hkps,
[draft-ietf-openpgp-hkp-01] § 3). The server's own name, as its peers know
it, is `name`.

When a `POST /pks/add` **changes the store**, the
server passes it on **as received** (before its own cleaning: the peers'
rules may differ) to every peer not already listed in the request, with the
list `?peers=<host>,<host>,…` in the query string: the union of the list it
received, of its own peers, and of itself. A server that does not know the
mechanism ignores the parameter and simply applies the submission.

- **Loops end by themselves**: merging is idempotent, so a submission that
  was already applied changes nothing and is not passed on. The list only
  saves useless requests.
- **Each server applies its own rules** to what it receives. No rule
  compatibility between peers is needed. A server that refuses a submission
  does not pass it on: the admins build their mesh accordingly.
- **Machines, not services**: several machines answering for
  keys.foopgp.org each have their own name, and that is the name in their
  peers' lists; a name shared by several machines is in no list.
- Each peer has a **queue** in the store. An answer 2xx, or 4xx but 429
  (the peer refusing under its own rules), means delivered; 429, 5xx or no
  answer means later: 1 minute, doubling, at most 6 hours, as long as the
  next try falls within `peer_retry` (default 7 days) of the submission;
  then it is dropped. The journal says `passed-on` and `dropped`.
- **Catching up**: at start or reload, the server follows each peer
  (§ 9.3). What changes its store is passed on to its other peers, as any
  submission. A peer without a format-1 `/pks/log` (not foocks) is
  skipped. `prefixlog` ([draft-ietf-openpgp-hkp-01] § 5.1.6) cannot do
  this: it gives fingerprint prefixes, and a certificate cannot be fetched
  by prefix.
- Rate limits per client address (§ 12.2) apply before anything is passed
  on: one submission makes as many requests as there are peers.

There is no other rule for passing on: changed or new in the store after
cleaning and acceptance, it is passed on, as received (SHA-1 signatures
included, if any: each peer judges them).

Tried on 2026-12-04, by sending back to three public servers their own copy
of a certificate with `?peers=` added: Hockeypuck 2.2
(keyserver.ubuntu.com), Hockeypuck 2.4.1 (pgpkeys.eu) and keys.openpgp.org
answer as without the parameter (Hockeypuck: "ignored", nothing new), as
do onak (keys.foopgp.org) and keys.mailvelope.com. keys.mailvelope.com
sends its verification mail on **every** upload, even of a copy it already
has: a peer of that kind would mail the holder at each submission passed
on.

### 9.3 Following a server

How foocksd catches up with a peer, and how foocks-sync keeps a keyring as
a server serves it; any other program may do the same, from § 6.2 and
§ 10.1 alone.

1. Read `/pks/log?after=N`, N the last sequence number taken in (0 the
   first time).
2. If the journal is not the one followed (another `journal`: first time,
   or the server's index was made anew) or entries were deleted since N
   (`first_seq` > N + 1): walk the tree (§ 6.2) against the local one,
   going down only where a hash differs, and note the fingerprints whose
   `sha256` is not that of the local copy. Then read the journal from the
   root's `last_seq`.
3. Read the journal page after page; note each fingerprint whose entry
   carries a `sha256` that is not that of the local copy.
4. Fetch what was noted, 100 per `op=get` (multi-search, § 6.3), and take it in
   as a submission: judged by the local rules.
5. Keep the journal's identity and the last sequence number read.

The journal says `caught-up`, with how many certificates were fetched and
how many changed the store. Where nothing below a node of the tree is held
yet, the whole node is fetched at once (`/pks/certs`, § 6.2). A 429 (too
many requests) is waited out by foocks-sync: 30 s, doubling, 15 minutes at
most between tries.

### 9.4 foocks-sync

A command, in a package of its own, that keeps a store as a server serves
it: one run follows the server (§ 9.3) from where the last one stopped and
ends. Run as often as wanted, from cron. Its journal goes to syslog, not
to its store: nobody follows it; each entry at its level (§ 10), those
less serious than `log_level` left out. Its configuration is its own
(`/etc/foocks-sync/conf.d/`, or `~/.config/foocks-sync/conf.d/` for a user),
with the names of foocks's directives: `store` and the rules of § 3 and
§ 5.1 (`root_fpr`, `pgpid_only`, `accept_sha1`, the sizes, `blocklist`...);
`server` (the server followed) and `mode` are its own. A directive of
foocksd's alone (`listen`, `peer`, the retentions...) stops it, as foocks-sync
deletes nothing by itself.

- `mode = merge`, the default: what the server serves is added and merged,
  nothing is taken away. In a GnuPG keyring or a pgp.cert.d shared with
  other programs, the backend keeps the union of its copy and what the
  rules keep: the keyring's other certificates, its local signatures, every
  user ID stay. A user's `pubring.kbx` kept up to date from a key server:
  `store = keybox:~/.gnupg/pubring.kbx`.
- `mode = mirror`: the store becomes what the server serves. What the server
  no longer serves, or never served, is deleted -- the backend is read
  first, so that a keyring's own certificates are compared too. With the
  server's rules, the copy is exact: the same fingerprint tree, byte for
  byte.

## 10. Journal

foocks keeps its own journal, in the store, not through syslog: it serves it
(`/pks/log`, § 6.1) and deletes its entries after `log_retention` (default 3
months). One entry per event: submission (new / updated / unchanged / refused
+ reason / failed + the backend's message); collision, `email` or `eid`,
on two certificates whatever their status, with both of them and their
status (`email: <fingerprint> (L) with <fingerprint> (R)`), looked for
when a certificate changes or becomes Linked, one entry per pair, so that
whoever tells the holders (§ 8) can tell all of them; linked at depth N,
unlinked; broken (+ reason), mended; deletion by the rules (+ reason);
removal from the backend by another program; submission passed on to a
peer; catching up with a peer. Lookups are not journaled: the reverse proxy's access log has them. Certificates are
named by their fingerprints (v4 or v6) only: no user ID, no email address,
no client IP address. A forgotten certificate
(§ 5.2) loses its packets, not the trace of its fingerprint in the journal.

A fingerprint names a person's certificate: the journal is personal data
under the GDPR. The CNIL recommends keeping logs 6 months to 1 year, and up
to 3 years where it is justified and documented (deliberation 2021-122 of
2021-10-14). 3 months are enough here: a follower further behind, or a new
server, walks the fingerprint tree (§ 6.2, § 9.3), which lists every
certificate served, and needs no older entry. The journal holds
fingerprints and events only, nothing else of the person.

Every entry has a **level**, syslog's ([RFC 5424] § 6.2.1): 0 `emerg`,
1 `alert`, 2 `crit`, 3 `err`, 4 `warning`, 5 `notice`, 6 `info`, 7 `debug`;
the lower, the more serious. `error` and `warn` are taken for `err` and
`warning`.

| Level | Events |
|---|---|
| `err` | `failed` (the backend did not take the change) |
| `warning` | `collision` of two Linked certificates; `broken`; `dropped` |
| `notice` | `new`, `updated`, `refused`, `deleted`, `removed`, `linked`, `unlinked`, `mended`; any other `collision` |
| `info` | `unchanged`, `passed-on`, `caught-up` |

An `info` or `debug` entry never changes the copy served. `log_level`
(default `info`) is the least serious level kept: `notice` leaves out the
unchanged submissions, which make most of a busy server's journal. The
entries at `notice` or above are kept whatever it says: a follower needs
every change (§ 9.3).

### 10.1 Format of /pks/log

Format 1. Meant to be read by other programs, and to grow without
breaking them: **a program MUST ignore the events and the members it does
not know**. A change that would break a reader gets another format number.

```json
{"format": 1, "journal": "5f0c…", "first_seq": 1, "last_seq": 1093, "entries": [
  {"seq": 1092, "time": "2026-12-05T10:12:03Z", "event": "updated", "level": "notice",
   "fingerprint": "07B9…79F6", "status": "L", "sha256": "3055…aa9806", "detail": "…"},
  {"seq": 1093, "time": "2026-12-05T10:12:03Z", "event": "collision", "level": "warning",
   "fingerprint": "0BED…88F2", "status": "L", "sha256": "5731…d550",
   "kind": "email", "with": "0D39…489D", "with_status": "L", "detail": "email: …"}
]}
```

- `journal`: 32 hex digits drawn when the index was made. Another value
  means another journal, whose sequence numbers started again.
- `first_seq`: the oldest entry still kept (older ones are deleted after
  `log_retention`); `last_seq`: the newest ever written. 0 and 0: none.
- An entry: `seq` (increasing, never reused in a journal), `time` (UTC),
  `event`, `level` (its name, § 10), `fingerprint` (or `null`: an event about no one certificate),
  `status` (L, U, E, R or B, § 2, after the event; `null` when the certificate is
  not stored), `sha256` (of the copy served after the event, as in § 6.2;
  `null` when it is not served), `detail` (for people: never to be parsed).
- Events: `new`, `updated`, `unchanged`, `refused`, `failed` (a
  submission); `deleted` (by the rules), `removed` (from the backend, by
  another program); `linked`, `unlinked`; `broken`, `mended`; `collision`;
  `passed-on`, `dropped` (§ 9.2); `caught-up` (§ 9.3).
- Members of some events, as data: `reason`, a code -- `blocked`,
  `version`, `invalid`, `format`, `no-uid`, `eids` (`broken`); `revoked-retention`,
  `broken-retention`, `expired-retention`, `unlinked-retention`
  (`deleted`); `rejudged` (`updated` or `failed` with nothing submitted:
  an issuer arrived, or the rules changed). `kind` (`email` or `eid`),
  `with` and `with_status` (`collision`).
- With `?minlvl=`, or under a `log_level` above `info`, the sequence
  numbers of the entries returned have gaps; `first_seq` and `last_seq`
  are the journal's still. Entries written before foocks 0.0.4 got the
  level of their event; their collisions were all between Linked
  certificates.
- Every change of the copy served has its entry: the journal's last entry
  on a certificate carries its copy now. Entries written before foocks
  0.0.2 have no `status` nor `sha256`; a follower walks the tree first
  (§ 9.3) and does not need them.

## 11. Interfaces

- `foocksd`: the HTTP server (behind a TLS reverse proxy): HKP (§ 6), the
  read-only paths (§ 6.1), a cleaning run every `clean_period` (default 7
  hours) and at start; SIGHUP reloads the configuration.
- `foocks`: the command line — add, get, delete, clean, check (reachability
  of one certificate and why), import (from onak db4, from a keyring), export,
  conf (print the configuration, or the reference of every directive), peers.

### 11.1 Configuration

A directory, `/etc/foocks/conf.d/`: the files whose names end in `.conf`
are read in the byte order of their names (`000-default.conf`, then
`50-site.conf`…); the others (editor backups, `.dpkg-old`…) are ignored.
`--conf DIR` names another directory. foocks has a default for every
directive. The package installs `000-default.conf`: every directive, its
default and what it does, **all commented**, so that it changes nothing
(generated from the code: `foocks conf --reference`). An admin writes
their own files beside it.

Flat, no sections; one directive per line:

```
# a comment, on a line of its own
max_depth = 8
unlinked_retention = 6 months
root_fpr = 5A4C 3C2B EB86 516D 53BA  D6BF FE13 49E7 47CF 1896
peer = hkps://ram4.foopgp.org
peer += hkps://keys.example.org
```

- `directive = value` sets it; a later line replaces an earlier one, in the
  same file or a later file. For a list (`root_fpr`, `peer`,
  `blocklist`, `trusted_proxy`), `=` replaces the whole list, `+=` adds to
  it, and an empty value (`peer =`) empties it.
- Durations as date(1) writes them: `2 months`, `24 hours`,
  `1 hour 30 minutes`, `fortnight` (second, minute, hour, day, week,
  fortnight, month, year; a month is 30 days and a year 365 here).
- An unknown directive or a malformed value stops foocks, naming the file
  and the line: a typo must not pass for a default.
- The store is one line, `store = BACKEND:LOCATION`: every backend of § 7
  is local and needs a path only. A remote backend, if one comes, would
  take a URL on the same line (`store = postgresql://host:port/base`), and
  its secrets (password, token) a file of their own, named by a directive
  and readable by foocks alone: the configuration directory stays free of
  secrets.

`/pks/conf` (§ 6.1) serves the same directives as JSON, with the
description of each, except those that are secret or local (file paths).

## 12. Security

- Written in C (C17). It reads packets sent by anyone: the packet parser is
  fuzzed from the first commit (libFuzzer or AFL++), and the tests run under
  AddressSanitizer and UndefinedBehaviorSanitizer.
- **No home-made cryptography.** Signature verification, and the web of
  trust computations, by libraries chosen after evaluation (§ 12.1).
- Privilege separation: the process that reads network input cannot write
  the store directly. systemd hardening (no new privileges, read-only file
  system but the store, system call filter).
- Limits on request rate per client address (§ 12.2), and on request size
  at the HTTP level (a denial-of-service limit, not a certificate rule).

### 12.1 Libraries

**Decided (2026-12-03): Sequoia as packaged in Debian**, called from the C
code through a small Rust shim; it builds offline from trixie's packages
alone (eval/EVALUATION.md, round 3). Backend: OpenSSL (Debian ships it as
the `crypto-openssl` feature of `sequoia-openpgp`). Debian's `sequoia-wot`
is patched to force Nettle, which excludes OpenSSL in the same program; the
reachability of § 5.1 is our own walk and does not need it. Neither v6
nor post-quantum is needed now; what matters is that the path is open:
post-quantum ([RFC 9980]) is in Sequoia since 2.4.0, with the OpenSSL and
RustCrypto backends but not Nettle, and Debian testing has 2.4.2, unstable
2.5.1. Evaluation in eval/EVALUATION.md; what follows is the candidate list
it started from.

For signature verification and for web of trust computations
(reachability). Criteria: a C interface or one callable from C;
licence compatible with GPL-2.0-only; packaged in Debian; v6 and
post-quantum support, present or planned; speed on the ~1 000 certificates
of keys.foopgp.org; and the **same answers as foodjis and beedjis** on the
same keyring.

| Candidate | What it is | To check |
|---|---|---|
| Sequoia (`sequoia-openpgp`, `sequoia-wot`) | Rust; [RFC 9580] (v6); its web of trust engine is the one pgpainless-wot ports | Sequoia no longer has a C interface of its own: we would write a small Rust shim, or go through `sequoia-octopus-librnp`; licence (LGPL-2.0-or-later, to confirm) |
| librnp (RNP, Thunderbird's library) | C interface; `librnp0` 0.17.1 in Debian trixie; BSD-2-Clause | v6 and post-quantum are build options: is Debian's build made with them; no web of trust: reachability would be ours |
| GnuPG | what foodjis on the desktop uses, through pgpid (pgpid runs `gpg` and reads its colon output; `pgpid trustdb` sets the anchors) | a `gpg` process per request and one trustdb per home do not fit a server; but its trust model (`--trust-model pgp`, depth, ownertrust) is the reference foodjis desktop users see |
| pgpainless-wot | what foodjis on Android and beedjis use (Java, on Bouncy Castle) | Java cannot sit in a C server, and Apache-2.0 code cannot be copied into GPL-2.0-only; what we take is the **behaviour**: same test keyrings, same expected answers |

From our own code, **pgpid** (C) brings a packet reader (`packets.c`) and
the eid handling (`eid.c`), with no cryptography in them: it leaves
verification to `gpg`. We wrote it, under GPL-3.0-only: we can
relicense the parts we take into foocks under GPL-2.0-only. And the rules
learned on foodjis for Android carry over as tests: count only the paths
whose target is the certificate asked about (pgpainless-wot also answers for a
copied uid on another certificate), and drop a uid that is not UTF-8 rather
than the whole certificate.

### 12.2 Request rate

foocks limits the requests of each client address itself, in memory, so as
not to depend on fail2ban (which could not do it from foocks' journal
anyway: it holds no client address). A table of recent addresses, each with
its count over a sliding window; past the limit, `429 Too Many Requests`
with `Retry-After`. Entries expire with the window, so the table stays small.

- `rate_post`: POST requests (`/pks/add`), default 120 per
  15 minutes.
- `rate_get`: GET requests (lookups, `/pks/conf`, `/pks/stats`, `/pks/log`),
  default 600 per 15 minutes. With multi-search (§ 6.3), one request may
  fetch up to 100 certificates.
- IPv6 addresses are counted by /64 prefix: a single host commonly has a
  whole /64.
- The configured peers (§ 9.2), by the addresses their names resolve to,
  are not limited: they pass on what their own clients sent.
- Behind a reverse proxy, the client address is read from
  `X-Forwarded-For` only when the request comes from a configured proxy
  address (`trusted_proxy`, the loopback by default).

A guide for fail2ban, on the proxy's access log, comes with the package for
those who want a second line.

## 13. Not taken from onak

Version 3 keys; onak's synchronisation (keyd, mail-based `syncsites`). Kept and improved: the journal,
the block list, multi-search.

## 14. Licence and deployment

- **GPL-2.0-only**, like onak, so that onak's code can be reused where it
  helps. Once foocks stands, we ask onak's author for permission to move it
  to GPL-3.0-only.
- Tried on ram4.foopgp.org as **keydev.foopgp.org**, with a copy of
  keys.foopgp.org's certificates imported.

## 15. Open questions

1. When to accept version 6 and post-quantum certificates (§ 3.5).
2. Send the HKP patch to the draft's editor (waiting since 2026-10-02):
   multi-search (§ 6.3), shown by foocks and onak, among our proposals.
3. Ask onak's author for the move to GPL-3.0-only (§ 14).

## References

- [RFC 2119] Key words for use in RFCs to indicate requirement levels.
- [RFC 4880] OpenPGP Message Format.
- [RFC 5424] The Syslog Protocol.
- [RFC 9580] OpenPGP (version 6 keys).
- [RFC 9980] Post-Quantum Cryptography in OpenPGP.
- [draft-ietf-openpgp-hkp-01] OpenPGP HTTP Keyserver Protocol (the version
  this specification was written against), and
  [draft-ietf-openpgp-hkp-02], its next version.
- [draft-dkg-openpgp-abuse-resistant-keystore-06] Abuse-Resistant OpenPGP
  Keystores.
- [draft-foopgp-openpgp-vcard-01] vCard properties in OpenPGP user IDs.
- [draft-nwjw-openpgp-cert-d-00] Shared PGP Certificate Directory.
- [MULTI-SEARCH] Multi-search: several certificates in one HKP `op=get`
  (§ 6.3).

[RFC 2119]: https://www.rfc-editor.org/rfc/rfc2119
[RFC 4880]: https://www.rfc-editor.org/rfc/rfc4880
[RFC 5424]: https://www.rfc-editor.org/rfc/rfc5424
[RFC 9580]: https://www.rfc-editor.org/rfc/rfc9580
[RFC 9980]: https://www.rfc-editor.org/rfc/rfc9980
[draft-ietf-openpgp-hkp-01]: https://datatracker.ietf.org/doc/html/draft-ietf-openpgp-hkp-01
[draft-ietf-openpgp-hkp-02]: https://datatracker.ietf.org/doc/html/draft-ietf-openpgp-hkp-02
[draft-dkg-openpgp-abuse-resistant-keystore-06]: https://datatracker.ietf.org/doc/html/draft-dkg-openpgp-abuse-resistant-keystore-06
[draft-foopgp-openpgp-vcard-01]: https://foopgp.org/documents/en/draft-foopgp-openpgp-vcard-01.txt
[draft-nwjw-openpgp-cert-d-00]: https://datatracker.ietf.org/doc/html/draft-nwjw-openpgp-cert-d-00
[MULTI-SEARCH]: docs/MULTI-SEARCH.md
