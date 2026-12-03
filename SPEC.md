# foocks — specification

**foocks** (*certificate and key server*) is the key server of the PGP ID web
of trust. It replaces onak-foopgp, which runs keys.foopgp.org; it is tried on
keydev.foopgp.org first.

Status: **draft 0.2, 2026-12-03.** Nothing here is implemented. Sections
marked *Open* wait for a decision; the list is gathered in § 15.

Key words MUST, SHOULD and MAY are used as in RFC 2119.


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
  its trust roots, after a grace period for newcomers;
- may be restricted to the PGP ID certificate format (§ 3);
- writes a journal of what it receives and what becomes of it, and mails the
  people concerned when something needs their attention, always signed and
  always encrypted;
- runs as a cluster of servers sharing the same rules (§ 9).

## 2. Terms

- **Certificate**: an OpenPGP transferable public key (RFC 4880 § 11.1).
- **eid uid**: a user ID of the form `UID:urn:eid:<eid>` (PGP ID convention,
  [draft-foopgp-openpgp-vcard-00]).
- **Live** (uid, subkey, certificate): not revoked, not expired, bound by a
  valid self-signature.
- **Certification**: a third-party signature (types 0x10–0x13) on a uid.
- **Trust root**: a certificate named in the configuration; the web starts
  there. There may be several.
- **Reachable**: linked to a trust root by a chain of at most `max_depth`
  valid certifications (§ 5).
- **Rules**: the configuration items that decide what a server keeps (§ 9.2).
- **Cluster**: servers that synchronise with one another because their rules
  are compatible.

## 3. Certificates accepted

### 3.1 Always

- Version 4 keys. Version 3 is refused. *Open:* version 6 (RFC 9580); PGP ID
  stays in v4 for now.
- Every self-signature is verified cryptographically; a component without a
  valid binding self-signature is dropped; a certificate whose primary key has
  no valid self-signature is refused.
- Only the **latest** valid self-signature of each component is kept (plus
  revocations).
- A certificate whose fingerprint is on the **block list** (§ 3.4) is refused.

### 3.2 PGP ID format

A certificate in PGP ID format has, live:

1. exactly one eid uid;
2. at least one uid carrying an email address;
3. a uid `FN:<name>`.

*Open — JJB is considering making this mandatory rather than an option.*
Mandatory would simplify the implementation (one shape of certificate, one
place for certifications, eid always present for the collision checks); an
option keeps foocks usable as a general key server. This draft writes the
option `pgpid_only` and marks the places a mandatory format would simplify
with **[PGPID]**.

### 3.3 Where certifications are kept

With `pgpid_only`, certifications are kept **only on the live eid uid**;
those on other uids are dropped. Without it, on every live uid. **[PGPID]**

A certification is kept when its issuer's certificate is on the server and
the signature verifies. One certification per issuer and uid: the latest
(a later revocation of it replaces it).

A certification whose issuer is not on the server is kept **unverified** and
not counted for reachability. It is verified when the issuer's certificate
arrives, and dropped if it fails. If the issuer does not arrive within
`grace_period` (§ 5.2) of the certification's arrival, the certification is
dropped.

The number of certifications per uid has a ceiling (`max_certs_per_uid`,
512 as in onak-foopgp); past it, the oldest go first. There is **no** ceiling
on the size of a submission: the rules above bound a certificate's size.

### 3.4 Block list

A file of fingerprints refused whatever they carry. onak's `blacklist`
option, renamed. Its first use was the "Evil32" set (2014): 24 000
certificates generated so that their 32-bit short key IDs collide with those
of real keys of the strong set, to show how unsafe short IDs are. onak ships
the list (`doc/evil32.blacklist`).

## 4. Submission

`POST /pks/add` (HKP). For each certificate in the request:

1. parse; refuse what is malformed;
2. refuse block-listed fingerprints;
3. verify, clean and apply § 3;
4. merge with the stored copy (union of packets, then § 3 again: a stored
   copy is never replaced, only merged);
5. store, and write one journal line (§ 10).

The response says, per certificate, new / updated / unchanged / refused and
why. A certificate that is not reachable is accepted: it enters its grace
period (§ 5.2).

## 5. Reachability and cleaning

### 5.1 Reachable

A certificate is reachable when it is a trust root, or when it carries a
kept certification (§ 3.3) issued by a live, reachable certificate at depth
at most `max_depth - 1` (default `max_depth = 8`). Computed as a breadth-first
walk from the roots, after each change that can alter it, and in full at each
cleaning run.

*Open — credibility.* As in beedjis, a certifier's word may be worth more or
less: credibility notes given by the trust roots (`full`, `marginal`,
`never`). A certified person who certifies a certificate not controlled by its
holder should lose credibility, so that their certifications stop carrying
others. To be designed with the beedjis weights, not before.

### 5.2 Grace period and deletion

- A certificate first seen unreachable has a grace period (`grace_period`,
  default 2 months) from its first submission. Unreachable at the end of it,
  it is deleted. Nobody is told: nothing shows that the addresses it carries
  belong to whoever sent it.
- A certificate that was reachable and stops being so (its certifier revoked,
  a root removed) gets the same grace period from that moment; its holder is
  told, by encrypted mail (§ 8), at the start and before deletion.
- **Revoked certificates** stay served long enough for clients to learn the
  revocation: deleting one at once would hide it. A revoked certificate is
  kept, stripped to primary key + revocation + eid uid, for
  `revoked_retention` (default 1 year) after the revocation.
- Each server remembers, **locally**, the fingerprints it deleted and when
  their grace period started. A peer may send such a certificate back
  (§ 9): it does not start a new grace period. This memory is not sent to
  anyone.

### 5.3 Deletion by the holder

The holder of a certificate may ask for its deletion with a request signed
by that certificate. HKP has no delete, so foocks adds `POST /pks/delete`,
carrying a signed statement naming the fingerprint and a date; it is refused
when older than a few minutes. *Open:* the exact statement format.

This is not a propagated deletion (§ 9.1): the authority is the holder's
signature, which every server of the cluster can check for itself. The
request is passed to the peers like a certificate, and each applies it.

## 6. Lookup

HKP as in [draft-ietf-openpgp-hkp-01]: `op=get`, `op=index`, `op=vindex`,
with `options=mr`; 404 when nothing is found; CORS.

Extension: **multi-search**, as deployed on keys.foopgp.org: up to 100
`search=0x…` (key ID or fingerprint, not text) in one `op=get`, one armoured
block in return, header `X-HKP-Multi-Search: 100` on every get. Proposed to the
draft's editor, not yet sent (see § 15).

Text search: by email address (exact, case-insensitive), by eid, by name
(`FN:`). Short key IDs (32 bits) are refused.

Not now: VKS (keys.openpgp.org's API), WKD.

## 7. Storage

### 7.1 Backend interface

Storage goes through one interface (C function table), so that backends can
be added without touching the rest:

- get by fingerprint, by key ID, by text (email, eid, name);
- store (merge is done above the backend), delete;
- iterate over all certificates (cleaning, synchronisation);
- per-certificate metadata: first seen, reachable since / unreachable since,
  last change.

Indexes and metadata a backend cannot hold (a flat file tree has no index)
live in a SQLite side file, rebuilt from the certificates when lost.

### 7.2 Backends

| Backend | Use | Priority |
|---|---|---|
| SQLite | default | first |
| flat git | certificates in git, one packet per line, readable diffs | second |
| pgp.cert.d | Sequoia's store ([draft-nwjw-openpgp-cert-d-00]): binary certificate per file, `<2 hex>/<38 hex>` | later |
| keyboxd | GnuPG's store, through its daemon | later |
| db4 | onak's format, for migration | import first, read-write if needed |

**Flat git.** The format studied in November (`flatpgp`): one line per packet,
`<kind> <readable fields> <base64 of the packet>`, canonical order (primary
and its direct signatures, uids and attributes, subkeys; components sorted by
bytes, signatures by creation time then bytes). A new certification adds one
line; two parallel ones merge with `merge=union` and a re-flatten. Sharded by
fingerprint so that a million files do not hurt git. The format gets its own
document.

## 8. Mail

Every mail foocks sends is **signed**, with a signing-only subkey (usage `S`,
not `C`) whose secret part is given in the configuration, and **encrypted**
to its recipients. A recipient without a usable encryption key gets nothing.
Nothing is sent where the holder is in doubt.

| Event | To |
|---|---|
| Email collision: one address on certificates with different eids | admins; holders of the **reachable** certificates involved |
| A reachable certificate becomes unreachable; and before its deletion | its holder |
| Deletion at the holder's request | its holder (confirmation) |
| Periodic summary (§ 10) | admins |

Only that collision triggers mail for now. This is the part of foocks that
will change most, with what we meet in practice; new cases come as new rows
here.

A certificate in such a situation is **not propagated** to the peers (§ 9.3)
until the situation is resolved: a server does not spread what it is warning
about.

Admins are a list of certificates in the configuration (encryption needs
certificates, not addresses). Rate limit per recipient. Mail goes through
the local MTA; SPF, DKIM and DMARC as in onak-foopgp's `doc/MAIL`.

## 9. Cluster

### 9.1 No authority over deletion

In a web of trust, no server has the standing to order the others to delete
a certificate. So deletions are **not** propagated. Each server applies its
rules; servers that apply the same rules reach the same result; a server only
synchronises with servers whose rules are compatible.

### 9.2 Rules

The rules are the configuration items that decide what is kept: trust roots,
`max_depth`, `grace_period`, `pgpid_only`, `max_certs_per_uid`,
`revoked_retention`, the block list. Their canonical form is hashed; the hash
is published (`/pks/rules`, with the rules themselves) and compared when two
servers pair.

**Compatible** is not identical: there is a tolerance, decided rule by rule.
Each rule is marked as *binding* (it must be equal on both servers) or not.
A different grace period, for instance, does not break compatibility: one
server deletes sooner, the other keeps a little longer, and neither sends
the other what its own rules would refuse. First proposal, to be revised as
cases arise:

| Rule | Binding |
|---|---|
| trust roots | yes |
| `pgpid_only` | yes |
| `max_depth` | yes |
| block list | yes |
| `max_certs_per_uid` | no |
| `grace_period` | no |
| `revoked_retention` | no |

The hash covers the binding rules only.

### 9.3 Synchronisation

Merging is commutative, so servers only exchange certificates: each sends
what changed since the peer's last visit, the receiver submits it to itself
(§ 4). Certificates under a collision warning (§ 8) are held back. A certificate deleted by a server's own rules and sent back by a peer
is handled by § 5.2 (local memory). *Open:* the transport — a "changes since"
feed over HTTPS between peers, or git fetch between flat git backends, or
both.

## 10. Journal and reports

One line per event, as in onak-foopgp's journal (`doc/JOURNAL`), extended to:
submission (new / updated / unchanged / refused + reason), collision,
reachability change, deletion (+ reason), mail sent (kind, recipient
fingerprint), synchronisation with a peer. No email address and no client IP
address in the journal.

A summary to the admins every `report_period` (default 7 days).

## 11. Interfaces

- `foocksd`: the HTTP server (behind a TLS reverse proxy).
- `foocks`: the command line — add, get, delete, clean, check (reachability
  of one certificate and why), import (from onak db4, from a keyring), export,
  rules (print, hash), peers.
- Configuration: one file, `/etc/foocks.ini`.

## 12. Security

- Written in C (C17). It reads packets sent by anyone: the packet parser is
  fuzzed from the first commit (libFuzzer or AFL++), and the tests run under
  AddressSanitizer and UndefinedBehaviorSanitizer.
- **No home-made cryptography.** Signature verification by a library.
  Candidate: **librnp** (RNP's C API; `librnp-dev` 0.17.1 in Debian trixie);
  `sequoia-octopus-librnp` offers the same API on Sequoia. To evaluate first
  against PGP ID certificates.
- Privilege separation: the process that reads network input cannot write
  the store directly. systemd hardening (no new privileges, read-only file
  system but the store, system call filter).
- Limits on request rate per client address, and on request size at the
  HTTP level (a denial-of-service limit, not a certificate rule).

## 13. Not taken from onak

Version 3 keys; onak's synchronisation (keyd, mail-based `syncsites`). Kept and improved: the journal, the reports,
the block list, multi-search.

## 14. Licence and deployment

- **GPL-2.0-only**, like onak, so that onak's code can be reused where it
  helps. Once foocks stands, we ask onak's author for permission to move it
  to GPL-3.0-only.
- Tried on ram4.foopgp.org as **keydev.foopgp.org**, with a copy of
  keys.foopgp.org's certificates imported.

## 15. Open questions

1. PGP ID format: option, or mandatory (§ 3.2).
2. Version 6 certificates (§ 3.1).
3. Credibility notes (§ 5.1), with beedjis.
4. Deletion by the holder: statement format (§ 5.3).
5. Synchronisation transport (§ 9.3).
6. Signature library: librnp, after evaluation (§ 12).
7. Send the multi-search proposal and the HKP patch to the draft's editor
   (waiting since 2026-10-02).
8. Ask onak's author for the move to GPL-3.0-only (§ 14).

## References

- [RFC 4880] OpenPGP Message Format.
- [RFC 9580] OpenPGP (version 6 keys).
- [draft-ietf-openpgp-hkp-01] OpenPGP HTTP Keyserver Protocol.
- [draft-foopgp-openpgp-vcard-00] vCard properties in OpenPGP user IDs.
- [draft-nwjw-openpgp-cert-d-00] Shared PGP Certificate Directory.
