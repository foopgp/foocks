# foocks — implementation notes

How the code is cut, and why. SPEC.md says what foocks does; this file says
where it is done.

## Two languages, one line between them

- **Rust, `sq/`**: what the packets say. Parse, verify signatures, merge two
  copies of a certificate, rebuild a certificate from the parts the C side
  keeps, serialize. It is a thin layer over Sequoia (SPEC § 12.1) and takes
  no decision of foocks' own.
- **C, `src/`**: every rule of SPEC.md. Which uids and certifications are
  kept (PGP ID format, eid uid, issuers, ceilings), reachability, grace
  periods, retention, the store, HKP, the journal, the mail.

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
6. Mail (§ 8), deletion by the holder (§ 5.3), other storage backends.
7. Debian packaging; keydev.foopgp.org.

## Where it stands

Done: `sq/`; `src/rules.c`, `src/reach.c` (§ 3, § 5.1); `src/conf.c`
(§ 11.1); `src/store.c`, SQLite (§ 4, § 7): a submission is merged with
the stored copy, judged with its issuers brought from the store, rebuilt
and written with every certification's verdict, issuer and arrival time;
an arrival has the certifications that waited for it judged again;
reachability is recomputed from the stored verdicts. `src/backend.c`: the certificates in the index, in a pgp.cert.d or in a
GnuPG keybox, shared with sq and gpg (SPEC § 7.1). `foocks conf`,
`import`, `get`, `sync`. Tests: `ctest` (rules, store, configuration, the C
interface, the backends with gpg and sq), on the test keyring.

On keys.foopgp.org's 131 certificates, the store and the rules in memory
give the same answers (126 accepted, 628 certifications counted, the same
depths); importing takes 2.3 s, importing again changes nothing.

Not yet: the grace periods and retentions (cleaning, § 5.2), the
stripping of revoked certificates, the journal (§ 10), `foocksd` (HKP),
the mail, the holder's deletion, propagation; an issuer found by a subkey.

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

## Building

CMake, as onak. The Rust part is built by cargo, offline, from the crates
Debian packages (`librust-sequoia-openpgp-dev` and its dependencies, through
`/usr/share/cargo/registry`), and linked statically into the C programs.
