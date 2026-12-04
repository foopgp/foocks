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
3. Configuration (`/etc/foocks.ini`), SQLite store, `foocks` command
   (import, show, clean).
4. `foocksd`: HKP lookup and submission (libmicrohttpd), multi-search.
5. Cleaning runs, grace periods and retention, journal.
6. Mail (§ 8), deletion by the holder (§ 5.3), other storage backends.
7. Debian packaging; keydev.foopgp.org.

## Where it stands

Steps 1 and 2 are done: `sq/`, `src/rules.c`, `src/reach.c`, and their
tests (`ctest`). Known limits, to lift with the store (step 3):

- the ring is in memory and searched linearly; the walk of § 5.1 looks at
  every candidate at each step;
- an issuer is found by its primary key only: a certification made with a
  subkey counts as from an absent issuer;
- the grace periods need arrival times, which the store will keep: an
  unverified certification is kept for now, never dropped for its age.

## Building

CMake, as onak. The Rust part is built by cargo, offline, from the crates
Debian packages (`librust-sequoia-openpgp-dev` and its dependencies, through
`/usr/share/cargo/registry`), and linked statically into the C programs.
