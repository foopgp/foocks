# Test keyring

One certificate per rule of SPEC.md (§ 3, § 5.1), with the answer foocks
must give, for `pgpid_only = false` and `pgpid_only = true`. Every name and
address is made up (`example.org`); the eids start with `u4TEST`.

| File | What |
|---|---|
| `keyring.pgp` | the certificates, binary |
| `late.pgp` | GHOST, the issuer of UNK's certification, to submit after the rest |
| `expected.tsv` | label, fingerprint, version, expected answer for each `pgpid_only` value, case |
| `blocklist.txt` | the block list (§ 3.4): BLOCK's fingerprint |
| `secrets.pgp` | the secret keys, **for tests only**: to make new certifications, revocations and signed deletion requests (§ 5.3) |
| `gen/` | the generator (Sequoia, OpenSSL backend), and `gen/weak.pgp`: the weak keys, made with GnuPG since Sequoia does not make them (secret keys, test only) |
| `check.py` | a model of the rules in Python, run on what a signature library says of the keyring |

Trust roots: R1 and R2. `max_depth`: 8. The other options at their default
(`accept_sha1 = false`, `expired_certifiers_count = false`).

An answer is a depth (`0` for a root), `unlinked`, `revoked` (kept
stripped, § 5.2), `expired` (kept as it is, § 5.2), or `refused` (not stored).

## Cases

| Label | Case | `false` | `true` |
|---|---|---|---|
| R1, R2 | trust roots | 0 | 0 |
| A, B | chain from R1, on the eid uid | 1, 2 | 1, 2 |
| H1…H9 | chain from R2 | 1…8, H9 unlinked | same |
| LEG, LEGB | legacy uid `Name (u4=…) <address>`, no eid uid | 1, 2 | refused |
| P | PGP ID; R1 certified its email uid only | 1 | 1 |
| ISO | PGP ID, no certification | unlinked | unlinked |
| REVCER | revoked by its holder | revoked | revoked |
| X | certified only by REVCER | unlinked | unlinked |
| EXPC | expired | expired | expired |
| Y | certified by EXPC while it was valid | unlinked | unlinked |
| Z | R1's certification, revoked by R1 | unlinked | unlinked |
| UNK | issuer absent (GHOST) | unlinked, 2 after `late.pgp` | same |
| TWOEID | two live eid uids | refused | refused |
| EIDREV | eid uid revoked | unlinked | refused |
| NOFN | no `FN:` uid | 1 | refused |
| COLL1, COLL2 | same email address, two eids: collision mail (§ 8) | 1 | 1 |
| U6 | eid of a future form (`u6…`) | 1 | 1 |
| NUL | an extra uid holding a NUL byte, dropped | 1 | 1 |
| BADSIG | R1's certification does not verify | unlinked | unlinked |
| SHA1 | R1's certification uses SHA-1, made in 2026 | unlinked | unlinked |
| PQ6 | version 6, ML-DSA-65+Ed25519 | refused | refused |
| PQV4 | certified only by PQ6 | unlinked | unlinked |
| BLOCK | block-listed | refused | refused |
| WEAKDSA | DSA primary key, ElGamal subkey | refused | refused |
| WEAK1024 | RSA 1024 primary key | refused | refused |
| WEAKSUB | Ed25519, with an RSA 1024 subkey (dropped) beside a Cv25519 one | 1 | 1 |
| MANYUID | 43 uids: 32 kept, its eid uid among them | 1 | 1 |
| BIGUID | a uid of 40 000 bytes, over `max_packet_size`: dropped | 1 | 1 |
| MANYUAT | 6 user attributes: 4 kept | 1 | 1 |
| BIGUAT | a user attribute of 70 000 bytes, over `max_attribute_size`: dropped | 1 | 1 |

`revs/` (made by `revs/make.sh` with sq): ISO with several revocations by
its holder (`revs.pgp`), its address uid revoked on 2026-02-01, 03-01, 04-01
and 2036-01-01, its `FN:` uid on 2036-01-01 only, its subkey on 2026-02-01
and 03-01. Kept (§ 3.1): the 2026-04-01 one of the address uid and the
2026-03-01 one of the subkey; the `FN:` uid stays live.

`nouid/` (made by `nouid/make.sh` with sq): ISO with every user ID
revoked (`1-revoked.pgp`: Broken, `no-uid`, whatever `pgpid_only`; new,
refused), then with a new one (`2-mended.pgp`: mended, unlinked).

`twoeid/` (made by `twoeid/make.sh` with sq): ISO given a second eid uid
(`1-two.pgp`: Broken, `eids`, whatever `pgpid_only`; new, refused), then
with the first one revoked (`2-mended.pgp`: mended, unlinked), as when a
certificate changes hands.

`ceiling/` (made by `ceiling/make.sh` with sq): ISO's eid uid certified
by issuers of every status, Broken to Linked, and by R2 three hours ahead
(`iso.pgp`), for the ceiling per uid (§ 3.3).

## Checking a library

```
eval/rnp_bench tests/keyring/keyring.pgp > rnp.tsv
python3 tests/keyring/check.py rnp.tsv
cat tests/keyring/keyring.pgp tests/keyring/late.pgp > all.pgp
eval/rnp_bench all.pgp > rnp-all.tsv
python3 tests/keyring/check.py rnp-all.tsv --late
```

Same with `eval/sq-bench`. On 2026-12-03, Sequoia 2.5.1 gives every
expected answer; librnp 0.17.1 fails on Z (eval/EVALUATION.md, round 4).

## Regenerating

The keys are random: regenerating changes every fingerprint, and
`expected.tsv` with them. Regenerate only when a case is added or changed,
and commit all the files together.

```
cd tests/keyring/gen && cargo run --release -- ..
```
