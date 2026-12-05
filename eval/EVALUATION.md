# Evaluation of OpenPGP libraries for foocks

2026-12-03. SPEC.md § 12.1. The scripts are in this directory; the keyring
is not (it holds people's names and addresses).

## Corpus

The certificates of keys.foopgp.org on 2026-12-03, read from onak's
database files (`db5.3_dump`, read-only): **131 certificates**, 2.9 MB.
Primary key algorithms: EdDSA 86, RSA 43, DSA 1, ECDSA 1.

## What was run

| Tool | Version | What it computes |
|---|---|---|
| `rnp_bench.c` | librnp 0.17.1 (Debian trixie, Botan 2.19.5) | per certificate: validity; per uid: validity, revocation; per third-party certification: verdict |
| `sq-bench` | sequoia-openpgp 2.x (crates.io), pure-Rust crypto backend | the same, same TSV |
| `reach.py` | — | from either TSV: PGP ID format (§ 3.2) and reachability (§ 5.1) from a root, depth 8, through valid certifications on the live eid uid |
| `sq pki identify` | sq 1.3.1 (Debian) | sequoia-wot's authentication from the same root |
| `gpg --trust-model pgp` | GnuPG (Debian) | GnuPG's validity, the root alone ultimately trusted |

Root: the certificate of the server's maintainer.

## Results

### Signature verification

Every certification both libraries see gets the **same verdict**, except:

- **RSA keys over 4096 bits** (two issuers, 5120 and 8192 bits, 41
  certifications): the pure-Rust backend refuses them. An artefact of that
  backend (the `rsa` crate's size limit), not of Sequoia; Debian's Sequoia
  uses Nettle. To recheck with Nettle or OpenSSL.
- **SHA-1**: Sequoia's standard policy rejects SHA-1 binding signatures made
  after 2023-02-01 (4 certificates invalid for Sequoia, valid for RNP; 31
  certifications). RNP is more lenient. Both policies are configurable:
  foocks must choose its own (§ 15).

Counting differences that are not verdicts: RNP lists user attributes
(photos) with the uids, Sequoia apart; RNP lists certification revocations
with the certifications; Sequoia drops at parse time the 4 certifications
RNP finds invalid.

Third-party certifications: 4 444 in all, **3 668 (83 %) from issuers that
are not on the server**, 772 valid, 4 invalid. § 3.3 (drop after the grace
period) would remove most of the stored certifications.

Time for the whole keyring, load + full verification: RNP 3.2 s, Sequoia
1.2 s. Either is fine at this size; foocks verifies only what changes.

### PGP ID format and reachability

Both libraries give **the same result**:

- 25 certificates in PGP ID format (of 131);
- 47 valid certifications on live eid uids between them;
- **16 reachable** from the root: the root, 12 at depth 1, 3 at depth 2;
- so 9 PGP ID certificates, and the 106 others, would be deleted after the
  grace period under the current rules.

### Web of trust engines, same root

| Depth (reachability) | Certificates | sequoia-wot authenticates | GnuPG validity |
|---|---|---|---|
| 0 (root) | 1 | 1 | ultimate |
| 1 | 12 | 12 | full |
| 2 | 3 | 1 | unknown (3) |

Reachability is wider than validity, as intended: a certificate is *kept*
when linked to the web, *trusted* only through those whose word counts. At
depth 2 the engines need trust (ownertrust in GnuPG, trust signatures in
sequoia-wot): one of the three carries such a path for sequoia-wot, none for
GnuPG with only the root trusted. To be explained before choosing.

## Findings for the choice

| | librnp (Debian) | Sequoia |
|---|---|---|
| C interface | yes | no; a Rust shim, or `sequoia-octopus-librnp` |
| Licence | BSD-2-Clause | LGPL-2.0-or-later (sequoia-openpgp 2.5.1, sequoia-wot 0.15.4) |
| In Debian trixie | librnp0 0.17.1 | sequoia-openpgp 2.0.0, sequoia-wot 0.14.0, sq 1.3.1 |
| v6 (RFC 9580) | **not in Debian's build** (Botan 2: no v6 algorithms) | yes (2.x) |
| Post-quantum | not in Debian's build (needs Botan 3 and a build option) | to check |
| Web of trust engine | none | sequoia-wot (the one pgpainless-wot ports) |
| Verdicts on our keyring | reference | same, policy aside |

## Round 2 (same day)

### Sequoia with OpenSSL

`sq-bench` rebuilt with `crypto-openssl` (OpenSSL 3.5; bindgen needs
libclang and clang's builtin headers). The RSA artefact is gone: on every
certification both libraries see, **librnp and Sequoia agree**; the only
difference left is policy (SHA-1, 40 certifications). Time: 0.53 s for the
whole keyring.

### Version 6 and post-quantum

`pqgen` (Sequoia 2.5.1, OpenSSL backend) makes a test keyring in PGP ID
format: A v6 ML-DSA-65+Ed25519 (root), B v4 Cv25519 certified by A, C v6
ML-DSA-87+Ed448 certified by B.

- Sequoia verifies everything; `reach.py` finds the three reachable, depth
  0, 1, 2.
- Debian's librnp cannot read v6 keys nor v6 signatures: it keeps B alone,
  **without A's certification**. A v4 holder certified by a v6 one would lose
  the certification.
- Sizes: A 29.6 kB, C 41.1 kB, B 5.1 kB. An ML-DSA-65 signature is about
  3.3 kB: 512 certifications by post-quantum keys on one uid weigh about
  1.7 MB (§ 3.5).
- Post-quantum in Sequoia since 2.4.0 (RFC 9980: ML-DSA, ML-KEM, SLH-DSA),
  with the OpenSSL and RustCrypto backends, not Nettle. Debian trixie ships
  2.0.0.

### Web of trust engines on all 131 certificates

| Engine | Certificates authenticated (any uid) |
|---|---|
| sequoia-wot (`sq pki identify`) | 32 |
| pgpainless-wot 1.0.0, called as foodjis for Android calls it | 32 |
| GnuPG, `--trust-model pgp` | 32 |

**The same 32 certificates for the three.** pgpainless-wot takes 6.8 s
(JVM included).

The depth-2 "difference" of round 1 was not one: sequoia-wot authenticated
that certificate through **another uid**, a legacy `Name (u4=…) <address>`
uid that the root certified directly; its eid uid is certified only by
someone at depth 1.

Of the 32: 16 are in PGP ID format, 16 are not (legacy certificates the root
certified). Of the 16 in PGP ID format, **2 are not reachable** under § 3.3:
the root's certifications sit on their legacy uid, none on the eid uid.
Moving to foocks drops these certifications unless the eid uids are
certified first (§ 15).

### A C-callable shim over Sequoia

`shim/`: a Rust library (`cdylib` + `staticlib`), 66 lines, two C functions
(`fsq_report`, `fsq_free`), called from a 30-line C program. Same verdicts as
the benches, v6 and post-quantum included, 0.53 s for the keyring.

- `libfoocks_sq.so` 2.1 MB stripped; links libssl, libcrypto, libz,
  libzstd, libgcc_s, libc.
- 150 crates in the dependency tree: in a Debian build (offline), each must
  come from Debian (`librust-*-dev`), where sequoia-openpgp is 2.0.0 in
  trixie: no post-quantum before a newer Debian, or vendored crates.
- The C side stays plain C; the Rust side is small and only translates.

## Round 3 (same day): Sequoia as Debian packages it

The shim built **offline** from Debian trixie's crate packages alone
(`librust-*-dev`, sources unpacked and used as a cargo directory source),
with trixie's `rustc` and `cargo` 1.85.1. Same C test program.

| Backend | sequoia-wot | Crates | Builds | Verdicts on the keyring vs crates.io 2.5.1 |
|---|---|---|---|---|
| Nettle | 0.14.0 | 138 | yes | identical |
| OpenSSL | none | 94 | yes | identical |
| OpenSSL | 0.14.0 | — | **no**: two backends | — |

- **Debian forces Nettle on sequoia-wot.** Upstream, sequoia-wot and
  sequoia-cert-store leave the backend to the application
  (`default-features = false`); Debian adds `features = ["crypto-nettle"]`
  (`enable-nettle.patch`, "Origin: vendor", "Forwarded: not-needed"), in
  trixie (0.14.0) and in testing (0.15.3) alike. With Debian's sequoia-wot,
  the application gets Nettle, and Sequoia's post-quantum algorithms are not
  available with Nettle.
- `sequoia-openpgp` itself is packaged with the `crypto-openssl` feature:
  OpenSSL is open to us as long as sequoia-wot is not linked.
- **v6 and post-quantum certificates with Debian's Sequoia 2.0.0** (the
  `pqgen` keyring): parsed and kept, the v6 keys reported invalid (unknown
  algorithm), the certification made by the post-quantum key reported
  invalid; the v4 certificate and the certification it made are fine.
  Unlike Debian's librnp, nothing is lost: once the library knows the
  algorithm, the same packets verify. foocks must therefore tell "cannot
  verify (unsupported algorithm)" from "invalid", and keep the former like
  a certification whose issuer is absent (SPEC § 3.5).
- Sequoia versions: trixie 2.0.0, testing 2.4.2, unstable 2.5.1.

## Round 4 (same day): fuzzing the shim, test keyring

### Fuzzing

`shim/fuzz/`: a cargo-fuzz (libFuzzer) target that calls `fsq_report` the
way the C side does, on `sequoia-openpgp` 2.0.0 (trixie's version), seeded
with the 131 certificates of keys.foopgp.org and the post-quantum test
keyring (the seeds stay out of the repository).

20 minutes, 3 processes: **5.9 million inputs, no crash, no
out-of-memory (limit 1 GB), no timeout (limit 10 s)**. Coverage was still
growing at the end (8 115 edges, 3 465 inputs kept): a first pass, not a
saturation. To be run longer, and again on each Sequoia version we take.

Why it is worth doing on a memory-safe language: `catch_unwind` stops a
panic at the C boundary, not a stack overflow, an abort on allocation
failure, or a computation that does not end; each would bring the server
down. Checked by hand as well: 10 000 nested compressed packets (Sequoia's
recursion limit stops them; empty report, 20 ms), a packet declaring 4 GB
(error, 20 ms).

**Found by reading, not by the fuzzer** (it returns NULL, it does not
crash): a uid holding a NUL byte made `CString::new` fail, and the **whole**
report was lost, every other certificate of the submission with it. Shown
with a generated certificate; fixed: control characters and backslashes are
written `\xHH`. On keys.foopgp.org that changes 17 uids, all for their
backslashes (`NOTE:` uids in vCard escaping, `\,` and `\n`); none holds a
real control character.

### Test keyring

`tests/keyring/`: 36 certificates, one per rule of SPEC.md § 3 and § 5.1,
with the expected answer for `pgpid_only = false` and `true`, and
`check.py`, a model of the rules run on a library's report.

- Sequoia 2.5.1: **every expected answer**, with and without the late
  certificate.
- **librnp 0.17.1 does not honour a certification revocation made by the
  certifier** (case Z): it reports R1's revocation of its own certification
  as invalid, and keeps counting the certification. Sequoia and GnuPG
  (`rev:!`) find it good. A certifier could not withdraw a certification.
- librnp also refuses the SHA-1 certification of 2026 (as Sequoia does) and
  skips the version 6 certificate and what it signed (as in round 2).
- Cases left `open` because SPEC.md has not decided: the expired certifier
  (EXPC), the SHA-1 certification, the uid holding a NUL byte (§ 15, 8, 12,
  13).

## Round 5 (2026-12-04): refusing SHA-1 at any date

`sq-bench/src/bin/sha1count.rs`: Sequoia's standard policy, then the same
with SHA-1 refused whatever the date. On keys.foopgp.org: 127 of 131
certificates valid and 402 user IDs in both cases; no certificate is lost.
840 third-party certifications use SHA-1, most from issuers absent from the
server; none can carry reachability: the eid uids date from 2025 on, and SHA-1
certifications made after 2013 are already refused.

## Findings so far

- Signature verdicts: librnp and Sequoia agree on our keyring; policy
  (SHA-1) is the only difference, and it is ours to set.
- On the test keyring, librnp misses certification revocations made by the
  certifier (round 4); Sequoia gives every expected answer.
- Web of trust: the three engines our users meet (GnuPG on the desktop,
  pgpainless-wot on Android, sequoia-wot) give the same answers on our
  keyring. sequoia-wot is the reference the other two follow.
- Only Sequoia covers v6 and post-quantum today. Debian's librnp covers
  neither.
- Cost of Sequoia from C: a small Rust shim; Debian's crates suffice
  (round 3). Post-quantum needs Sequoia ≥ 2.4 (Debian testing) **and** a
  backend other than Nettle, so not Debian's sequoia-wot as patched today.

## Next

1. librnp upstream built on Botan 3 with v6 and post-quantum, for a fair
   comparison (not in Debian).
2. sequoia-wot through the shim, against `reach.py`, on credibility-style
   roots (several, with amounts) once § 5.1 is designed.
3. ~~Fuzz the shim's entry point~~ (round 4); fuzz foocks' own packet code
   from its first commit (SPEC § 12).
