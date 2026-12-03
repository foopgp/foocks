# Evaluation of OpenPGP libraries for foocks — round 1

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

Root: JJB's certificate.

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

## Next

1. Sequoia with Nettle (Debian's backend), to clear the RSA artefact.
2. Explain the depth-2 difference between sequoia-wot and GnuPG.
3. pgpainless-wot (foodjis for Android, beedjis) on the same keyring and
   root.
4. Post-quantum in Sequoia; librnp built on Botan 3 with v6 and PQC.
5. A C-callable shim over sequoia-openpgp: size and cost.
