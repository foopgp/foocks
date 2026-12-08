//! Generates foocks' test keyring (tests/keyring/README.md): one certificate
//! per case, the expected answers, the secret keys (test only).
//! Usage: foocks-testkeyring OUTDIR
use anyhow::Result;
use openpgp::cert::prelude::*;
use openpgp::packet::signature::SignatureBuilder;
use openpgp::packet::UserID;
use openpgp::parse::Parse;
use openpgp::serialize::Serialize;
use openpgp::types::{HashAlgorithm, ReasonForRevocation, SignatureType};
use openpgp::{Packet, Profile};
use sequoia_openpgp as openpgp;
use std::fmt::Write as _;
use std::io::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DAY: u64 = 86_400;
fn t(day: u64) -> SystemTime {
    // 2026-01-01 + day
    UNIX_EPOCH + Duration::from_secs(1_767_225_600 + day * DAY)
}
fn eid(label: &str) -> String {
    format!("u4TEST{}", label.replace('-', ""))
}
fn eid_uid(label: &str) -> UserID {
    UserID::from(format!("UID:urn:eid:{}", eid(label)))
}
fn mail_uid(label: &str) -> UserID {
    UserID::from(format!("Test {label} <{}@example.org>", label.to_lowercase()))
}
fn fn_uid(label: &str) -> UserID {
    UserID::from(format!("FN:Test {label}"))
}

/// A certificate whose uids are given, created on day 0.
fn make(uids: Vec<UserID>, validity: Option<Duration>) -> Result<Cert> {
    let mut b = CertBuilder::new()
        .set_cipher_suite(CipherSuite::Cv25519)
        .set_creation_time(t(0))
        .set_validity_period(validity)
        .add_signing_subkey()
        .add_transport_encryption_subkey();
    for u in uids {
        b = b.add_userid(u);
    }
    Ok(b.generate()?.0)
}
fn pgpid(label: &str) -> Result<Cert> {
    make(vec![eid_uid(label), fn_uid(label), mail_uid(label)], None)
}

fn keypair(c: &Cert) -> Result<openpgp::crypto::KeyPair> {
    Ok(c.primary_key().key().clone().parts_into_secret()?.into_keypair()?)
}

/// SIGNER certifies UID of TARGET on DAY, with HASH if given.
fn certify(signer: &Cert, target: Cert, uid: &UserID, day: u64, hash: Option<HashAlgorithm>) -> Result<Cert> {
    let sig = uid.certify(&mut keypair(signer)?, &target, SignatureType::GenericCertification, hash, Some(t(day)))?;
    Ok(target.insert_packets(vec![Packet::from(uid.clone()), sig.into()])?.0)
}

struct Case {
    label: &'static str,
    cert: Cert,
    off: &'static str, // expected with pgpid_only = false
    on: &'static str,  // expected with pgpid_only = true
    what: &'static str,
}

fn main() -> Result<()> {
    let out = std::path::PathBuf::from(std::env::args().nth(1).expect("OUTDIR"));
    let mut cases: Vec<Case> = Vec::new();
    let mut late: Vec<Case> = Vec::new();
    macro_rules! case {
        ($v:expr, $l:expr, $c:expr, $off:expr, $on:expr, $w:expr) => {
            $v.push(Case { label: $l, cert: $c, off: $off, on: $on, what: $w })
        };
    }

    // Roots.
    let r1 = pgpid("R1")?;
    let r2 = pgpid("R2")?;

    // Plain chain from R1.
    let a = certify(&r1, pgpid("A")?, &eid_uid("A"), 31, None)?;
    let b = certify(&a, pgpid("B")?, &eid_uid("B"), 32, None)?;

    // Depth limit: R2 -> H1 -> ... -> H9.
    let mut hs: Vec<(String, Cert)> = Vec::new();
    let mut prev = r2.clone();
    for i in 1..=9 {
        let l = format!("H{i}");
        let h = certify(&prev, pgpid(&l)?, &eid_uid(&l), 31 + i, None)?;
        prev = h.clone();
        hs.push((l, h));
    }

    // Legacy certificates: no eid uid, the eid in the comment.
    let leg_uid = UserID::from("Test LEG (u4=u4TESTLEG) <leg@example.org>");
    let leg = certify(&r1, make(vec![leg_uid.clone()], None)?, &leg_uid, 31, None)?;
    let legb_uid = UserID::from("Test LEGB (u4=u4TESTLEGB) <legb@example.org>");
    let legb = certify(&leg, make(vec![legb_uid.clone()], None)?, &legb_uid, 32, None)?;

    // PGP ID format, but certified on its email uid only.
    let p = certify(&r1, pgpid("P")?, &mail_uid("P"), 31, None)?;
    let iso = pgpid("ISO")?;

    // Revoked certifier.
    let revcer = certify(&r1, pgpid("REVCER")?, &eid_uid("REVCER"), 31, None)?;
    let x = certify(&revcer, pgpid("X")?, &eid_uid("X"), 32, None)?;
    let rev = CertRevocationBuilder::new()
        .set_signature_creation_time(t(40))?
        .set_reason_for_revocation(ReasonForRevocation::KeyRetired, b"test")?
        .build(&mut keypair(&revcer)?, &revcer, None)?;
    let revcer = revcer.insert_packets(vec![Packet::from(rev)])?.0;

    // Expired certifier: valid 30 days, certifies Y on day 15.
    let expc = make(vec![eid_uid("EXPC"), fn_uid("EXPC"), mail_uid("EXPC")], Some(Duration::from_secs(30 * DAY)))?;
    let expc = certify(&r1, expc, &eid_uid("EXPC"), 10, None)?;
    let y = certify(&expc, pgpid("Y")?, &eid_uid("Y"), 15, None)?;

    // Revoked certification.
    let z = certify(&r1, pgpid("Z")?, &eid_uid("Z"), 31, None)?;
    let crev = SignatureBuilder::new(SignatureType::CertificationRevocation)
        .set_signature_creation_time(t(40))?
        .set_reason_for_revocation(ReasonForRevocation::UIDRetired, b"test")?
        .sign_userid_binding(&mut keypair(&r1)?, z.primary_key().key(), &eid_uid("Z"))?;
    let z = z.insert_packets(vec![Packet::from(eid_uid("Z")), crev.into()])?.0;

    // Issuer absent: GHOST is in late.pgp, certified by R1.
    let ghost = certify(&r1, pgpid("GHOST")?, &eid_uid("GHOST"), 31, None)?;
    let unk = certify(&ghost, pgpid("UNK")?, &eid_uid("UNK"), 32, None)?;

    // Not in PGP ID format.
    let twoeid = make(vec![eid_uid("TWOEID"), eid_uid("TWOEID-2"), fn_uid("TWOEID"), mail_uid("TWOEID")], None)?;
    let twoeid = certify(&r1, twoeid, &eid_uid("TWOEID"), 31, None)?;
    let eidrev = certify(&r1, pgpid("EIDREV")?, &eid_uid("EIDREV"), 31, None)?;
    let urev = UserIDRevocationBuilder::new()
        .set_signature_creation_time(t(40))?
        .set_reason_for_revocation(ReasonForRevocation::UIDRetired, b"test")?
        .build(&mut keypair(&eidrev)?, &eidrev, &eid_uid("EIDREV"), None)?;
    let eidrev = eidrev.insert_packets(vec![Packet::from(eid_uid("EIDREV")), urev.into()])?.0;
    let nofn = certify(&r1, make(vec![eid_uid("NOFN"), mail_uid("NOFN")], None)?, &eid_uid("NOFN"), 31, None)?;

    // Same email, two eids.
    let coll_mail = UserID::from("Test COLL <coll@example.org>");
    let coll1 = certify(&r1, make(vec![eid_uid("COLL1"), fn_uid("COLL1"), coll_mail.clone()], None)?, &eid_uid("COLL1"), 31, None)?;
    let coll2 = certify(&r1, make(vec![eid_uid("COLL2"), fn_uid("COLL2"), coll_mail], None)?, &eid_uid("COLL2"), 31, None)?;

    // An eid of a future form: not checked.
    let u6_uid = UserID::from("UID:urn:eid:u6TESTfutureform");
    let u6 = certify(&r1, make(vec![u6_uid.clone(), fn_uid("U6"), mail_uid("U6")], None)?, &u6_uid, 31, None)?;

    // A uid holding a NUL byte, besides a complete PGP ID set.
    let nul = make(vec![eid_uid("NUL"), fn_uid("NUL"), mail_uid("NUL"),
                        UserID::from(b"Test NUL\0evil <nul@example.org>".to_vec())], None)?;
    let nul = certify(&r1, nul, &eid_uid("NUL"), 31, None)?;

    // A certification that does not verify: made over another uid, attached to the eid uid.
    let badsig = pgpid("BADSIG")?;
    let wrong = UserID::from("UID:urn:eid:u4TESTsomethingelse");
    let sig = wrong.certify(&mut keypair(&r1)?, &badsig, SignatureType::GenericCertification, None, Some(t(31)))?;
    let badsig = badsig.insert_packets(vec![Packet::from(eid_uid("BADSIG")), sig.into()])?.0;

    // SHA-1 certification made after 2023-02-01.
    let sha1 = certify(&r1, pgpid("SHA1")?, &eid_uid("SHA1"), 31, Some(HashAlgorithm::SHA1))?;

    // Version 6, post-quantum; and a v4 certificate it certifies.
    let (pq6, _) = CertBuilder::new()
        .set_profile(Profile::RFC9580)?
        .set_cipher_suite(CipherSuite::MLDSA65_Ed25519)
        .set_creation_time(t(0))
        .add_userid(eid_uid("PQ6"))
        .add_userid(fn_uid("PQ6"))
        .add_userid(mail_uid("PQ6"))
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .generate()?;
    let pq6 = certify(&r1, pq6, &eid_uid("PQ6"), 31, None)?;
    let pqv4 = certify(&pq6, pgpid("PQV4")?, &eid_uid("PQV4"), 32, None)?;

    // Block-listed (blocklist.txt), otherwise linked.
    let block = certify(&r1, pgpid("BLOCK")?, &eid_uid("BLOCK"), 31, None)?;

    // Weak keys (SPEC § 3.1), made with GnuPG since Sequoia does not make
    // them (weak.pgp, secret keys, test only): DSA with an ElGamal subkey,
    // RSA 1024, and Ed25519 with an RSA 1024 subkey beside a Cv25519 one.
    let weak: Vec<Cert> = CertParser::from_bytes(&include_bytes!("../weak.pgp")[..])?
        .collect::<openpgp::Result<Vec<_>>>()?;
    let find = |l: &str| -> Result<Cert> {
        let want = eid_uid(l);
        weak.iter()
            .find(|c| c.userids().any(|u| u.userid() == &want))
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("{l} not in weak.pgp"))
    };
    let weakdsa = certify(&r1, find("WEAKDSA")?, &eid_uid("WEAKDSA"), 31, None)?;
    let weak1024 = certify(&r1, find("WEAK1024")?, &eid_uid("WEAK1024"), 31, None)?;
    let weaksub = certify(&r1, find("WEAKSUB")?, &eid_uid("WEAKSUB"), 31, None)?;

    // Sizes and counts (SPEC § 3.1): 40 uids more than a PGP ID's three
    // (32 kept); a uid of 40 000 bytes (over max_packet_size); 6 photos (4
    // kept); a photo of 70 000 bytes (over max_attribute_size).
    use openpgp::packet::user_attribute::{Image, Subpacket, UserAttribute};
    let photo = |n: usize| -> Result<UserAttribute> {
        let mut jpeg = vec![0xff, 0xd8, 0xff, 0xe0];
        jpeg.resize(n, 0x55);
        Ok(UserAttribute::new(&[Subpacket::Image(Image::JPEG(jpeg.into_boxed_slice()))])?)
    };
    let mut bld = CertBuilder::new()
        .set_cipher_suite(CipherSuite::Cv25519)
        .set_creation_time(t(0))
        .add_userid(eid_uid("MANYUID"))
        .add_userid(fn_uid("MANYUID"))
        .add_userid(mail_uid("MANYUID"));
    for i in 0..40 {
        bld = bld.add_userid(format!("Test MANYUID {i} <manyuid{i}@example.org>"));
    }
    let manyuid = certify(&r1, bld.generate()?.0, &eid_uid("MANYUID"), 31, None)?;
    let biguid = make(vec![eid_uid("BIGUID"), fn_uid("BIGUID"), mail_uid("BIGUID"),
                           UserID::from(format!("Test BIGUID {} <big@example.org>", "x".repeat(40000)))], None)?;
    let biguid = certify(&r1, biguid, &eid_uid("BIGUID"), 31, None)?;
    let mut bld = CertBuilder::new()
        .set_cipher_suite(CipherSuite::Cv25519)
        .set_creation_time(t(0))
        .add_userid(eid_uid("MANYUAT"))
        .add_userid(fn_uid("MANYUAT"))
        .add_userid(mail_uid("MANYUAT"));
    for i in 0..6 {
        bld = bld.add_user_attribute(photo(1000 + i)?);
    }
    let manyuat = certify(&r1, bld.generate()?.0, &eid_uid("MANYUAT"), 31, None)?;
    let biguat = CertBuilder::new()
        .set_cipher_suite(CipherSuite::Cv25519)
        .set_creation_time(t(0))
        .add_userid(eid_uid("BIGUAT"))
        .add_userid(fn_uid("BIGUAT"))
        .add_userid(mail_uid("BIGUAT"))
        .add_user_attribute(photo(70000)?)
        .generate()?
        .0;
    let biguat = certify(&r1, biguat, &eid_uid("BIGUAT"), 31, None)?;

    case!(cases, "R1", r1.clone(), "0", "0", "trust root");
    case!(cases, "R2", r2.clone(), "0", "0", "second trust root");
    case!(cases, "A", a, "1", "1", "certified by R1 on its eid uid");
    case!(cases, "B", b, "2", "2", "certified by A");
    for (i, (l, h)) in hs.into_iter().enumerate() {
        let d: &'static str = ["1", "2", "3", "4", "5", "6", "7", "8", "unlinked"][i];
        let w: &'static str = if i == 8 { "depth 9 > max_depth 8" } else { "chain from R2" };
        case!(cases, Box::leak(l.into_boxed_str()), h, d, d, w);
    }
    case!(cases, "LEG", leg, "1", "refused", "legacy uid (u4= in the comment), no eid uid, certified by R1");
    case!(cases, "LEGB", legb, "2", "refused", "legacy, certified by LEG");
    case!(cases, "P", p, "1", "1", "PGP ID; R1 certified its email uid only: counts as any other");
    case!(cases, "ISO", iso, "unlinked", "unlinked", "PGP ID, no certification");
    case!(cases, "REVCER", revcer, "revoked", "revoked", "certified by R1, then revoked by its holder");
    case!(cases, "X", x, "unlinked", "unlinked", "certified only by REVCER (revoked)");
    case!(cases, "EXPC", expc, "expired", "expired", "certified by R1, expired: kept as it is for expired_retention (§ 5.2)");
    case!(cases, "Y", y, "unlinked", "unlinked", "certified only by EXPC, while it was valid; EXPC is expired now");
    case!(cases, "Z", z, "unlinked", "unlinked", "R1's certification revoked by R1");
    case!(cases, "UNK", unk, "unlinked", "unlinked", "certified by GHOST, absent: kept unverified; 2 once late.pgp is added");
    case!(cases, "TWOEID", twoeid, "refused", "refused", "two live eid uids");
    case!(cases, "EIDREV", eidrev, "unlinked", "refused", "eid uid revoked; R1 had certified it");
    case!(cases, "NOFN", nofn, "1", "refused", "no FN: uid");
    case!(cases, "COLL1", coll1, "1", "1", "same email as COLL2, another eid: collision mail");
    case!(cases, "COLL2", coll2, "1", "1", "same email as COLL1, another eid: collision mail");
    case!(cases, "U6", u6, "1", "1", "eid of a future form (u6...): not checked");
    case!(cases, "NUL", nul, "1", "1", "an extra uid holds a NUL byte: that uid is dropped (§ 3.1)");
    case!(cases, "BADSIG", badsig, "unlinked", "unlinked", "R1's certification does not verify");
    case!(cases, "SHA1", sha1, "unlinked", "unlinked", "R1's certification uses SHA-1, refused (accept_sha1 = false, § 3.1)");
    case!(cases, "PQ6", pq6, "refused", "refused", "version 6, ML-DSA-65+Ed25519: not accepted yet (§ 3.5)");
    case!(cases, "PQV4", pqv4, "unlinked", "unlinked", "certified only by PQ6: kept unverified (§ 3.5)");
    case!(cases, "BLOCK", block.clone(), "refused", "refused", "fingerprint in blocklist.txt");
    case!(cases, "WEAKDSA", weakdsa, "refused", "refused", "DSA primary key, ElGamal subkey (§ 3.1)");
    case!(cases, "WEAK1024", weak1024, "refused", "refused", "RSA 1024 primary key (§ 3.1)");
    case!(cases, "WEAKSUB", weaksub, "1", "1", "RSA 1024 subkey: dropped, the certificate kept (§ 3.1)");
    case!(cases, "MANYUID", manyuid, "1", "1", "43 uids: 32 kept, the eid uid among them (§ 3.1)");
    case!(cases, "BIGUID", biguid, "1", "1", "a uid of 40 000 bytes: dropped (§ 3.1)");
    case!(cases, "MANYUAT", manyuat, "1", "1", "6 user attributes: 4 kept (§ 3.1)");
    case!(cases, "BIGUAT", biguat, "1", "1", "a user attribute of 70 000 bytes: dropped (§ 3.1)");
    case!(late, "GHOST", ghost, "1", "1", "late.pgp: certified by R1, issuer of UNK's certification");

    std::fs::create_dir_all(&out)?;
    let mut tsv = String::from("# label\tfingerprint\tversion\tpgpid_only=false\tpgpid_only=true\tcase\n");
    for (file, set) in [("keyring.pgp", &cases), ("late.pgp", &late)] {
        let mut f = std::fs::File::create(out.join(file))?;
        for c in set.iter() {
            c.cert.serialize(&mut f)?;
            writeln!(tsv, "{}\t{}\t{}\t{}\t{}\t{}{}", c.label, c.cert.fingerprint().to_hex(),
                     c.cert.primary_key().key().version(), c.off, c.on,
                     if file == "late.pgp" { "late.pgp: " } else { "" }, c.what)?;
        }
    }
    std::fs::write(out.join("expected.tsv"), tsv)?;
    let mut f = std::fs::File::create(out.join("secrets.pgp"))?;
    for c in cases.iter().chain(late.iter()) {
        c.cert.as_tsk().serialize(&mut f)?;
    }
    writeln!(std::fs::File::create(out.join("blocklist.txt"))?, "# test block list\n{}", block.fingerprint().to_hex())?;
    Ok(())
}
