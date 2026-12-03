// pqgen OUT - a test keyring mixing versions: A v6 ML-DSA-65+Ed25519 (root),
// B v4 Cv25519 certified by A, C v6 ML-DSA-87+Ed448 certified by B. PGP ID uids.
use openpgp::cert::prelude::*;
use openpgp::packet::UserID;
use openpgp::serialize::Serialize;
use openpgp::types::SignatureType;
use openpgp::{Packet, Profile};
use sequoia_openpgp as openpgp;

fn make(eid: &str, profile: Profile, suite: CipherSuite) -> anyhow::Result<Cert> {
    let (c, _) = CertBuilder::new()
        .set_profile(profile)?
        .set_cipher_suite(suite)
        .add_userid(format!("UID:urn:eid:{eid}"))
        .add_userid(format!("FN:Test {eid}"))
        .add_userid(format!("Test {eid} <{eid}@example.org>"))
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .generate()?;
    Ok(c)
}

fn certify(signer: &Cert, target: Cert, eid: &str) -> anyhow::Result<Cert> {
    let mut kp = signer.primary_key().key().clone().parts_into_secret()?.into_keypair()?;
    let uid = UserID::from(format!("UID:urn:eid:{eid}"));
    let sig = uid.certify(&mut kp, &target, SignatureType::GenericCertification, None, None)?;
    let (c, _) = target.insert_packets(vec![Packet::from(uid), sig.into()])?;
    Ok(c)
}

fn main() -> anyhow::Result<()> {
    let out = std::env::args().nth(1).expect("OUT");
    let a = make("u6AAAApq", Profile::RFC9580, CipherSuite::MLDSA65_Ed25519)?;
    let b = certify(&a, make("u4BBBBv4", Profile::RFC4880, CipherSuite::Cv25519)?, "u4BBBBv4")?;
    let c = certify(&b, make("u6CCCCpq", Profile::RFC9580, CipherSuite::MLDSA87_Ed448)?, "u6CCCCpq")?;
    let mut f = std::fs::File::create(&out)?;
    for (n, k) in [("A", &a), ("B", &b), ("C", &c)] {
        let mut buf = Vec::new();
        k.serialize(&mut buf)?;
        eprintln!("{n} v{} {} bytes {}", k.primary_key().key().version(), buf.len(), k.fingerprint());
        k.serialize(&mut f)?;
    }
    Ok(())
}
