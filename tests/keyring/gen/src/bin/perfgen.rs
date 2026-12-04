//! perfgen N K OUT: N certificates in PGP ID format; the first is the root,
//! each other is certified on its eid uid by K certificates made before it
//! (or fewer, at the start). Prints the root's fingerprint. For performance
//! tests only: the web is random, the keys are thrown away.
use anyhow::Result;
use openpgp::cert::prelude::*;
use openpgp::packet::UserID;
use openpgp::serialize::Serialize;
use openpgp::types::SignatureType;
use openpgp::Packet;
use sequoia_openpgp as openpgp;
use std::io::Write;

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().collect();
    let (n, k, out): (usize, usize, &str) = (a[1].parse()?, a[2].parse()?, &a[3]);
    let mut certs: Vec<Cert> = Vec::with_capacity(n);
    let mut seed: u64 = 0x9e3779b97f4a7c15;
    let mut rnd = |m: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % m as u64) as usize
    };
    for i in 0..n {
        let eid = UserID::from(format!("UID:urn:eid:u4PERF{i:08}"));
        let (mut c, _) = CertBuilder::new()
            .set_cipher_suite(CipherSuite::Cv25519)
            .add_userid(eid.clone())
            .add_userid(format!("FN:Perf {i}"))
            .add_userid(format!("Perf {i} <perf{i}@example.org>"))
            .add_transport_encryption_subkey()
            .generate()?;
        for _ in 0..k.min(i) {
            let s = &certs[rnd(i)];
            let mut kp = s.primary_key().key().clone().parts_into_secret()?.into_keypair()?;
            let sig = eid.certify(&mut kp, &c, SignatureType::GenericCertification, None, None)?;
            c = c.insert_packets(vec![Packet::from(eid.clone()), sig.into()])?.0;
        }
        certs.push(c);
    }
    let mut f = std::io::BufWriter::new(std::fs::File::create(out)?);
    for c in &certs {
        c.serialize(&mut f)?;
    }
    f.flush()?;
    println!("{}", certs[0].fingerprint().to_hex());
    Ok(())
}
