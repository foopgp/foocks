// sq-bench KEYRING - what sequoia-openpgp says of each certificate, same TSV as rnp_bench.
use openpgp::cert::prelude::*;
use openpgp::parse::Parse;
use openpgp::policy::{HashAlgoSecurity, Policy, StandardPolicy};
use openpgp::types::{RevocationStatus, SignatureType};
use openpgp::KeyHandle;
use sequoia_openpgp as openpgp;
use std::collections::HashMap;
use std::time::Instant;

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).expect("KEYRING");
    let t0 = Instant::now();
    let p = StandardPolicy::new();
    let certs: Vec<Cert> = CertParser::from_file(&path)?.filter_map(|c| c.ok()).collect();
    let mut by_id: HashMap<openpgp::KeyID, usize> = HashMap::new();
    for (i, c) in certs.iter().enumerate() {
        for k in c.keys() {
            by_id.insert(k.key().keyid(), i);
        }
    }
    let mut nsig = 0;
    for c in &certs {
        let fpr = c.fingerprint().to_hex();
        let vc = c.with_policy(&p, None);
        let revoked = matches!(c.revocation_status(&p, None), RevocationStatus::Revoked(_));
        let expired = vc.as_ref().map(|v| v.alive().is_err()).unwrap_or(false);
        println!("K\t{}\t{}\t{}\t{}", fpr, (vc.is_ok() && !revoked && !expired) as u8, revoked as u8, expired as u8);
        for (u, ua) in c.userids().enumerate() {
            let uvalid = ua.clone().with_policy(&p, None).is_ok();
            let urev = matches!(ua.revocation_status(&p, None), RevocationStatus::Revoked(_));
            let text = String::from_utf8_lossy(ua.userid().value()).replace(['\t', '\n', '\0'], " ");
            println!("U\t{}\t{}\t{}\t{}\t{}", fpr, u, uvalid as u8, urev as u8, text);
            for sig in ua.certifications().chain(ua.other_revocations()) {
                nsig += 1;
                let issuer = sig.get_issuers().into_iter().next();
                let kid = match &issuer {
                    Some(KeyHandle::KeyID(k)) => k.to_hex(),
                    Some(KeyHandle::Fingerprint(f)) => openpgp::KeyID::from(f).to_hex(),
                    None => "-".into(),
                };
                let ifpr = sig.issuer_fingerprints().next().map(|f| f.to_hex()).unwrap_or("-".into());
                let status = match issuer.as_ref().and_then(|h| by_id.get(&openpgp::KeyID::from(h))) {
                    None => "nokey",
                    Some(&i) => {
                        let signer = &certs[i];
                        let ok = signer.keys().any(|k| {
                            if sig.typ() == SignatureType::CertificationRevocation {
                                sig.clone().verify_userid_revocation(k.key(), c.primary_key().key(), ua.userid()).is_ok()
                            } else {
                                sig.clone().verify_userid_binding(k.key(), c.primary_key().key(), ua.userid()).is_ok()
                            }
                        });
                        if !ok { "invalid" }
                        else if p.signature(sig, HashAlgoSecurity::CollisionResistance).is_err() { "policy" }
                        else { "valid" }
                    }
                };
                println!("S\t{}\t{}\t{:?}\t{}\t{}\t{}\t{}", fpr, u, sig.typ(), kid, ifpr, status,
                    sig.signature_creation_time().map(|t| t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()).unwrap_or(0));
            }
        }
    }
    eprintln!("certs: {}, third-party sigs: {}, time: {:.3} s", certs.len(), nsig, t0.elapsed().as_secs_f64());
    Ok(())
}
