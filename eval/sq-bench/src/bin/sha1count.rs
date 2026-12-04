// sha1count KEYRING: certificates and third-party certifications valid under
// Sequoia's standard policy, and under the same policy with SHA-1 refused at
// any date.
use openpgp::cert::prelude::*;
use openpgp::parse::Parse;
use openpgp::policy::StandardPolicy;
use openpgp::types::HashAlgorithm;
use sequoia_openpgp as openpgp;

fn main() -> openpgp::Result<()> {
    let path = std::env::args().nth(1).expect("KEYRING");
    let certs: Vec<Cert> = CertParser::from_file(path)?.filter_map(|c| c.ok()).collect();
    let std = StandardPolicy::new();
    let mut nosha1 = StandardPolicy::new();
    nosha1.reject_hash(HashAlgorithm::SHA1);
    for (name, p) in [("standard", &std), ("no-sha1", &nosha1)] {
        let valid = certs.iter().filter(|c| c.with_policy(p, None).is_ok()).count();
        let uids: usize = certs.iter().filter_map(|c| c.with_policy(p, None).ok()).map(|v| v.userids().count()).sum();
        let sha1certs: usize = certs.iter().map(|c| c.userids().map(|u| u.certifications()
            .filter(|s| s.hash_algo() == HashAlgorithm::SHA1).count()).sum::<usize>()).sum();
        println!("{name}\tvalid certs {valid}/{}\tvalid uids {uids}\tSHA-1 third-party certifications present {sha1certs}", certs.len());
        if name == "no-sha1" {
            for c in &certs {
                if c.with_policy(&std, None).is_ok() && c.with_policy(p, None).is_err() {
                    println!("LOST\t{}", c.fingerprint());
                }
            }
        }
    }
    Ok(())
}
