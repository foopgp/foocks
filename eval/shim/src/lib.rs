//! foocks-sq: the few calls foocks needs from sequoia-openpgp, with a C interface.
//! fsq_report() parses a keyring and returns, as TSV, the verdict on every
//! certificate, uid and third-party certification (same format as the benches).
use openpgp::cert::prelude::*;
use openpgp::parse::Parse;
use openpgp::policy::StandardPolicy;
use openpgp::types::RevocationStatus;
use sequoia_openpgp as openpgp;
use std::collections::HashMap;
use std::ffi::{c_char, CString};
use std::fmt::Write;

/// A uid as one TSV field and part of a C string: control characters and
/// backslashes as \xHH, invalid UTF-8 replaced. A NUL kept as is would cut
/// the C string and lose the whole report.
fn escape(v: &[u8]) -> String {
    let mut o = String::new();
    for c in String::from_utf8_lossy(v).chars() {
        if c.is_control() || c == '\\' {
            for b in c.to_string().bytes() {
                let _ = write!(o, "\\x{:02x}", b);
            }
        } else {
            o.push(c);
        }
    }
    o
}

fn report(data: &[u8]) -> openpgp::Result<String> {
    let p = StandardPolicy::new();
    let certs: Vec<Cert> = CertParser::from_bytes(data)?.filter_map(|c| c.ok()).collect();
    let mut by_id = HashMap::new();
    for (i, c) in certs.iter().enumerate() {
        for k in c.keys() {
            by_id.insert(k.key().keyid(), i);
        }
    }
    let mut out = String::new();
    for c in &certs {
        let fpr = c.fingerprint().to_hex();
        let ok = c.with_policy(&p, None).map(|v| v.alive().is_ok()).unwrap_or(false)
            && !matches!(c.revocation_status(&p, None), RevocationStatus::Revoked(_));
        writeln!(out, "K\t{}\t{}\t{}", fpr, c.primary_key().key().version(), ok as u8)?;
        for (u, ua) in c.userids().enumerate() {
            let live = ua.clone().with_policy(&p, None).is_ok()
                && !matches!(ua.revocation_status(&p, None), RevocationStatus::Revoked(_));
            writeln!(out, "U\t{}\t{}\t{}\t{}", fpr, u, live as u8, escape(ua.userid().value()))?;
            for sig in ua.certifications() {
                let issuer = sig.get_issuers().into_iter().next();
                let signer = issuer.as_ref().and_then(|h| by_id.get(&openpgp::KeyID::from(h)));
                let verdict = match signer {
                    None => "nokey",
                    Some(&i) if certs[i].keys().any(|k| sig.clone().verify_userid_binding(k.key(), c.primary_key().key(), ua.userid()).is_ok()) => "valid",
                    Some(_) => "invalid",
                };
                writeln!(out, "S\t{}\t{}\t{}\t{}", fpr, u, issuer.map(|h| h.to_hex()).unwrap_or("-".into()), verdict)?;
            }
        }
    }
    Ok(out)
}

/// Report on the keyring in DATA[0..LEN]. Returns a NUL-terminated string to
/// free with fsq_free(), or NULL on error.
#[no_mangle]
pub unsafe extern "C" fn fsq_report(data: *const u8, len: usize) -> *mut c_char {
    if data.is_null() {
        return std::ptr::null_mut();
    }
    let slice = std::slice::from_raw_parts(data, len);
    match std::panic::catch_unwind(|| report(slice)) {
        Ok(Ok(s)) => CString::new(s).map(|c| c.into_raw()).unwrap_or(std::ptr::null_mut()),
        _ => std::ptr::null_mut(),
    }
}

#[no_mangle]
pub unsafe extern "C" fn fsq_free(s: *mut c_char) {
    if !s.is_null() {
        drop(CString::from_raw(s));
    }
}
