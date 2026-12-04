// Every entry point of foocks_sq.h on arbitrary bytes, as the C side calls
// them: parse, facts, verify each certification against each certificate,
// rebuild keeping every other part, merge with itself, serialize.
#![no_main]
use foocks_sq::*;
use libfuzzer_sys::fuzz_target;
use std::ffi::{c_char, c_void};

unsafe extern "C" fn collect(ctx: *mut c_void, cert: *mut FsqCert, _error: *const c_char) {
    if !cert.is_null() {
        (*(ctx as *mut Vec<*mut FsqCert>)).push(cert);
    }
}

fuzz_target!(|data: &[u8]| unsafe {
    let (mut u, mut ul) = (std::ptr::null_mut(), 0usize);
    if fsq_unwrap(data.as_ptr(), data.len(), &mut u, &mut ul) == 0 {
        fsq_bytes_free(u, ul);
    }
    let p = fsq_policy_new(0);
    let mut certs: Vec<*mut FsqCert> = Vec::new();
    fsq_parse(data.as_ptr(), data.len(), Some(collect), &mut certs as *mut _ as *mut c_void);
    let now = 1_780_000_000;
    for &c in certs.iter().take(8) {
        let f = fsq_cert_facts(c, p, now);
        if f.is_null() {
            continue;
        }
        let (nu, nc) = fsq_facts_counts(f);
        for n in 0..nc.min(16) {
            for &i in certs.iter().take(8) {
                fsq_certification_verify(c, n, i, p, now);
            }
        }
        let ku: Vec<u8> = (0..nu).map(|i| (i % 2) as u8).collect();
        let kc: Vec<u8> = (0..nc).map(|i| (i % 2) as u8).collect();
        let r = fsq_cert_rebuild(c, p, now, ku.as_ptr(), kc.as_ptr(), (nu % 2) as i32, 1 + nc % 4);
        if !r.is_null() {
            let m = fsq_cert_merge(c, r);
            for x in [r, m] {
                let (mut out, mut len) = (std::ptr::null_mut(), 0usize);
                if !x.is_null() && fsq_cert_serialize(x, 1, &mut out, &mut len) == 0 {
                    fsq_bytes_free(out, len);
                }
            }
            fsq_cert_free(m);
            fsq_cert_free(r);
        }
    }
    for c in certs {
        fsq_cert_free(c);
    }
    fsq_policy_free(p);
});
