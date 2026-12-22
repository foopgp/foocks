// foocks-sq - what the packets say: foocks' interface to Sequoia.
//
// Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
// Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
//
// SPDX-License-Identifier: GPL-2.0-only
//
// The C interface is foocks_sq.h, which documents every function. No
// decision of foocks' own is taken here (docs/IMPLEMENTATION.md).

use openpgp::cert::prelude::*;
use openpgp::packet::user_attribute::{Image, Subpacket};
use openpgp::packet::Signature;
use openpgp::parse::Parse;
use openpgp::policy::{AsymmetricAlgorithm, HashAlgoSecurity, Policy, StandardPolicy};
use openpgp::serialize::SerializeInto;
use openpgp::types::{HashAlgorithm, RevocationStatus, SignatureType};
use openpgp::{KeyHandle, Packet};
use sequoia_openpgp as openpgp;
use std::ffi::{c_char, c_int, c_long, c_void, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct FsqPolicy(StandardPolicy<'static>);

#[repr(C)]
pub struct FsqUid {
    value: *const u8,
    len: usize,
    bound: c_int,
    revoked: c_int,
    primary: c_int,
}

#[repr(C)]
pub struct FsqCertification {
    uid: usize,
    typ: c_int,
    issuer: [u8; 32],
    issuer_len: usize,
    created: i64,
    hash_algo: c_int,
    pk_algo: c_int,
    id: [u8; 32],
}

#[repr(C)]
pub struct FsqSubkey {
    fpr: [u8; 32],
    fpr_len: usize,
}

#[repr(C)]
pub struct FsqFacts {
    version: c_int,
    fpr: [u8; 32],
    fpr_len: usize,
    state: c_int,
    created: i64,
    expires: i64,
    revoked_at: i64,
    pk_algo: c_int,
    bits: c_int,
    n_uids: usize,
    uids: *const FsqUid,
    n_certifications: usize,
    certifications: *const FsqCertification,
    n_subkeys: usize,
    subkeys: *const FsqSubkey,
}

struct Facts {
    head: FsqFacts,
    _uids: Vec<FsqUid>,
    _certifications: Vec<FsqCertification>,
    _subkeys: Vec<FsqSubkey>,
}

pub struct FsqCert {
    cert: Cert,
    facts: Option<Box<Facts>>,
}

const LIVE: c_int = 0;
const REVOKED: c_int = 1;
const EXPIRED: c_int = 2;
const INVALID: c_int = 3;

const VALID: c_int = 1;
const BAD: c_int = 0;
const UNSUPPORTED: c_int = -1;
const REFUSED: c_int = -2;
const ERROR: c_int = -3;

/// Run F, and give DEFAULT if it panics: a panic must not cross into C.
fn guard<T>(default: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(default)
}

fn time(t: i64) -> SystemTime {
    if t >= 0 {
        UNIX_EPOCH + Duration::from_secs(t as u64)
    } else {
        UNIX_EPOCH
    }
}

fn secs(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// SHA-256 of a signature as serialized: its identity across copies.
fn sig_id(s: &Signature) -> [u8; 32] {
    let mut id = [0u8; 32];
    let bytes = openpgp::serialize::MarshalInto::to_vec(s).unwrap_or_default();
    if let Ok(b) = HashAlgorithm::SHA256.context() {
        let mut ctx = b.for_digest();
        ctx.update(&bytes);
        if let Ok(d) = ctx.into_digest() {
            let n = d.len().min(32);
            id[..n].copy_from_slice(&d[..n]);
        }
    }
    id
}

/// The third-party signatures on the uids, in the order of the facts:
/// per uid, its certifications, then the revocations of certifications.
fn third_party(cert: &Cert) -> Vec<(usize, &Signature)> {
    let mut v = Vec::new();
    for (i, ua) in cert.userids().enumerate() {
        for s in ua.certifications() {
            v.push((i, s));
        }
        for s in ua.other_revocations() {
            v.push((i, s));
        }
    }
    v
}

#[no_mangle]
pub extern "C" fn fsq_policy_new(accept_sha1: c_int) -> *mut FsqPolicy {
    guard(std::ptr::null_mut(), || {
        let mut p = StandardPolicy::new();
        if accept_sha1 != 0 {
            p.accept_hash(HashAlgorithm::SHA1);
        } else {
            p.reject_hash(HashAlgorithm::SHA1);
        }
        p.reject_hash(HashAlgorithm::MD5);
        p.reject_hash(HashAlgorithm::RipeMD);
        // Weak keys, at every date (SPEC § 3.1): RSA under 2048 bits (Sequoia
        // counts them as RSA1024), DSA and ElGamal of every size.
        use AsymmetricAlgorithm::*;
        for a in [RSA1024, DSA1024, DSA2048, DSA3072, DSA4096,
                  ElGamal1024, ElGamal2048, ElGamal3072, ElGamal4096] {
            p.reject_asymmetric_algo(a);
        }
        Box::into_raw(Box::new(FsqPolicy(p)))
    })
}

#[no_mangle]
pub unsafe extern "C" fn fsq_policy_free(policy: *mut FsqPolicy) {
    if !policy.is_null() {
        drop(Box::from_raw(policy));
    }
}

pub type FsqCertCb = unsafe extern "C" fn(ctx: *mut c_void, cert: *mut FsqCert, error: *const c_char);

#[no_mangle]
pub unsafe extern "C" fn fsq_parse(data: *const u8, len: usize, cb: Option<FsqCertCb>, ctx: *mut c_void) -> c_long {
    let Some(cb) = cb else { return -1 };
    if data.is_null() {
        return -1;
    }
    let bytes = std::slice::from_raw_parts(data, len);
    guard(-1, || {
        let Ok(parser) = CertParser::from_bytes(bytes) else { return -1 };
        let mut n: c_long = 0;
        for r in parser {
            match r {
                Ok(cert) => {
                    cb(ctx, Box::into_raw(Box::new(FsqCert { cert, facts: None })), std::ptr::null());
                    n += 1;
                }
                Err(e) => {
                    let msg = CString::new(e.to_string().replace('\0', " ")).unwrap_or_default();
                    cb(ctx, std::ptr::null_mut(), msg.as_ptr());
                }
            }
        }
        n
    })
}

#[no_mangle]
pub unsafe extern "C" fn fsq_cert_free(cert: *mut FsqCert) {
    if !cert.is_null() {
        drop(Box::from_raw(cert));
    }
}

#[no_mangle]
pub unsafe extern "C" fn fsq_armor(data: *const u8, len: usize, out: *mut *mut u8, out_len: *mut usize) -> c_int {
    if data.is_null() || out.is_null() || out_len.is_null() {
        return -1;
    }
    let bytes = std::slice::from_raw_parts(data, len);
    let r = guard(None, || {
        use std::io::Write;
        let mut v = Vec::new();
        let mut w = openpgp::armor::Writer::new(&mut v, openpgp::armor::Kind::PublicKey).ok()?;
        w.write_all(bytes).ok()?;
        w.finalize().ok()?;
        Some(v)
    });
    match r {
        Some(v) => {
            let b = v.into_boxed_slice();
            *out_len = b.len();
            *out = Box::into_raw(b) as *mut u8;
            0
        }
        None => -1,
    }
}

const UNWRAP_MAX: usize = 64 << 20; // bytes out, decompression included
const UNWRAP_DEPTH: usize = 4; // literal data inside literal data...

/// Every armored block of BYTES, dearmored; BYTES itself if it holds none.
fn dearmor_all(bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    use std::io::Read;
    let begin = b"-----BEGIN PGP ";
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    let first = bytes.iter().position(|b| !b.is_ascii_whitespace());
    if !first.map(|i| bytes[i] == b'-').unwrap_or(false) {
        return Some(vec![bytes.to_vec()]);
    }
    let mut blocks = Vec::new();
    let mut rest = bytes;
    while let Some(pos) = find(rest, begin) {
        let chunk = &rest[pos..];
        let mut v = Vec::new();
        openpgp::armor::Reader::from_bytes(chunk, openpgp::armor::ReaderMode::Tolerant(None))
            .read_to_end(&mut v)
            .ok()?;
        blocks.push(v);
        // past this block's footer line
        let end = find(chunk, b"-----END PGP ")?;
        let tail = &chunk[end + 13..];
        let close = find(tail, b"-----")?;
        rest = &tail[close + 5..];
    }
    if blocks.is_empty() {
        None
    } else {
        Some(blocks)
    }
}

/// Certificates out of BYTES (binary or armored, one or several blocks):
/// a plain sequence of certificates comes out as it is; a message
/// (compressed, literal data, signed) gives the content of its literal
/// data, itself unwrapped; certificates compressed without literal data
/// come out re-serialized.
fn unwrap(bytes: &[u8], depth: usize, budget: &mut usize, out: &mut Vec<u8>, secret: &mut bool) -> Option<()> {
    use openpgp::parse::{PacketParser, PacketParserResult};
    use openpgp::serialize::Serialize;
    use std::io::Read;
    for blob in dearmor_all(bytes)? {
        // A plain sequence: no container, no literal data, no one-pass signature.
        let mut plain = true;
        let mut ppr = PacketParser::from_bytes(&blob).ok()?;
        while let PacketParserResult::Some(pp) = ppr {
            if matches!(pp.packet, Packet::SecretKey(_) | Packet::SecretSubkey(_)) {
                *secret = true;
            }
            if matches!(pp.packet, Packet::CompressedData(_) | Packet::Literal(_) | Packet::OnePassSig(_)) {
                plain = false;
                break;
            }
            ppr = pp.next().ok()?.1;
        }
        if plain {
            if blob.len() > *budget {
                return None;
            }
            *budget -= blob.len();
            out.extend_from_slice(&blob);
            continue;
        }
        // A message: what its literal data holds; else its key packets.
        let (mut keys, mut literal, mut has_literal) = (Vec::new(), Vec::new(), false);
        let mut ppr = PacketParser::from_bytes(&blob).ok()?;
        while let PacketParserResult::Some(mut pp) = ppr {
            match pp.packet {
                Packet::Literal(_) if depth < UNWRAP_DEPTH => {
                    has_literal = true;
                    let mut body = Vec::new();
                    (&mut pp).take(*budget as u64 + 1).read_to_end(&mut body).ok()?;
                    if body.len() > *budget {
                        return None;
                    }
                    unwrap(&body, depth + 1, budget, &mut literal, secret)?;
                }
                Packet::SecretKey(_) | Packet::SecretSubkey(_) => *secret = true,
                Packet::PublicKey(_) | Packet::PublicSubkey(_) | Packet::UserID(_) | Packet::UserAttribute(_)
                | Packet::Signature(_) => {
                    let mut v = Vec::new();
                    pp.packet.serialize(&mut v).ok()?;
                    if v.len() > *budget {
                        return None;
                    }
                    *budget -= v.len();
                    keys.extend_from_slice(&v);
                }
                _ => {}
            }
            ppr = pp.recurse().ok()?.1; // into compressed data
        }
        out.extend_from_slice(if has_literal { &literal } else { &keys });
    }
    Some(())
}

#[no_mangle]
pub unsafe extern "C" fn fsq_unwrap(data: *const u8, len: usize, out: *mut *mut u8, out_len: *mut usize) -> c_int {
    if data.is_null() || out.is_null() || out_len.is_null() {
        return -1;
    }
    let bytes = std::slice::from_raw_parts(data, len);
    let mut secret = false;
    let r = guard(None, || {
        let mut v = Vec::new();
        let mut budget = UNWRAP_MAX;
        unwrap(bytes, 0, &mut budget, &mut v, &mut secret).map(|_| v)
    });
    if secret {
        return -2;
    }
    match r {
        Some(v) => {
            let b = v.into_boxed_slice();
            *out_len = b.len();
            *out = Box::into_raw(b) as *mut u8;
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn fsq_dearmor(data: *const u8, len: usize, out: *mut *mut u8, out_len: *mut usize) -> c_int {
    if data.is_null() || out.is_null() || out_len.is_null() {
        return -1;
    }
    let bytes = std::slice::from_raw_parts(data, len);
    let r = guard(None, || {
        let first = bytes.iter().position(|b| !b.is_ascii_whitespace());
        if first.map(|i| bytes[i] == b'-').unwrap_or(false) {
            use std::io::Read;
            let mut rd = openpgp::armor::Reader::from_bytes(bytes, openpgp::armor::ReaderMode::Tolerant(None));
            let mut v = Vec::new();
            rd.read_to_end(&mut v).ok().map(|_| v)
        } else {
            Some(bytes.to_vec())
        }
    });
    match r {
        Some(v) => {
            let b = v.into_boxed_slice();
            *out_len = b.len();
            *out = Box::into_raw(b) as *mut u8;
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn fsq_cert_fingerprint(cert: *const FsqCert, out: *mut u8, len: *mut usize) -> c_int {
    if cert.is_null() || out.is_null() || len.is_null() {
        return -1;
    }
    let c = &(*cert).cert;
    guard(-1, || {
        let f = c.fingerprint();
        let b = f.as_bytes();
        let n = b.len().min(32);
        std::ptr::copy_nonoverlapping(b.as_ptr(), out, n);
        *len = n;
        0
    })
}

#[no_mangle]
pub unsafe extern "C" fn fsq_cert_facts(cert: *mut FsqCert, policy: *const FsqPolicy, now: i64) -> *const FsqFacts {
    if cert.is_null() || policy.is_null() {
        return std::ptr::null();
    }
    let (fc, p) = (&mut *cert, &(*policy).0);
    guard(std::ptr::null(), || {
        let c = &fc.cert;
        let t = time(now);
        let pk = c.primary_key().key();
        let vc = c.with_policy(p, t);
        let revoked_at = match c.revocation_status(p, t) {
            RevocationStatus::Revoked(sigs) => {
                sigs.iter().filter_map(|s| s.signature_creation_time()).map(secs).max().unwrap_or(0)
            }
            _ => 0,
        };
        let state = if matches!(c.revocation_status(p, t), RevocationStatus::Revoked(_)) {
            REVOKED
        } else if vc.is_err() {
            INVALID
        } else if vc.as_ref().map(|v| v.alive().is_err()).unwrap_or(false) {
            EXPIRED
        } else {
            LIVE
        };
        let expires = vc
            .as_ref()
            .ok()
            .and_then(|v| v.primary_key().key_expiration_time())
            .map(secs)
            .unwrap_or(0);

        let primary = vc.as_ref().ok().and_then(|v| v.primary_userid().ok()).map(|u| u.userid().clone());
        let uids: Vec<FsqUid> = c
            .userids()
            .map(|ua| {
                let v = ua.userid().value();
                FsqUid {
                    value: v.as_ptr(),
                    len: v.len(),
                    bound: ua.clone().with_policy(p, t).is_ok() as c_int,
                    revoked: matches!(ua.revocation_status(p, t), RevocationStatus::Revoked(_)) as c_int,
                    primary: (primary.as_ref() == Some(ua.userid())) as c_int,
                }
            })
            .collect();

        let certifications: Vec<FsqCertification> = third_party(c)
            .into_iter()
            .map(|(i, s)| {
                let issuers = s.get_issuers();
                let h = issuers
                    .iter()
                    .find(|h| matches!(h, KeyHandle::Fingerprint(_)))
                    .or_else(|| issuers.first());
                let mut issuer = [0u8; 32];
                let bytes: &[u8] = match h {
                    Some(KeyHandle::Fingerprint(f)) => f.as_bytes(),
                    Some(KeyHandle::KeyID(k)) => k.as_bytes(),
                    None => &[],
                };
                let n = bytes.len().min(32);
                issuer[..n].copy_from_slice(&bytes[..n]);
                FsqCertification {
                    uid: i,
                    typ: (s.typ() == SignatureType::CertificationRevocation) as c_int,
                    issuer,
                    issuer_len: n,
                    created: s.signature_creation_time().map(secs).unwrap_or(0),
                    hash_algo: u8::from(s.hash_algo()) as c_int,
                    pk_algo: u8::from(s.pk_algo()) as c_int,
                    id: sig_id(s),
                }
            })
            .collect();

        let subkeys: Vec<FsqSubkey> = c
            .keys()
            .subkeys()
            .map(|k| {
                let f = k.key().fingerprint();
                let mut fpr = [0u8; 32];
                let n = f.as_bytes().len().min(32);
                fpr[..n].copy_from_slice(&f.as_bytes()[..n]);
                FsqSubkey { fpr, fpr_len: n }
            })
            .collect();

        let fpr = c.fingerprint();
        let mut fb = [0u8; 32];
        let fl = fpr.as_bytes().len().min(32);
        fb[..fl].copy_from_slice(&fpr.as_bytes()[..fl]);

        let head = FsqFacts {
            version: pk.version() as c_int,
            fpr: fb,
            fpr_len: fl,
            state,
            created: secs(pk.creation_time()),
            expires,
            revoked_at,
            pk_algo: u8::from(pk.pk_algo()) as c_int,
            bits: pk.mpis().bits().unwrap_or(0) as c_int,
            n_uids: uids.len(),
            uids: uids.as_ptr(),
            n_certifications: certifications.len(),
            certifications: certifications.as_ptr(),
            n_subkeys: subkeys.len(),
            subkeys: subkeys.as_ptr(),
        };
        let f = Box::new(Facts { head, _uids: uids, _certifications: certifications, _subkeys: subkeys });
        let ptr: *const FsqFacts = &f.head;
        fc.facts = Some(f);
        ptr
    })
}

/// One user attribute: its rank among the certificate's (0, 1, ...),
/// whether its holder revoked it, and its JPEG image (null and 0 if it
/// holds none).
pub type FsqAttributeCb =
    unsafe extern "C" fn(ctx: *mut c_void, index: usize, revoked: c_int, jpeg: *const u8, len: usize);

#[no_mangle]
pub unsafe extern "C" fn fsq_cert_attributes(
    cert: *const FsqCert,
    policy: *const FsqPolicy,
    now: i64,
    cb: Option<FsqAttributeCb>,
    ctx: *mut c_void,
) -> c_long {
    let Some(cb) = cb else { return -1 };
    if cert.is_null() || policy.is_null() {
        return -1;
    }
    let (c, p) = (&(*cert).cert, &(*policy).0);
    guard(-1, || {
        let t = time(now);
        let mut n: c_long = 0;
        for (i, ua) in c.user_attributes().enumerate() {
            let revoked = matches!(ua.revocation_status(p, t), RevocationStatus::Revoked(_)) as c_int;
            let jpeg = ua.user_attribute().subpackets().find_map(|sp| match sp {
                Ok(Subpacket::Image(Image::JPEG(img))) => Some(img),
                _ => None,
            });
            match &jpeg {
                Some(img) => cb(ctx, i, revoked, img.as_ptr(), img.len()),
                None => cb(ctx, i, revoked, std::ptr::null(), 0),
            }
            n += 1;
        }
        n
    })
}

/// One self-signature on a user ID: the uid's rank among the
/// certificate's, whether it revokes the uid, and its creation time.
pub type FsqSelfSigCb = unsafe extern "C" fn(ctx: *mut c_void, uid: usize, revocation: c_int, created: i64);

#[no_mangle]
pub unsafe extern "C" fn fsq_cert_self_sigs(cert: *const FsqCert, cb: Option<FsqSelfSigCb>, ctx: *mut c_void) -> c_long {
    let Some(cb) = cb else { return -1 };
    if cert.is_null() {
        return -1;
    }
    let c = &(*cert).cert;
    guard(-1, || {
        let mut n: c_long = 0;
        for (i, ua) in c.userids().enumerate() {
            for (rev, s) in ua.self_signatures().map(|s| (0, s)).chain(ua.self_revocations().map(|s| (1, s))) {
                cb(ctx, i, rev, s.signature_creation_time().map(secs).unwrap_or(0));
                n += 1;
            }
        }
        n
    })
}

/// Map a verification error to a verdict.
fn verdict_of(e: &anyhow::Error) -> c_int {
    match e.downcast_ref::<openpgp::Error>() {
        Some(openpgp::Error::UnsupportedPublicKeyAlgorithm(_))
        | Some(openpgp::Error::UnsupportedHashAlgorithm(_))
        | Some(openpgp::Error::UnsupportedSignatureType(_)) => UNSUPPORTED,
        _ => BAD,
    }
}

#[no_mangle]
pub unsafe extern "C" fn fsq_certification_verify(
    target: *mut FsqCert,
    n: usize,
    issuer: *mut FsqCert,
    policy: *const FsqPolicy,
    now: i64,
) -> c_int {
    if target.is_null() || issuer.is_null() || policy.is_null() {
        return ERROR;
    }
    let (tc, ic, p) = (&(*target).cert, &(*issuer).cert, &(*policy).0);
    guard(ERROR, || {
        let sigs = third_party(tc);
        let Some(&(i, sig)) = sigs.get(n) else { return ERROR };
        let Some(ua) = tc.userids().nth(i) else { return ERROR };
        // Ask first: a key of an unknown algorithm comes back from Sequoia
        // 2.0 as a "malformed packet" error, not as an unsupported one.
        if !sig.pk_algo().is_supported() || !sig.hash_algo().is_supported() {
            return UNSUPPORTED;
        }
        let pk = tc.primary_key().key();
        let mut verdict = BAD;
        for ka in ic.keys() {
            let r = if sig.typ() == SignatureType::CertificationRevocation {
                sig.clone().verify_userid_revocation(ka.key(), pk, ua.userid())
            } else {
                sig.clone().verify_userid_binding(ka.key(), pk, ua.userid())
            };
            match r {
                Ok(()) => {
                    verdict = VALID;
                    break;
                }
                Err(e) => {
                    if verdict_of(&e) == UNSUPPORTED {
                        verdict = UNSUPPORTED;
                    }
                }
            }
        }
        if verdict == VALID && p.signature(sig, HashAlgoSecurity::CollisionResistance).is_err() {
            return REFUSED;
        }
        let _ = now;
        verdict
    })
}

#[no_mangle]
pub unsafe extern "C" fn fsq_cert_rebuild(
    cert: *mut FsqCert,
    policy: *const FsqPolicy,
    now: i64,
    keep_uid: *const u8,
    keep_certification: *const u8,
    flags: c_int,
    max_attributes: usize,
) -> *mut FsqCert {
    if cert.is_null() || policy.is_null() || keep_uid.is_null() || keep_certification.is_null() {
        return std::ptr::null_mut();
    }
    let (c, p) = (&(*cert).cert, &(*policy).0);
    let n_uids = c.userids().count();
    let sigs = third_party(c);
    let keep_uid = std::slice::from_raw_parts(keep_uid, n_uids);
    let keep_cert = std::slice::from_raw_parts(keep_certification, sigs.len());
    guard(std::ptr::null_mut(), || {
        let t = time(now);
        let Ok(vc) = c.with_policy(p, t) else { return std::ptr::null_mut() };
        let mut packets: Vec<Packet> = vec![c.primary_key().key().clone().into()];
        if let Ok(s) = vc.primary_key().direct_key_signature() {
            packets.push(s.clone().into());
        }
        packets.extend(c.primary_key().self_revocations().map(|s| s.clone().into()));

        for (i, ua) in c.userids().enumerate() {
            if keep_uid[i] == 0 {
                continue;
            }
            let Ok(vua) = ua.clone().with_policy(p, t) else { continue };
            packets.push(ua.userid().clone().into());
            packets.push(vua.binding_signature().clone().into());
            packets.extend(ua.self_revocations().map(|s| s.clone().into()));
            for (n, &(u, s)) in sigs.iter().enumerate() {
                if u == i && keep_cert[n] != 0 {
                    packets.push(s.clone().into());
                }
            }
        }
        let strip = flags & 1 != 0; /* FSQ_REBUILD_STRIP */
        let mut attributes = 0;
        for ua in c.user_attributes().filter(|_| !strip) {
            let Ok(vua) = ua.clone().with_policy(p, t) else { continue };
            if attributes == max_attributes {
                break;
            }
            attributes += 1;
            packets.push(ua.user_attribute().clone().into());
            packets.push(vua.binding_signature().clone().into());
            packets.extend(ua.self_revocations().map(|s| s.clone().into()));
        }
        for ka in c.keys().subkeys().filter(|_| !strip) {
            let Ok(vka) = ka.clone().with_policy(p, t) else { continue };
            packets.push(ka.key().clone().into());
            packets.push(vka.binding_signature().clone().into());
            packets.extend(ka.self_revocations().map(|s| s.clone().into()));
        }
        match Cert::from_packets(packets.into_iter()) {
            Ok(cert) => Box::into_raw(Box::new(FsqCert { cert, facts: None })),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

/// Adds to DROP every holder's revocation of one component but the latest
/// the policy accepts that is dated no later than NOT_AFTER.
fn surplus_revocations<'a>(
    revs: impl Iterator<Item = &'a Signature>,
    p: &dyn Policy,
    not_after: SystemTime,
    drop: &mut Vec<[u8; 32]>,
) {
    let revs: Vec<&Signature> = revs.collect();
    let keep = revs
        .iter()
        .filter(|s| p.signature(s, HashAlgoSecurity::SecondPreImageResistance).is_ok())
        .filter(|s| s.signature_creation_time().map(|t| t <= not_after).unwrap_or(false))
        .max_by_key(|s| s.signature_creation_time())
        .copied();
    for s in revs {
        if !keep.map(|k| std::ptr::eq(k, s)).unwrap_or(false) {
            drop.push(sig_id(s));
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn fsq_cert_trim(cert: *const FsqCert, policy: *const FsqPolicy, not_after: i64) -> *mut FsqCert {
    if cert.is_null() || policy.is_null() {
        return std::ptr::null_mut();
    }
    let (c, p) = (&(*cert).cert, &(*policy).0);
    guard(std::ptr::null_mut(), || {
        let t = time(not_after);
        let mut drop = Vec::new();
        surplus_revocations(c.primary_key().self_revocations(), p, t, &mut drop);
        for ua in c.userids() {
            surplus_revocations(ua.self_revocations(), p, t, &mut drop);
        }
        for ua in c.user_attributes() {
            surplus_revocations(ua.self_revocations(), p, t, &mut drop);
        }
        for ka in c.keys().subkeys() {
            surplus_revocations(ka.self_revocations(), p, t, &mut drop);
        }
        let packets = c.clone().into_packets().filter(|pk| match pk {
            Packet::Signature(s) => !drop.contains(&sig_id(s)),
            _ => true,
        });
        match Cert::from_packets(packets) {
            Ok(cert) => Box::into_raw(Box::new(FsqCert { cert, facts: None })),
            Err(_) => std::ptr::null_mut(),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn fsq_cert_merge(a: *const FsqCert, b: *const FsqCert) -> *mut FsqCert {
    if a.is_null() || b.is_null() {
        return std::ptr::null_mut();
    }
    let (a, b) = (&(*a).cert, &(*b).cert);
    guard(std::ptr::null_mut(), || match a.clone().merge_public(b.clone()) {
        Ok(cert) => Box::into_raw(Box::new(FsqCert { cert, facts: None })),
        Err(_) => std::ptr::null_mut(),
    })
}

#[no_mangle]
pub unsafe extern "C" fn fsq_cert_serialize(cert: *const FsqCert, armor: c_int, out: *mut *mut u8, len: *mut usize) -> c_int {
    if cert.is_null() || out.is_null() || len.is_null() {
        return -1;
    }
    let c = &(*cert).cert;
    let r = guard(None, || {
        if armor != 0 {
            c.armored().to_vec().ok()
        } else {
            c.to_vec().ok()
        }
    });
    match r {
        Some(v) => {
            let b = v.into_boxed_slice();
            *len = b.len();
            *out = Box::into_raw(b) as *mut u8;
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn fsq_bytes_free(bytes: *mut u8, len: usize) {
    if !bytes.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(bytes, len)));
    }
}

/// For Rust callers (the fuzz target): the numbers of uids and
/// certifications in FACTS, whose fields are private.
pub unsafe fn fsq_facts_counts(facts: *const FsqFacts) -> (usize, usize) {
    ((*facts).n_uids, (*facts).n_certifications)
}
