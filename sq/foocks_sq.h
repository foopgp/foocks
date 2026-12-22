/* foocks_sq.h - what the packets say: foocks' interface to Sequoia.
 *
 * Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
 * Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
 *
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * The Rust side parses, verifies, merges, rebuilds and serializes
 * certificates. It takes no decision of foocks' own: the C side reads the
 * facts, decides what to keep (SPEC.md), and asks for a rebuild.
 *
 * Handles are opaque and freed by the function named for them. Times are
 * seconds since the epoch. No function keeps a pointer it was given.
 */
#ifndef FOOCKS_SQ_H
#define FOOCKS_SQ_H

#include <stddef.h>
#include <stdint.h>

typedef struct fsq_policy fsq_policy;
typedef struct fsq_cert fsq_cert;

/* Sequoia's standard policy, without cut-off dates for hashes: SHA-1
 * accepted at every date if ACCEPT_SHA1, refused at every date otherwise;
 * MD5 and RIPEMD-160 refused at every date; so are keys of RSA under 2048
 * bits, DSA and ElGamal: a certificate whose primary key is one of them has
 * no valid self-signature (FSQ_INVALID), a subkey that is one of them is
 * left out by fsq_cert_rebuild(). */
fsq_policy *fsq_policy_new(int accept_sha1);
void fsq_policy_free(fsq_policy *policy);

/* Called once per certificate found by fsq_parse(): CERT is the callee's to
 * free; or CERT is NULL and ERROR says why a part could not be read. */
typedef void (*fsq_cert_cb)(void *ctx, fsq_cert *cert, const char *error);

/* Parse DATA[0..LEN], binary or armored. Returns the number of
 * certificates passed to CB, or -1 if DATA cannot be read at all. */
long fsq_parse(const uint8_t *data, size_t len, fsq_cert_cb cb, void *ctx);
void fsq_cert_free(fsq_cert *cert);

enum fsq_state {
    FSQ_LIVE = 0,     /* valid, not revoked, not expired */
    FSQ_REVOKED = 1, /* revoked by its holder */
    FSQ_EXPIRED = 2,
    FSQ_INVALID = 3, /* no valid self-signature under the policy */
};

enum fsq_sig_type {
    FSQ_CERTIFICATION = 0,          /* types 0x10 to 0x13 */
    FSQ_CERTIFICATION_REVOCATION = 1, /* type 0x30 */
};

struct fsq_uid {
    const uint8_t *value; /* as in the packet: not NUL-terminated, maybe not UTF-8 */
    size_t len;
    int bound;   /* has a valid binding self-signature */
    int revoked; /* revoked by the holder */
    int primary; /* the primary uid, as Sequoia picks it under the policy */
};

/* A signature on a uid by another key than the certificate's own. */
struct fsq_certification {
    size_t uid;        /* index in fsq_facts.uids */
    int type;        /* enum fsq_sig_type */
    uint8_t issuer[32]; /* issuer fingerprint (20 or 32 bytes), else key ID (8) */
    size_t issuer_len;
    int64_t created;
    int hash_algo; /* RFC 9580 § 9.5 */
    int pk_algo;   /* RFC 9580 § 9.1 */
    uint8_t id[32]; /* SHA-256 of the signature: the same certification,
                       whatever copy it arrives in */
};

struct fsq_subkey {
    uint8_t fpr[32];
    size_t fpr_len;
};

struct fsq_facts {
    int version;
    uint8_t fpr[32];
    size_t fpr_len;
    int state; /* enum fsq_state */
    int64_t created;
    int64_t expires;    /* 0: does not expire */
    int64_t revoked_at; /* FSQ_REVOKED: when (the latest revocation), else 0 */
    int pk_algo;        /* the primary key's, RFC 9580 § 9.1 */
    int bits;           /* the primary key's size, 0 if unknown */
    size_t n_uids;
    const struct fsq_uid *uids;
    size_t n_certifications;
    const struct fsq_certification *certifications;
    size_t n_subkeys;
    const struct fsq_subkey *subkeys;
};

/* Every user attribute of CERT, in order: its rank (0, 1, ...), whether
 * its holder revoked it at NOW, and its JPEG image -- NULL and 0 when it
 * holds none. The image is valid during the call only: copy what is kept.
 * The number of attributes, or -1. */
typedef void (*fsq_attribute_cb)(void *ctx, size_t index, int revoked, const uint8_t *jpeg, size_t len);
long fsq_cert_attributes(const fsq_cert *cert, const fsq_policy *policy, int64_t now, fsq_attribute_cb cb,
                         void *ctx);

/* Every self-signature on the user IDs of CERT, uid by uid in their order
 * (the binding signatures, newest first, then the revocations): the uid's
 * rank, whether it is a revocation, its creation time. The number of
 * them, or -1. */
typedef void (*fsq_self_sig_cb)(void *ctx, size_t uid, int revocation, int64_t created);
long fsq_cert_self_sigs(const fsq_cert *cert, fsq_self_sig_cb cb, void *ctx);

/* DATA (binary certificates) in one ASCII-armored public key block. Free
 * with fsq_bytes_free(). 0, or -1. */
int fsq_armor(const uint8_t *data, size_t len, uint8_t **out, size_t *out_len);

/* The certificates DATA carries, as a binary sequence: every armored block
 * (not only the first); inside a message (compressed, literal data,
 * signed: "BEGIN PGP MESSAGE"), the content of its literal data,
 * unwrapped in turn (armored or not), the message's own signature
 * ignored; certificates compressed without literal data. A plain sequence
 * of certificates comes out byte for byte. At most 64 MB out, 4 levels of
 * literal data. Free with fsq_bytes_free(). 0; -1 if DATA cannot be read;
 * -2 if it holds secret key material (nothing out). */
int fsq_unwrap(const uint8_t *data, size_t len, uint8_t **out, size_t *out_len);

/* DATA without its ASCII armor, if it has one (else a copy). Free with
 * fsq_bytes_free(). 0, or -1 if the armor cannot be read. */
int fsq_dearmor(const uint8_t *data, size_t len, uint8_t **out, size_t *out_len);

/* CERT's fingerprint into OUT (32 bytes room), its length into LEN; no
 * signature verified. 0, or -1 on error. */
int fsq_cert_fingerprint(const fsq_cert *cert, uint8_t *out, size_t *len);

/* What CERT holds, judged under POLICY at NOW. Owned by CERT: valid until
 * CERT is freed or fsq_cert_facts() is called on it again. NULL on error. */
const struct fsq_facts *fsq_cert_facts(fsq_cert *cert, const fsq_policy *policy, int64_t now);

enum fsq_verdict {
    FSQ_VALID = 1,
    FSQ_BAD = 0,          /* does not verify */
    FSQ_UNSUPPORTED = -1, /* an algorithm the library does not know */
    FSQ_REFUSED = -2,     /* verifies, but the policy refuses it (SHA-1...) */
    FSQ_ERROR = -3,
};

/* Verify certification number N of TARGET (index in its facts) as made by
 * ISSUER. Returns an enum fsq_verdict. */
int fsq_certification_verify(fsq_cert *target, size_t n, fsq_cert *issuer,
                 const fsq_policy *policy, int64_t now);

/* A new certificate holding: the primary key with its latest valid
 * self-signature and its revocations; the valid subkeys and user
 * attributes, likewise (MAX_ATTRIBUTES of them at most), unless FLAGS has
 * FSQ_REBUILD_STRIP (a revoked certificate kept stripped, SPEC § 5.2); the
 * uids where KEEP_UID[i] is
 * non-zero, likewise; the certifications where KEEP_CERTIFICATION[n] is
 * non-zero (indexes of the facts). NULL if CERT has no valid
 * self-signature. */
#define FSQ_REBUILD_STRIP 1
fsq_cert *fsq_cert_rebuild(fsq_cert *cert, const fsq_policy *policy, int64_t now,
                           const uint8_t *keep_uid, const uint8_t *keep_certification, int flags,
                           size_t max_attributes);

/* A copy of CERT where the primary key, each uid, user attribute and
 * subkey keeps one revocation by the holder at most: the latest that
 * POLICY accepts and that is dated no later than NOT_AFTER (SPEC § 3.1).
 * NULL on failure. */
fsq_cert *fsq_cert_trim(const fsq_cert *cert, const fsq_policy *policy, int64_t not_after);

/* Union of two copies of the same certificate; NULL if the fingerprints
 * differ. */
fsq_cert *fsq_cert_merge(const fsq_cert *a, const fsq_cert *b);

/* CERT as bytes, armored if ARMOR. Free with fsq_bytes_free(). */
int fsq_cert_serialize(const fsq_cert *cert, int armor, uint8_t **out, size_t *len);
void fsq_bytes_free(uint8_t *bytes, size_t len);

#endif /* FOOCKS_SQ_H */
