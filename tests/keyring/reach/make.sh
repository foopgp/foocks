#!/bin/bash
# make.sh - certificates that change after they arrived, for the
# incremental reachability (tests/reach_test.c): what the main test keyring
# cannot show, as its revocations and expiries are there from the start.
# Made up (example.org), with GnuPG, at fixed dates. Run from this
# directory; the files are kept, the keys thrown away.
#
#   RT -> A -> B -> C          the short way to C: depth 3
#   RT -> X -> Y -> Z -> C     the long way: depth 4
#
# A expires on 2028-01-01. base.pgp: all of them, as first seen.
# a-revoked.pgp: A revoked by its holder. b-certrev.pgp: B, A's
# certification revoked by A. Either way, or A's expiry, B goes unlinked
# and C falls back to depth 4. root.txt: RT's fingerprint.
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

GNUPGHOME=$(mktemp --directory)
export GNUPGHOME
trap 'gpgconf --kill all ; rm -rf "${GNUPGHOME:?}"' EXIT
gpg_=(gpg --batch --quiet --pinentry-mode loopback --passphrase '' --faked-system-time 20260101T120000!)

declare -A fpr
for n in RT A B C X Y Z ; do
    expiry=never
    if [[ "$n" == A ]] ; then expiry=2028-01-01 ; fi
    "${gpg_[@]}" --quick-gen-key "UID:urn:eid:u4REACH$n" ed25519 cert "$expiry"
    fpr[$n]=$("${gpg_[@]}" --with-colons --list-keys "UID:urn:eid:u4REACH$n" | awk -F: '/^fpr/ { print $10 ; exit }')
    "${gpg_[@]}" --quick-add-uid "${fpr[$n]}" "FN:Reach $n"
    "${gpg_[@]}" --quick-add-uid "${fpr[$n]}" "Reach $n <reach-$n@example.org>"
done

# certify SIGNER TARGET: every user ID of TARGET.
certify() {
    "${gpg_[@]}" --default-key "${fpr[$1]}" --quick-sign-key "${fpr[$2]}"
}
certify RT A
certify A B
certify B C
certify RT X
certify X Y
certify Y Z
certify Z C

"${gpg_[@]}" --export "${fpr[RT]}" "${fpr[A]}" "${fpr[B]}" "${fpr[C]}" "${fpr[X]}" "${fpr[Y]}" "${fpr[Z]}" > base.pgp
printf "%s\n" "${fpr[RT]}" > root.txt

# A's certifications of B, revoked by A (a day later).
gpg2_=(gpg --batch --quiet --pinentry-mode loopback --passphrase '' --faked-system-time 20260102T120000!)
for uid in "UID:urn:eid:u4REACHB" "FN:Reach B" "Reach B <reach-B@example.org>" ; do
    "${gpg2_[@]}" --quick-revoke-sig "${fpr[B]}" "${fpr[A]}" "$uid"
done
"${gpg_[@]}" --export "${fpr[B]}" > b-certrev.pgp

# A revoked by its holder, with the revocation GnuPG made at its creation.
sed 's/^:-----BEGIN/-----BEGIN/' "$GNUPGHOME/openpgp-revocs.d/${fpr[A]}.rev" > "$GNUPGHOME/a.rev"
"${gpg2_[@]}" --import "$GNUPGHOME/a.rev"
"${gpg_[@]}" --export "${fpr[A]}" > a-revoked.pgp
