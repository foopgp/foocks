#!/bin/bash
# make.sh - the forms a submission of R1 and R2 can take (tests/forms_test.sh),
# made with gpg from ../secrets.pgp. Run from this directory.
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

fpr_of() {
    grep --perl-regexp "^$1\t" ../expected.tsv | cut --fields=2
}

GNUPGHOME=$(mktemp --directory)
export GNUPGHOME
trap 'gpgconf --kill all ; rm -rf "${GNUPGHOME:?}"' EXIT
# GnuPG stops at PQ6's version 6 key, after R1, R2 and A: enough here.
if ! gpg --batch --quiet --import ../secrets.pgp 2>/dev/null ; then
    gpg --batch --list-keys "$(fpr_of A)" >/dev/null
fi
r1=$(fpr_of R1) r2=$(fpr_of R2) a=$(fpr_of A)
gpg_=(gpg --batch --pinentry-mode loopback --passphrase '')

"${gpg_[@]}" --armor --export "$r1" "$r2" > 1-oneblock.asc
{ "${gpg_[@]}" --armor --export "$r1" ; "${gpg_[@]}" --armor --export "$r2" ; } > 2-twoblocks.asc
sed 's/PUBLIC KEY BLOCK/MESSAGE/' 1-oneblock.asc > 3-messagelabel.asc
"${gpg_[@]}" --export "$r1" "$r2" | "${gpg_[@]}" --armor --compress-algo zlib --store > 4-compressed.asc
"${gpg_[@]}" --armor --export "$r1" "$r2" | "${gpg_[@]}" --armor --local-user "$a" --sign > 5-signed.asc
"${gpg_[@]}" --armor --export-secret-keys "$r1" > 6-secret.asc
