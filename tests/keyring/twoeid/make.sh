#!/bin/bash
# make.sh - ISO given a second eid uid (1-two.pgp: Broken, two live eids),
# then with the first one revoked (2-mended.pgp), as when a certificate
# changes hands; made with sq from ../secrets.pgp. Run from this directory.
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

iso=$(grep --perl-regexp '^ISO\t' ../expected.tsv | cut --fields=2)
SQ_HOME=$(mktemp --directory)
trap 'rm -rf "${SQ_HOME:?}"' EXIT
sq_=(sq --home "$SQ_HOME" --batch)

# The version 6 key of PQ6 stops the import: ISO is in by then.
"${sq_[@]}" key import ../secrets.pgp >/dev/null 2>&1 || true
"${sq_[@]}" --time 2026-02-01 key userid add --cert "$iso" --userid "UID:urn:eid:u4TESTISO2" \
    --allow-non-canonical-userids
"${sq_[@]}" cert export --cert "$iso" > 1-two.pgp
"${sq_[@]}" --time 2026-03-01 key userid revoke --cert "$iso" --userid "UID:urn:eid:u4TESTISO" \
    --reason retired --message test
"${sq_[@]}" cert export --cert "$iso" > 2-mended.pgp
