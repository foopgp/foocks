#!/bin/bash
# make.sh - ISO with every user ID revoked (1-revoked.pgp: Broken, no
# live user ID), then with a new one (2-mended.pgp), made with sq from
# ../secrets.pgp. Run from this directory.
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

iso=$(grep --perl-regexp '^ISO\t' ../expected.tsv | cut --fields=2)
SQ_HOME=$(mktemp --directory)
trap 'rm -rf "${SQ_HOME:?}"' EXIT
sq_=(sq --home "$SQ_HOME" --batch)

# The version 6 key of PQ6 stops the import: ISO is in by then.
"${sq_[@]}" key import ../secrets.pgp >/dev/null 2>&1 || true
for uid in "FN:Test ISO" "Test ISO <iso@example.org>" "UID:urn:eid:u4TESTISO" ; do
    "${sq_[@]}" --time 2026-02-01 key userid revoke --cert "$iso" --userid "$uid" \
        --reason retired --message test
done
"${sq_[@]}" cert export --cert "$iso" > 1-revoked.pgp
"${sq_[@]}" --time 2026-03-01 key userid add --cert "$iso" --userid "Test ISO <iso2@example.org>"
"${sq_[@]}" cert export --cert "$iso" > 2-mended.pgp
