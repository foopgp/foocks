#!/bin/bash
# make.sh - ISO's eid uid certified by issuers of every status, for the
# ceiling per uid (SPEC § 3.3), made with sq from ../secrets.pgp. Run from
# this directory.
#
# Under pgpid_only, once the main keyring is stored and submitted at
# 2026-06-01T00:00Z, the issuers are, worst first:
#
#   LEG     Broken (no eid uid)       2026-01-15
#   REVCER  Revoked                   2026-01-15
#   EXPC    Expired                   2026-01-15
#   GHOST   absent (late.pgp unsent)  2026-05-01
#   X       Unlinked                  2026-05-10
#   H9      Unlinked                  2026-05-20
#   R1      Linked                    2026-06-01T00:00Z
#   H8      Linked                    2026-06-01T01:00Z, within the clock skew (2 hours)
#   R2      Linked                    2026-06-01T03:00Z, too far in the future: never kept
#
# iso.pgp: ISO with these certifications.
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

fpr() {
    grep --perl-regexp "^$1\t" ../expected.tsv | cut --fields=2
}
SQ_HOME=$(mktemp --directory)
trap 'rm -rf "${SQ_HOME:?}"' EXIT
sq_=(sq --home "$SQ_HOME" --batch)

# The version 6 key of PQ6 stops the import: the others are in by then.
"${sq_[@]}" key import ../secrets.pgp >/dev/null 2>&1 || true
"${sq_[@]}" cert import ../late.pgp >/dev/null 2>&1

iso=$(fpr ISO)
certify() {
    "${sq_[@]}" --time "$2" pki vouch add --certifier "$(fpr "$1")" --cert "$iso" \
        --userid "UID:urn:eid:u4TESTISO" >/dev/null 2>&1
}
certify LEG 2026-01-15
certify REVCER 2026-01-15
certify EXPC 2026-01-15
certify GHOST 2026-05-01
certify X 2026-05-10
certify H9 2026-05-20
certify R1 2026-06-01T00:00:00Z
certify H8 2026-06-01T01:00:00Z
certify R2 2026-06-01T03:00:00Z
"${sq_[@]}" cert export --cert "$iso" > iso.pgp
