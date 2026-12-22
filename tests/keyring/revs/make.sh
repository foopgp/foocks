#!/bin/bash
# make.sh - ISO with several revocations by its holder (SPEC § 3.1), made
# with sq from ../secrets.pgp. Run from this directory. revs.pgp: its
# address uid revoked on 2026-02-01, 2026-03-01 and 2026-04-01, and on
# 2036-01-01 (in the future); its FN: uid revoked on 2036-01-01 only;
# its subkey revoked on 2026-02-01 and 2026-03-01. Only the 2026-04-01
# revocation of the address uid and the 2026-03-01 one of the subkey are
# kept; the FN: uid stays live.
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

iso=$(grep --perl-regexp '^ISO\t' ../expected.tsv | cut --fields=2)
SQ_HOME=$(mktemp --directory)
trap 'rm -rf "${SQ_HOME:?}"' EXIT
sq_=(sq --home "$SQ_HOME" --batch)

# The version 6 key of PQ6 stops the import: ISO is in by then.
"${sq_[@]}" key import ../secrets.pgp >/dev/null 2>&1 || true
for t in 2026-02-01 2026-03-01 2026-04-01 2036-01-01 ; do
    "${sq_[@]}" --time "$t" key userid revoke --cert "$iso" --userid "Test ISO <iso@example.org>" \
        --reason retired --message "test $t"
done
"${sq_[@]}" --time 2036-01-01 key userid revoke --cert "$iso" --userid "FN:Test ISO" \
    --reason retired --message "test 2036-01-01"
sub=$("${sq_[@]}" inspect --cert "$iso" | sed --silent --regexp-extended 's/^ +Subkey: ([0-9A-F]+)$/\1/p' | head --lines=1)
for t in 2026-02-01 2026-03-01 ; do
    "${sq_[@]}" --time "$t" key subkey revoke --cert "$iso" --key "$sub" \
        --reason retired --message "test $t"
done
"${sq_[@]}" cert export --cert "$iso" > revs.pgp
