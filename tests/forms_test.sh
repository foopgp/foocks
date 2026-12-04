#!/bin/bash
# forms_test.sh FOOCKS KEYRING_DIR - the forms a submission takes
# (keyring/forms/): one armored block, several, labelled MESSAGE,
# compressed, signed, a secret key; and a decompression bomb.
#
# Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
# Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

foocks=$1 keyring=$2
work=$(mktemp --directory "${TMPDIR:-/tmp}/foocks-forms.XXXXXX")
trap 'rm -rf "${work:?}"' EXIT

failures=0
check() {
    if [[ "$2" == "$3" ]] ; then
        printf "ok   %s\n" "$1"
    else
        printf "FAIL %s: expected '%s', got '%s'\n" "$1" "$3" "$2"
        failures=$((failures + 1))
    fi
}

mkdir "$work/conf.d"
# import FILE: into a store of its own, named after FILE.
import() {
    printf "store = sqlite:%s/%s.db\n" "$work" "$(basename "$1")" > "$work/conf.d/50-test.conf"
    "$foocks" --conf "$work/conf.d" import "$1" | tail --lines=1
}

both="new 2, updated 0, unchanged 0, refused 0, failed 0"
check "one armored block, two certificates" "$(import "$keyring/forms/1-oneblock.asc")" "$both"
check "two armored blocks" "$(import "$keyring/forms/2-twoblocks.asc")" "$both"
check "labelled PGP MESSAGE" "$(import "$keyring/forms/3-messagelabel.asc")" "$both"
check "compressed message" "$(import "$keyring/forms/4-compressed.asc")" "$both"
check "signed message" "$(import "$keyring/forms/5-signed.asc")" "$both"
check "a secret key: its public part" "$(import "$keyring/forms/6-secret.asc")" \
    "new 1, updated 0, unchanged 0, refused 0, failed 0"
if command -v sqlite3 >/dev/null ; then
    # The first packet: public key (new format C6, old 98 to 9B), not secret.
    check "no secret key stored" \
        "$(sqlite3 "$work/6-secret.asc.db" "SELECT hex(substr(data, 1, 1)) FROM cert")" C6
fi

# A compressed literal of 100 MB of zeros, a few hundred kilobytes: refused
# (64 MB at most), quickly.
if command -v python3 >/dev/null ; then
    python3 -I - "$work/bomb.pgp" <<'PY'
import struct, sys, zlib
body = b"b\0\0\0\0\0" + bytes(100 << 20)
literal = bytes([0xC0 | 11, 0xFF]) + struct.pack(">I", len(body)) + body
z = b"\x02" + zlib.compress(literal, 9)
open(sys.argv[1], "wb").write(bytes([0xC0 | 8, 0xFF]) + struct.pack(">I", len(z)) + z)
PY
    start=$SECONDS
    check "a decompression bomb: refused" "$(import "$work/bomb.pgp")" \
        "new 0, updated 0, unchanged 0, refused 1, failed 0"
    check "a decompression bomb: in under 10 seconds" "$(( SECONDS - start < 10 ))" 1
fi

(( failures == 0 ))
