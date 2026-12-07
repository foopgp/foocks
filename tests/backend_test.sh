#!/bin/bash
# backend_test.sh FOOCKS KEYRING_DIR KIND - the certd and keybox backends
# with the programs that share them: sq for certd, gpg for keybox.
#
# Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
# Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
#
# SPDX-License-Identifier: GPL-2.0-only
#
# foocks imports the test keyring; the other program reads every accepted
# certificate; it adds GHOST (late.pgp), foocks sync takes it in; ISO is
# removed behind foocks' back, foocks sync removes it; a last sync changes
# nothing. Exit 77 (skipped) when the other program is missing.

set -eu -o pipefail

foocks=$1 keyring=$2 kind=$3
case "$kind" in
    keybox) tool=gpg ;;
    certd)  tool=sq ;;
    *) printf "backend_test: Error: unknown kind '%s'\n" "$kind" >&2 ; exit 2 ;;
esac
command -v "$tool" >/dev/null || { printf "backend_test: Notice: no %s, skipped\n" "$tool" ; exit 77 ; }

work=$(mktemp --directory "${TMPDIR:-/tmp}/foocks-backend.XXXXXX")
trap 'rm -rf "${work:?}"' EXIT

fpr_of() {
    grep --perl-regexp "^$1\t" "$keyring/expected.tsv" | cut --fields=2
}

failures=0
check() {
    if [[ "$2" == "$3" ]] ; then
        printf "ok   %s\n" "$1"
    else
        printf "FAIL %s: expected '%s', got '%s'\n" "$1" "$3" "$2"
        failures=$((failures + 1))
    fi
}

mkdir --mode=700 "$work/conf.d" "$work/gnupg"
export GNUPGHOME=$work/gnupg SEQUOIA_HOME=$work/sequoia
if [[ "$kind" == keybox ]] ; then
    location=keybox:$work/gnupg/pubring.kbx
else
    location=certd:$work/pgp.cert.d
fi
printf "store = %s\nroot_fpr = %s\nroot_fpr += %s\nblocklist = %s\n" "$location" "$(fpr_of R1)" "$(fpr_of R2)" \
    "$keyring/blocklist.txt" > "$work/conf.d/50-test.conf"
run() {
    "$foocks" --conf "$work/conf.d" "$@"
}

# Accepted with pgpid_only = false, late.pgp aside. A keybox cannot hold
# PQV4: GnuPG 2.4 refuses a certificate carrying a version 6 signature, and
# the submission fails with its message.
accepted=$(awk -F'\t' '!/^#/ && $4 != "refused" && $6 !~ /^late.pgp/' "$keyring/expected.tsv" | wc --lines)
refused=$(( $(grep --count --invert-match '^#' "$keyring/expected.tsv") - 1 - accepted ))
failed=0
if [[ "$kind" == keybox ]] ; then
    failed=1
    accepted=$((accepted - 1))
fi
run import --verbose "$keyring/keyring.pgp" > "$work/import.out"
check "import" "$(tail --lines=1 "$work/import.out")" \
    "new $accepted, updated 0, unchanged 0, refused $refused, failed $failed"
if [[ "$kind" == keybox ]] ; then
    check "PQV4 fails with GnuPG's message" \
        "$(grep "^$(fpr_of PQV4)" "$work/import.out" | cut --fields=2-)" \
        "$(printf 'failed\tkeybox: packet(2) with unknown version 6')"
fi

# The other program reads them all.
if [[ "$kind" == keybox ]] ; then
    seen=$(gpg --batch --with-colons --list-keys 2>/dev/null | grep --count '^pub' || true)
    errors=$(gpg --batch --list-keys 2>&1 >/dev/null | grep --count --ignore-case 'error' || true)
    check "gpg reads the keybox without error" "$errors" 0
else
    seen=$(find "$work/pgp.cert.d" -mindepth 2 -type f | wc --lines)
    if sq --cert-store "$work/pgp.cert.d" cert list --gossip >/dev/null 2>&1 ; then got=0 ; else got=$? ; fi
    check "sq reads the directory" "$got" 0
fi
check "$tool sees every certificate" "$seen" "$accepted"

# The other program adds GHOST; foocks takes it in.
if [[ "$kind" == keybox ]] ; then
    if ! gpg --batch --import "$keyring/late.pgp" 2> "$work/gpg.err" ; then
        cat "$work/gpg.err"
    fi
else
    sq --cert-store "$work/pgp.cert.d" cert import "$keyring/late.pgp" >/dev/null 2>&1
fi
check "sync takes in what $tool added" "$(run sync | tail --lines=1)" \
    "new 1, updated 0, unchanged 0, refused 0, failed 0, removed 0"
if run get "0x$(fpr_of GHOST)" >/dev/null 2>&1 ; then got=found ; else got=absent ; fi
check "GHOST in foocks" "$got" found

# ISO removed behind foocks' back; foocks removes it.
iso=$(fpr_of ISO)
if [[ "$kind" == keybox ]] ; then
    if ! gpg --batch --yes --delete-keys "$iso" 2> "$work/gpg.err" ; then
        cat "$work/gpg.err"
    fi
else
    lower=${iso,,}
    rm --force "$work/pgp.cert.d/${lower:0:2}/${lower:2}"
fi
check "sync removes what was removed" "$(run sync | tail --lines=1)" \
    "new 0, updated 0, unchanged 0, refused 0, failed 0, removed 1"
if run get "0x$iso" >/dev/null 2>&1 ; then got=found ; else got=absent ; fi
check "ISO gone from foocks" "$got" absent

check "a last sync changes nothing" "$(run sync | tail --lines=1)" \
    "new 0, updated 0, unchanged 0, refused 0, failed 0, removed 0"

(( failures == 0 ))
