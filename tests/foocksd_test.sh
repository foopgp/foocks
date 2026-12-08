#!/bin/bash
# foocksd_test.sh FOOCKSD KEYRING_DIR - the server on a local port: a
# submission with curl, a lookup and its headers, gpg --recv-keys, the
# statistics, the rate limit, a reload, a stop. Exit 77 (skipped) without
# curl.
#
# Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
# Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

foocksd=$1 keyring=$2
command -v curl >/dev/null || { printf "foocksd_test: Notice: no curl, skipped\n" ; exit 77 ; }

work=$(mktemp --directory "${TMPDIR:-/tmp}/foocksd-test.XXXXXX")
pid=
cleanup() {
    if [[ -n "$pid" ]] ; then kill "$pid" 2>/dev/null || true ; fi
    GNUPGHOME=$work/gnupg gpgconf --kill all 2>/dev/null || true
    rm -rf "${work:?}"
}
trap cleanup EXIT

fpr_of() {
    grep --perl-regexp "^$1\t" "$keyring/expected.tsv" | cut --fields=2
}

# Accepted with pgpid_only = false: in keyring.pgp, and with late.pgp.
accepted=$(awk -F'\t' '!/^#/ && $4 != "refused" && $6 !~ /^late.pgp/' "$keyring/expected.tsv" | wc --lines)
all=$((accepted + 1))

failures=0
check() {
    if [[ "$2" == "$3" ]] ; then
        printf "ok   %s\n" "$1"
    else
        printf "FAIL %s: expected '%s', got '%s'\n" "$1" "$3" "$2"
        failures=$((failures + 1))
    fi
}

port=$((20000 + RANDOM % 20000))
url=http://127.0.0.1:$port
mkdir --mode=700 "$work/conf.d" "$work/gnupg"
printf "store = sqlite:%s/foocks.db\nlisten = 127.0.0.1:%s\nroot_fpr = %s\nroot_fpr += %s\nblocklist = %s\nrate_post = 3\n" \
    "$work" "$port" "$(fpr_of R1)" "$(fpr_of R2)" "$keyring/blocklist.txt" > "$work/conf.d/50-test.conf"
"$foocksd" --conf "$work/conf.d" 2> "$work/foocksd.log" &
pid=$!
for _ in $(seq 100) ; do
    if curl --silent --output /dev/null "$url/pks/stats" ; then break ; fi
    sleep 0.1
done

code=$(curl --silent --output "$work/add.out" --write-out '%{http_code}' \
    --data-urlencode "keytext@$keyring/keyring.pgp" "$url/pks/add")
check "POST /pks/add" "$code" 200
check "all new" "$(grep --count ' new$' "$work/add.out")" "$accepted"

curl --silent --dump-header "$work/headers" --output "$work/r1.asc" "$url/pks/lookup?op=get&search=0x$(fpr_of R1)"
check "op=get: armored" "$(head --lines=1 "$work/r1.asc")" "-----BEGIN PGP PUBLIC KEY BLOCK-----"
check "op=get: X-HKP-Multi-Search" "$(grep --ignore-case '^x-hkp-multi-search:' "$work/headers" | tr -d '\r')" \
    "X-HKP-Multi-Search: 100"
check "op=get: CORS" "$(grep --ignore-case '^access-control-allow-origin:' "$work/headers" | tr -d '\r')" \
    "Access-Control-Allow-Origin: *"
check "op=get: Last-Modified, an HTTP date" \
    "$(grep --ignore-case --count --extended-regexp '^last-modified: [A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} GMT' "$work/headers")" 1
check "op=get, nothing: 404" \
    "$(curl --silent --output /dev/null --write-out '%{http_code}' "$url/pks/lookup?op=get&search=nobody@example.org")" 404

if command -v gpg >/dev/null && command -v dirmngr >/dev/null ; then
    if GNUPGHOME=$work/gnupg gpg --batch --keyserver "hkp://127.0.0.1:$port" \
        --recv-keys "$(fpr_of R1)" "$(fpr_of R2)" 2>/dev/null ; then got=0 ; else got=$? ; fi
    check "gpg --recv-keys" "$got" 0
    check "gpg has both" "$(GNUPGHOME=$work/gnupg gpg --batch --with-colons --list-keys 2>/dev/null | grep --count '^pub')" 2
fi

check "/pks/stats" "$(curl --silent "$url/pks/stats?keys=certificates" | tr -d ' \n')" "{\"certificates\":$accepted}"

# /pks/log and /pks/fingerprints as another program reads them (SPEC § 6.2, § 10).
if command -v python3 >/dev/null ; then
    if python3 "$(dirname "$0")/tree_check.py" "$url" ; then got=0 ; else got=$? ; fi
    check "tree_check.py" "$got" 0
fi

# rate_post = 3: the submission above, two more, then 429.
codes=
for _ in 1 2 3 ; do
    codes+=$(curl --silent --output /dev/null --write-out '%{http_code} ' --data 'keytext=x' "$url/pks/add")
done
check "rate limit" "$codes" "400 400 429 "

kill -HUP "$pid"
sleep 1.5
check "reload" "$(grep --count 'configuration reloaded' "$work/foocksd.log")" 1
kill "$pid"
wait "$pid" || true
pid=
check "stop" "$(tail --lines=1 "$work/foocksd.log")" "foocksd: stopped"

(( failures == 0 ))
