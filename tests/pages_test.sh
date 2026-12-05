#!/bin/bash
# pages_test.sh FOOCKSD HTML_DIR - foocksd serves the static pages beside
# HKP (SPEC.md § 6): a directory's index.html, a redirection to add the
# slash, the files byte for byte with their types, nothing outside the
# directory, HKP untouched; none with html empty. Exit 77 (skipped)
# without curl.
#
# Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
# Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

foocksd=$1 html=$2
command -v curl >/dev/null || { printf "pages_test: Notice: no curl, skipped\n" ; exit 77 ; }

work=$(mktemp --directory "${TMPDIR:-/tmp}/foocks-pages-test.XXXXXX")
pid=
cleanup() {
    if [[ -n "$pid" ]] ; then kill "$pid" 2>/dev/null || true ; fi
    rm -rf "${work:?}"
}
trap cleanup EXIT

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
# start HTML: foocksd serving the pages of HTML
start() {
    if [[ -n "$pid" ]] ; then kill "$pid" ; wait "$pid" 2>/dev/null || true ; fi
    mkdir --parents --mode=700 "$work/conf.d"
    printf "store = sqlite:%s/foocks.db\nlisten = 127.0.0.1:%s\nhtml = %s\n" "$work" "$port" "$1" \
        > "$work/conf.d/50-test.conf"
    "$foocksd" --conf "$work/conf.d" 2>> "$work/foocksd.log" &
    pid=$!
    for _ in $(seq 100) ; do
        if curl --silent --output /dev/null "$url/pks/stats" ; then return ; fi
        sleep 0.1
    done
}
# status PATH [CURL OPTIONS]: the HTTP status, and the Location if any
status() {
    local path=$1
    shift
    curl --silent --path-as-is --output /dev/null --write-out '%{http_code}%{redirect_url}' "$@" "$url$path"
}
ctype() {
    curl --silent --output /dev/null --write-out '%{content_type}' "$url$1"
}

# A page directory of our own, with a file beside it that must not be served.
mkdir --parents "$work/html/sub" "$work/html/.hidden"
cp "$html/index.html" "$work/html/index.html"
cp "$html/pks/index.html" "$work/html/sub/index.html"
printf "secret\n" > "$work/outside.txt"
printf "secret\n" > "$work/html/.hidden/f.txt"
cp "$html/images/logos/openUDC_logo.png" "$work/html/logo.png"
mkdir "$work/html/pks"
cp "$html/pks/index.html" "$work/html/pks/index.html"

start "$work/html"
check "/: index.html" "$(curl --silent "$url/" | cmp - "$work/html/index.html" && echo same)" same
check "/ is HTML" "$(ctype /)" "text/html; charset=utf-8"
check "/sub: the slash added" "$(status /sub)" "301$url/sub/"
check "/sub/: its index.html" "$(status /sub/)" 200
check "/pks/: the search page" "$(curl --silent "$url/pks/" | cmp - "$work/html/pks/index.html" && echo same)" same
check "a PNG, byte for byte" "$(curl --silent "$url/logo.png" | cmp - "$work/html/logo.png" && echo same)" same
check "a PNG is image/png" "$(ctype /logo.png)" "image/png"
check "a missing page" "$(status /nope.html)" 404
check "not outside the directory" "$(status /../outside.txt)" 404
check "not outside the directory, escaped" "$(status /%2e%2e/outside.txt)" 404
check "no hidden file" "$(status /.hidden/f.txt)" 404
check "no POST to a page" "$(status /index.html --data x=1)" 405
check "HKP still HKP" "$(status /pks/stats)" 200
check "an unknown operation is HKP's 404" "$(status /pks/nope)" 404

start ""
check "html empty: no page" "$(status /)" 404
check "html empty: HKP still there" "$(status /pks/stats)" 200

(( failures == 0 ))
