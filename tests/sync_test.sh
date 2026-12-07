#!/bin/bash
# sync_test.sh FOOCKSD FOOCKS FOOCKS_SYNC KEYRING_DIR - foocks-sync against a
# foocksd on this machine (SPEC.md § 9.4): a mirror with the server's rules
# ends with the server's own fingerprint tree (the same certificates, byte
# for byte), follows its deletions, in SQLite and in a pgp.cert.d; a merge
# into a GnuPG keyring adds the server's certificates and takes nothing
# away, not even what the server deleted. Exit 77 (skipped) without curl,
# python3 or gpg.
#
# Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
# Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

foocksd=$1 foocks=$2 sync=$3 keyring=$4
for tool in curl python3 gpg ; do
    command -v "$tool" >/dev/null || { printf "sync_test: Notice: no %s, skipped\n" "$tool" ; exit 77 ; }
done

work=$(mktemp --directory "${TMPDIR:-/tmp}/foocks-sync-test.XXXXXX")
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
rules=$(printf "root_fpr = %s\nroot_fpr += %s\nblocklist = %s\n" "$(fpr_of R1)" "$(fpr_of R2)" "$keyring/blocklist.txt")

# The server.
mkdir --mode=700 "$work/server" "$work/server/conf.d"
printf "store = sqlite:%s/server/foocks.db\nlisten = 127.0.0.1:%s\nunlinked_retention = 0 seconds\n%s\n" \
    "$work" "$port" "$rules" > "$work/server/conf.d/50-test.conf"
"$foocksd" --conf "$work/server/conf.d" 2> "$work/server/foocksd.log" &
pid=$!
for _ in $(seq 100) ; do
    if curl --silent --output /dev/null "$url/pks/stats" ; then break ; fi
    sleep 0.1
done
curl --silent --output /dev/null --data-urlencode "keytext@$keyring/keyring.pgp" "$url/pks/add"
curl --silent --output /dev/null --data-urlencode "keytext@$keyring/late.pgp" "$url/pks/add"

server_root() {
    curl --silent "$url/pks/fingerprints" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["count"], d["sha256"])'
}

# The root of a local store's tree, from its index.
local_root() {
    python3 - "$1" <<'EOF'
import sqlite3, sys
row = sqlite3.connect(sys.argv[1]).execute("SELECT count, lower(hex(hash)) FROM tree WHERE prefix = ''").fetchone()
print(*(row or (0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")))
EOF
}

# sync_conf NAME STORE MODE
sync_conf() {
    mkdir --parents --mode=700 "$work/$1/conf.d"
    printf "server = hkp://127.0.0.1:%s\nstore = %s\nmode = %s\n%s\n" "$port" "$2" "$3" "$rules" \
        > "$work/$1/conf.d/50-test.conf"
}
run_sync() {
    "$sync" --verbose --conf "$work/$1/conf.d"
}

# 1. A mirror in SQLite: the server's tree, then nothing more to fetch.
sync_conf mirror "sqlite:$work/mirror/foocks.db" mirror
run_sync mirror > "$work/mirror/1.out"
check "mirror, first run: the trees compared" "$(grep --count "(trees compared)" "$work/mirror/1.out")" 1
check "mirror: the server's own tree" "$(local_root "$work/mirror/foocks.db")" "$(server_root)"
run_sync mirror > "$work/mirror/2.out"
check "mirror, second run: nothing fetched" "$(grep --only-matching "[0-9]* certificates fetched" "$work/mirror/2.out")" \
    "0 certificates fetched"

# 2. The same, in Sequoia's certificate directory.
sync_conf certd "certd:$work/certd/pgp.cert.d" mirror
run_sync certd > /dev/null
check "mirror in a pgp.cert.d: the server's own tree" "$(local_root "$work/certd/pgp.cert.d/_foocks.sqlite")" \
    "$(server_root)"

# 3. A merge into a GnuPG keyring holding a certificate of its own and a
#    local signature on one the server serves.
export GNUPGHOME=$work/gnupg
mkdir --mode=700 "$GNUPGHOME"
gpg_=(gpg --batch --quiet --pinentry-mode loopback --passphrase '')
"${gpg_[@]}" --import "$keyring/keyring.pgp" 2>/dev/null || true
"${gpg_[@]}" --quick-gen-key "Mine <mine@example.org>" ed25519 cert never 2>/dev/null
mine=$("${gpg_[@]}" --with-colons --list-keys mine@example.org | awk -F: '/^fpr/ { print $10 ; exit }')
"${gpg_[@]}" --default-key "$mine" --quick-lsign-key "$(fpr_of A)" 2>/dev/null
# One local signature (class 10, l) on each of A's three user IDs.
local_sigs() {
    "${gpg_[@]}" --with-colons --list-sigs "$(fpr_of A)" 2>/dev/null \
        | awk -F: -v m="$mine" '$1 == "sig" && $11 == "10l" && $13 == m' | wc --lines
}
check "keyring: the local signatures, before" "$(local_sigs)" 3
sync_conf merge "keybox:$GNUPGHOME/pubring.kbx" merge
run_sync merge > "$work/merge/1.out"
check "merge: GHOST, from the server, now in the keyring" \
    "$("${gpg_[@]}" --with-colons --list-keys "$(fpr_of GHOST)" 2>/dev/null | grep --count '^pub')" 1
check "merge: the keyring's own certificate kept" \
    "$("${gpg_[@]}" --with-colons --list-keys "$mine" 2>/dev/null | grep --count '^pub')" 1
check "merge: the local signatures kept" "$(local_sigs)" 3
keys_before=$("${gpg_[@]}" --with-colons --list-keys 2>/dev/null | grep --count '^pub')

# 4. The server deletes (unlinked_retention = 0): the mirror follows, the
#    merge keeps everything.
"$foocks" --conf "$work/server/conf.d" clean > "$work/server/clean.out"
deleted=$(grep --only-matching "deleted [0-9]*" "$work/server/clean.out" | cut --delimiter=' ' --fields=2)
check "the server deleted some" "$(( deleted > 0 ))" 1
run_sync mirror > "$work/mirror/3.out"
check "mirror: the deletions followed" \
    "$(grep --only-matching "[0-9]* deleted" "$work/mirror/3.out" | cut --delimiter=' ' --fields=1)" "$deleted"
check "mirror: the server's own tree, after its deletions" "$(local_root "$work/mirror/foocks.db")" "$(server_root)"
run_sync merge > /dev/null
check "merge: nothing taken away" "$("${gpg_[@]}" --with-colons --list-keys 2>/dev/null | grep --count '^pub')" \
    "$keys_before"
check "merge: the local signatures still there" "$(local_sigs)" 3

# 5. A mirror into a GnuPG keyring: what the server does not serve goes,
#    the keyring's own certificate included.
export GNUPGHOME=$work/gnupg2
mkdir --mode=700 "$GNUPGHOME"
"${gpg_[@]}" --import "$keyring/keyring.pgp" 2>/dev/null || true
"${gpg_[@]}" --quick-gen-key "Mine <mine@example.org>" ed25519 cert never 2>/dev/null
sync_conf mirror2 "keybox:$GNUPGHOME/pubring.kbx" mirror
run_sync mirror2 > /dev/null
check "mirror into a keyring: its own certificate gone" \
    "$("${gpg_[@]}" --with-colons --list-keys mine@example.org 2>/dev/null | grep --count '^pub' || true)" 0
check "mirror into a keyring: the server's own tree" "$(local_root "$GNUPGHOME/pubring.kbx.foocks.sqlite")" \
    "$(server_root)"

(( failures == 0 ))
