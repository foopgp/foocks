#!/bin/bash
# propagation_test.sh FOOCKSD KEYRING_DIR - propagation between servers on
# this machine (SPEC.md § 9.2): A, B, C in a full mesh on 127.0.0.1, .2,
# .3 (a peer is its host name, so each has its own address). A submission
# to A reaches B and C, once, with no loop; one to B reaches A and C; D,
# started later with A for its only peer, catches up through A's journal.
# Exit 77 (skipped) without curl.
#
# Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
# Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

foocksd=$1 keyring=$2
command -v curl >/dev/null || { printf "propagation_test: Notice: no curl, skipped\n" ; exit 77 ; }

work=$(mktemp --directory "${TMPDIR:-/tmp}/foocks-propagation.XXXXXX")
declare -A pid=() addr=([A]=127.0.0.1 [B]=127.0.0.2 [C]=127.0.0.3 [D]=127.0.0.4 [E]=127.0.0.5 [F]=127.0.0.6
                        [G]=127.0.0.7 [H]=127.0.0.8 [Z]=127.0.0.99)
port=$((20000 + RANDOM % 20000))
cleanup() {
    local s
    for s in "${!pid[@]}" ; do kill "${pid[$s]}" 2>/dev/null || true ; done
    wait 2>/dev/null || true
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

url() {
    printf "http://%s:%s" "${addr[$1]}" "$port"
}

# start NAME PEER...
start() {
    local s=$1 p
    shift
    mkdir --parents "$work/$s/conf.d"
    {
        printf "name = %s\nstore = sqlite:%s/%s/foocks.db\nlisten = %s:%s\n" "${addr[$s]}" "$work" "$s" "${addr[$s]}" "$port"
        printf "root_fpr = %s\nroot_fpr += %s\nblocklist = %s\n" "$(fpr_of R1)" "$(fpr_of R2)" "$keyring/blocklist.txt"
        printf "peer =\n"
        for p in "$@" ; do printf "peer += hkp://%s:%s\n" "${addr[$p]}" "$port" ; done
        printf "%b" "${extra:-}"
    } > "$work/$s/conf.d/50-test.conf"
    "$foocksd" --conf "$work/$s/conf.d" 2> "$work/$s/foocksd.log" &
    pid[$s]=$!
    for _ in $(seq 100) ; do
        if curl --silent --output /dev/null "$(url "$s")/pks/stats" ; then return ; fi
        sleep 0.1
    done
}

certificates() {
    curl --silent "$(url "$1")/pks/stats?keys=certificates" | tr --delete --complement '0-9'
}

events() {
    curl --silent "$(url "$1")/pks/log?limit=500" | grep --count "\"event\": \"$2\"" || true
}

# wait_for NAME COUNT: until NAME holds COUNT certificates, 20 seconds at most.
wait_for() {
    for _ in $(seq 200) ; do
        if [[ "$(certificates "$1")" == "$2" ]] ; then return ; fi
        sleep 0.1
    done
}

start A B C
start B A C
start C A B

curl --silent --output /dev/null --data-urlencode "keytext@$keyring/keyring.pgp" "$(url A)/pks/add"
wait_for B "$accepted"
wait_for C "$accepted"
check "A has them all" "$(certificates A)" "$accepted"
check "B got them from A" "$(certificates B)" "$accepted"
check "C got them from A" "$(certificates C)" "$accepted"
sleep 1
check "A passed it on twice" "$(events A 'passed-on')" 2
check "B passed nothing on (C was in the list)" "$(events B 'passed-on')" 0
check "C passed nothing on (B was in the list)" "$(events C 'passed-on')" 0

curl --silent --output /dev/null --data-urlencode "keytext@$keyring/late.pgp" "$(url B)/pks/add"
wait_for A "$all"
wait_for C "$all"
check "GHOST, sent to B, reaches A" "$(certificates A)" "$all"
check "GHOST, sent to B, reaches C" "$(certificates C)" "$all"
sleep 1
check "B passed it on twice" "$(events B 'passed-on')" 2
check "A passed nothing more on" "$(events A 'passed-on')" 2
check "C linked UNK once GHOST came" \
    "$(curl --silent "$(url C)/pks/lookup?op=index&options=mr&search=0x$(fpr_of UNK)" | head --lines=1)" "info:1:1"

start D A
wait_for D "$all"
check "D, started later, caught up through A's journal" "$(certificates D)" "$all"
check "D's journal says so" "$(events D 'caught-up')" 1
check "D passed nothing on (A has them)" "$(events D 'passed-on')" 0

# A client (foodjis with several key servers) sends the same certificates
# to two peers at once: they converge, nothing loops, and the extra work
# is bounded (each of the two passes on at most once to each peer).
extra="" start F G H
extra="" start G F H
extra="" start H F G
curl --silent --output /dev/null --data-urlencode "keytext@$keyring/keyring.pgp" "$(url F)/pks/add" &
to_f=$!
curl --silent --output /dev/null --data-urlencode "keytext@$keyring/keyring.pgp" "$(url G)/pks/add" &
to_g=$!
wait "$to_f" "$to_g"
wait_for H "$accepted"
sleep 2
check "the same submission to F and G at once: H has them all" "$(certificates H)" "$accepted"
check "F and G have them all" "$(certificates F) $(certificates G)" "$accepted $accepted"
passed=$(( $(events F 'passed-on') + $(events G 'passed-on') ))
printf "info F and G passed on %s times\n" "$passed"
check "F and G passed on at most twice each" "$(( passed >= 2 && passed <= 4 ))" 1
check "H passed nothing on" "$(events H 'passed-on')" 0

# A peer nobody answers for: retried, then dropped after peer_retry.
extra="peer_retry = 1 second\n" start E Z
curl --silent --output /dev/null --data-urlencode "keytext@$keyring/late.pgp" "$(url E)/pks/add"
for _ in $(seq 100) ; do
    if [[ "$(events E dropped)" == 1 ]] ; then break ; fi
    sleep 0.2
done
check "an unreachable peer: dropped after peer_retry" "$(events E dropped)" 1

(( failures == 0 ))
