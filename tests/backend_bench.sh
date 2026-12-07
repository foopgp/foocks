#!/bin/bash
# backend_bench.sh FOOCKS KEYRING ROOT_FPR ONE - time each backend on
# KEYRING (made by perfgen): importing it whole, importing it again,
# adding ONE certificate (another file) to the full store, syncing with
# nothing changed. One TSV line per backend.
#
# Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
# Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
#
# SPDX-License-Identifier: GPL-2.0-only

set -eu -o pipefail

foocks=$1 keyring=$2 root=$3 one=$4
work=$(mktemp --directory "${TMPDIR:-/tmp}/foocks-bench.XXXXXX")
trap 'rm -rf "${work:?}"' EXIT
TIMEFORMAT=%R

seconds() {
    { time "$@" >/dev/null 2>&1 ; } 2>&1
}

printf "backend\timport\treimport\tadd one\tsync\tsize\n"
for kind in sqlite certd keybox ; do
    dir=$work/$kind
    mkdir --parents --mode=700 "$dir/conf.d"
    case "$kind" in
        sqlite) location=sqlite:$dir/foocks.db ;;
        certd)  location=certd:$dir/pgp.cert.d ;;
        keybox) location=keybox:$dir/pubring.kbx ;;
    esac
    printf "store = %s\nroot_fpr = %s\n" "$location" "$root" > "$dir/conf.d/50-bench.conf"
    run=("$foocks" --conf "$dir/conf.d")
    import=$(seconds "${run[@]}" import "$keyring")
    reimport=$(seconds "${run[@]}" import "$keyring")
    add=$(seconds "${run[@]}" import "$one")
    if [[ "$kind" == sqlite ]] ; then
        sync=-
    else
        sync=$(seconds "${run[@]}" sync)
    fi
    size=$(du --summarize --bytes "$dir" | cut --fields=1)
    printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$kind" "$import" "$reimport" "$add" "$sync" "$size"
done
