#!/usr/bin/python3
# tree_check.py BASE_URL - what a program of another author would check of
# a foocks server, from SPEC.md alone: /pks/log and /pks/fingerprints in
# format 1, each node's hash recomputed from the fingerprints served, each
# sha256 against the copy op=get serves, the journal's last word on each
# certificate against its copy now. Prints "ok ..." or "FAIL ...", exits 1
# on a failure.
#
# Copyright 2026 Jean-Jacques Brucker (u4sRyUhEbNU5OwyLEjfSwaXAe_42.17-002.76) <jjbrucker@foopgp.org>
# Copyright 2026 Mnêmê (u5001777236237.945e_43.30_005.38 claude-opus-5-5) <mneme@foopgp.org>
#
# SPDX-License-Identifier: GPL-2.0-only

import base64
import hashlib
import json
import re
import sys
import urllib.request

base = sys.argv[1].rstrip("/")
failures = 0


def check(what, got, expected):
    global failures
    if got == expected:
        print(f"ok   {what}")
    else:
        print(f"FAIL {what}: expected {expected!r}, got {got!r}")
        failures += 1


def get(path):
    with urllib.request.urlopen(base + path) as r:
        return r.read()


def dearmor(text):
    body = re.search(rb"-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n(.*?)-----END", text, re.S).group(1)
    lines = body.split(b"\n")
    while lines and b":" in lines[0]:  # armor headers
        lines.pop(0)
    data = b"".join(l.strip() for l in lines if l.strip() and not l.startswith(b"="))
    return base64.b64decode(data)


def leaf_hash(entries):
    lines = "".join(f"{e['fingerprint']} {e['sha256']}\n" for e in sorted(entries, key=lambda e: e["fingerprint"]))
    return hashlib.sha256(lines.encode()).hexdigest()


def node_hash(prefix, entries):
    """The hash of the node PREFIX of the fixed tree, from the entries below it."""
    if len(prefix) == 6:
        return leaf_hash(entries)
    children = {}
    for e in entries:
        children.setdefault(e["fingerprint"][: len(prefix) + 2], []).append(e)
    lines = "".join(f"{p} {len(children[p])} {node_hash(p, children[p])}\n" for p in sorted(children))
    return hashlib.sha256(lines.encode()).hexdigest()


log = json.loads(get("/pks/log?after=0&limit=500"))
check("/pks/log: format 1", log.get("format"), 1)
check("/pks/log: a journal identity", bool(re.fullmatch(r"[0-9a-f]{32}", log.get("journal", ""))), True)
seqs = [e["seq"] for e in log["entries"]]
check("/pks/log?after=0: oldest first", seqs, sorted(seqs))
check("/pks/log: last_seq is the newest", log["last_seq"], seqs[-1] if seqs else 0)
later = json.loads(get(f"/pks/log?after={seqs[len(seqs) // 2]}&limit=500")) if seqs else {"entries": []}
check("/pks/log?after=N: from N + 1", [e["seq"] for e in later["entries"]], seqs[len(seqs) // 2 + 1 :])

root = json.loads(get("/pks/fingerprints"))
check("/pks/fingerprints: format 1", root.get("format"), 1)
check("/pks/fingerprints: the same journal", root.get("journal"), log.get("journal"))
entries = root["entries"]  # a test server holds fewer than FK_TREE_PAGE
check("root: count", root["count"], len(entries))
check("root: its hash, recomputed", root["sha256"], node_hash("", entries))

served = {}
for e in entries:
    served[e["fingerprint"]] = e["sha256"]
copies_ok = all(
    hashlib.sha256(dearmor(get(f"/pks/lookup?op=get&search=0x{f}"))).hexdigest() == h for f, h in served.items()
)
check("every sha256: the copy op=get serves", copies_ok, True)

nodes_ok = True
for length in (2, 4, 6):
    for prefix in sorted({f[:length] for f in served}):
        page = json.loads(get("/pks/fingerprints/" + "/".join(prefix[i : i + 2] for i in range(0, length, 2))))
        below = [e for e in entries if e["fingerprint"].startswith(prefix)]
        if page["count"] != len(below) or page["sha256"] != node_hash(prefix, below) or page["prefix"] != prefix:
            nodes_ok = False
            print(f"     node {prefix}: {page['count']} {page['sha256']}")
check("every node: count and hash, recomputed", nodes_ok, True)
check("an empty node: count 0", json.loads(get("/pks/fingerprints/00/00/00"))["count"] if "000000" not in {
    f[:6] for f in served} else 0, 0)

last = {}
after = 0
while True:
    page = json.loads(get(f"/pks/log?after={after}&limit=500"))
    for e in page["entries"]:
        if e["fingerprint"]:
            last[e["fingerprint"]] = e["sha256"]
        after = e["seq"]
    if len(page["entries"]) < 500:
        break
check("the journal's last word on each certificate: its copy now",
      {f: h for f, h in last.items() if f in served}, served)
check("every certificate served is in the journal", set(served) <= set(last), True)

sys.exit(1 if failures else 0)
