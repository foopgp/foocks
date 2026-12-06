# check.py BENCH_TSV [--late] - apply SPEC.md's rules (§ 3, § 5.1) to what a
# signature library says of the test keyring (eval/rnp_bench.c or eval/sq-bench
# output) and compare with expected.tsv. A model of the rules, not foocks.
# --late: BENCH_TSV is of keyring.pgp and late.pgp together.
import collections, os, sys

here = os.path.dirname(os.path.abspath(__file__))
MAXD = 8
CERT_TYPES = ('certification (generic)', 'certification (persona)', 'certification (casual)',
              'certification (positive)', 'GenericCertification', 'PersonaCertification',
              'CasualCertification', 'PositiveCertification')
REV_TYPES = ('certification revocation', 'CertificationRevocation')


def load(paths):
    K, U, S = {}, collections.defaultdict(dict), []
    for path in paths:
        for l in open(path, encoding='utf-8', errors='replace'):
            f = l.rstrip('\n').split('\t')
            if f[0] == 'K':
                K[f[1].upper()] = dict(valid=f[2] == '1', revoked=f[3] == '1', expired=f[4] == '1')
            elif f[0] == 'U':
                U[f[1].upper()][f[2]] = dict(live=f[3] == '1' and f[4] != '1', text=f[5])
            elif f[0] == 'S':
                S.append(dict(target=f[1].upper(), uidx=f[2], type=f[3], kid=f[4].upper(),
                              ifpr=f[5].upper(), status=f[6], created=int(f[7])))
    return K, U, S


def pgpid_format(uids):
    live = [u['text'] for u in uids.values() if u['live']]
    eids = [x for i, x in uids.items() if x['live'] and x['text'].startswith('UID:urn:eid:') and len(x['text']) > 12]
    return (len(eids) == 1 and any('@' in t for t in live) and any(t.startswith('FN:') for t in live))


def run(K, U, S, roots, blocked, pgpid_only):
    status, fmt, eiduid = {}, {}, {}
    for fp, k in K.items():
        fmt[fp] = k['valid'] and pgpid_format(U[fp])
        if fmt[fp]:
            eiduid[fp] = next(i for i, u in U[fp].items() if u['live'] and u['text'].startswith('UID:urn:eid:'))
        # Refused: block-listed, version 6, no valid self-signature under the
        # policy (weak keys among them, § 3.1), or not in PGP ID format when
        # pgpid_only; no live user ID, whatever pgpid_only.
        alive = not k['revoked'] and not k['expired']
        invalid = not k['valid'] and alive
        nouid = alive and not any(u['live'] for u in U[fp].values())
        if fp in blocked or len(fp) == 64 or invalid or nouid or (pgpid_only and not fmt[fp] and alive):
            status[fp] = 'refused'
        elif k['revoked']:
            status[fp] = 'revoked'
        elif k['expired']:
            status[fp] = 'expired'
    live = lambda fp: fp in K and fp not in status and K[fp]['valid']
    bykid = {fp[-16:]: fp for fp in K}
    latest = {}
    for s in S:
        if s['type'] not in CERT_TYPES + REV_TYPES or s['status'] != 'valid':
            continue
        src = s['ifpr'] if s['ifpr'] in K else bykid.get(s['kid'])
        key = (s['target'], s['uidx'], src)
        if src and (key not in latest or s['created'] >= latest[key]['created']):
            latest[key] = s
    edges = collections.defaultdict(set)
    for (tgt, ux, src), s in latest.items():
        if s['type'] in REV_TYPES or not live(src) or tgt in status:
            continue
        if not U[tgt].get(ux, {}).get('live'):
            continue
        if fmt[tgt] and eiduid[tgt] != ux:
            continue
        edges[src].add(tgt)
    depth = {r: 0 for r in roots if live(r)}
    q = collections.deque(depth)
    while q:
        a = q.popleft()
        if depth[a] >= MAXD:
            continue
        for b in edges[a]:
            if b not in depth:
                depth[b] = depth[a] + 1
                q.append(b)
    return {fp: status.get(fp) or (str(depth[fp]) if fp in depth else 'unlinked') for fp in K}


def main():
    late = '--late' in sys.argv[2:]
    K, U, S = load(sys.argv[1:2])
    exp = [l.rstrip('\n').split('\t') for l in open(os.path.join(here, 'expected.tsv')) if not l.startswith('#')]
    blocked = {l.strip().upper() for l in open(os.path.join(here, 'blocklist.txt')) if l.strip() and not l.startswith('#')}
    roots = [e[1] for e in exp if e[0] in ('R1', 'R2')]
    bad = 0
    for col, only in ((3, False), (4, True)):
        got = run(K, U, S, roots, blocked, only)
        for e in exp:
            label, fp, want = e[0], e[1], e[col]
            if late and label == 'UNK':
                want = '2'
            if not late and e[5].startswith('late.pgp'):
                continue
            have = got.get(fp, 'refused')  # a certificate the library cannot read
            mark = 'ok' if have == want else ('open' if want == 'open' else 'FAIL')
            bad += mark == 'FAIL'
            if mark != 'ok':
                print(f"pgpid_only={str(only).lower():5} {label:7} expected {want:12} got {have:12} {mark}")
    print('all as expected' if not bad else f'{bad} differences')
    return bad != 0


sys.exit(main())
