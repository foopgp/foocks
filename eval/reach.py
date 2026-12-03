# reach.py TSV ROOT_EID_PREFIX [MAXDEPTH] - PGP ID format + reachability over valid certifications on the live eid uid
import sys, collections
tsv, rootmark = sys.argv[1], sys.argv[2]; maxd = int(sys.argv[3]) if len(sys.argv) > 3 else 8
K, U, S = {}, collections.defaultdict(list), []
for l in open(tsv, encoding='utf-8', errors='replace'):
    f = l.rstrip('\n').split('\t')
    if f[0] == 'K': K[f[1].upper()] = f[2] == '1'
    elif f[0] == 'U': U[f[1].upper()].append((f[2], f[3] == '1', f[4] == '1', f[5]))
    elif f[0] == 'S': S.append((f[1].upper(), f[2], f[4].upper(), f[5].upper(), f[6]))
live = lambda u: u[1] and not u[2]
fmt, eiduid = {}, {}
for fp, uids in U.items():
    lv = [u for u in uids if live(u)]
    eids = [u for u in lv if u[3].startswith('UID:urn:eid:') and len(u[3]) > 12]
    ok = K.get(fp) and len(eids) == 1 and any('@' in u[3] for u in lv) and any(u[3].startswith('FN:') for u in lv)
    fmt[fp] = bool(ok)
    if ok: eiduid[fp] = eids[0][0]
bykid = {fp[-16:]: fp for fp in K}
edges = collections.defaultdict(set)
for fp, ux, kid, ifp, st in S:
    if st != 'valid' or eiduid.get(fp) != ux: continue
    src = ifp if ifp in K else bykid.get(kid)
    if src and fmt.get(src): edges[src].add(fp)
roots = [fp for fp, uids in U.items() if fmt.get(fp) and any(rootmark in u[3] for u in uids)]
depth = {r: 0 for r in roots}; q = collections.deque(roots)
while q:
    a = q.popleft()
    if depth[a] >= maxd: continue
    for b in edges[a]:
        if b not in depth: depth[b] = depth[a] + 1; q.append(b)
print(f"certs {len(K)}  pgpid-format {sum(fmt.values())}  roots {len(roots)}  edges {sum(len(v) for v in edges.values())}  reachable {len(depth)}")
print("by depth", sorted(collections.Counter(depth.values()).items()))
open(tsv + '.reach', 'w').write(''.join(f"{fp}\t{d}\n" for fp, d in sorted(depth.items())))
