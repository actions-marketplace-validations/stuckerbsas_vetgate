import json, os, re, subprocess, sys, collections
d = sys.argv[1]
PY = sys.executable
RULE = {"command": "CMD_INJ", "sql": "SQL_INJ", "redirect": "OPEN_REDIRECT", "nosql": "NOSQL_INJ", "xss": "XSS_RAW_HTML", "regex": "REGEX_INJECTION"}
meta = {m["id"]: m for m in json.load(open(os.path.join(d, "manifest.json")))}
p = subprocess.run([PY, '-I', '-m', 'vetgate', d, '--focus', 'all', '--min-severity', 'low', '--no-baseline', '--no-config', '--no-fail', '--format', 'json'],
                   capture_output=True, text=True, cwd=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
res = json.loads(p.stdout)['results']
hit = collections.defaultdict(set)
for r in res:
    fn = os.path.basename(r['file'])
    lines = open(os.path.join(d, fn), encoding='utf-8').read().split('\n')
    starts = [(i + 1, re.search(r'class (P\d+)', l).group(1)) for i, l in enumerate(lines) if re.search(r'^public (?:static )?class P\d+', l)]
    for x in r['findings']:
        if x['severity'] not in ('medium', 'high'):
            continue
        owner = None
        for ln, pid in starts:
            if ln <= x['line']:
                owner = pid
        if owner and x['rule'] == RULE[meta[owner]['cls']]:
            hit[owner].add(x['rule'])
miss = collections.defaultdict(lambda: [0, 0]); fp = collections.defaultdict(lambda: [0, 0])
bysrc = collections.defaultdict(lambda: [0, 0]); bylay = collections.defaultdict(lambda: [0, 0])
fplist, misslist = [], []
for pid, m in meta.items():
    h = pid in hit
    key = (m['cls'], m['pair'])
    if not m['twin']:
        miss[m['pair']][1] += 1; bysrc[(m['cls'], m['source'])][1] += 1; bylay[(m['cls'], m['layout'])][1] += 1
        if not h:
            miss[m['pair']][0] += 1; bysrc[(m['cls'], m['source'])][0] += 1; bylay[(m['cls'], m['layout'])][0] += 1; misslist.append(pid)
    else:
        fp[m['cls']][1] += 1
        if h:
            fp[m['cls']][0] += 1; fplist.append(pid)
tot = [sum(v[0] for v in miss.values()), sum(v[1] for v in miss.values())]
print("MISS total", tot, f"{100 * tot[0] / tot[1]:.1f}%")
print("per class miss:")
percls = collections.defaultdict(lambda: [0, 0])
for pid in meta:
    m = meta[pid]
    if not m['twin']:
        percls[m['cls']][1] += 1
        if pid not in hit: percls[m['cls']][0] += 1
for k, v in percls.items(): print(" ", k, v, f"{100 * v[0] / v[1]:.0f}%")
print("twin FP:", dict(fp))
print("by source:", {f"{k[0]}/{k[1]}": f"{v[0]}/{v[1]}" for k, v in sorted(bysrc.items())})
print("by layout:", {f"{k[0]}/{k[1]}": f"{v[0]}/{v[1]}" for k, v in sorted(bylay.items())})
# carrier-pair table: 10x10 miss counts (any class), first carrier rows
cs = ["C%d" % i for i in range(1, 11)]
print("pair miss (rows=first carrier, cols=second) miss/total")
print("     " + " ".join(f"{c:>6}" for c in cs))
for a in cs:
    print(f"{a:>4} " + " ".join(f"{miss[a + '>' + b][0]:>2}/{miss[a + '>' + b][1]:<3}" for b in cs))
json.dump({"misses": misslist, "fps": fplist}, open(os.path.join(d, "result.json"), "w"))
