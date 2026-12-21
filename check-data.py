#!/usr/bin/env python3
"""发布前的数据质量把关（每次 risk.yml 构建后运行，离线，不调用任何外部 API）。
用法：check-data.py <新数据目录> <上一版目录> <样本 tsv>
每一层（机房段库 dc、地理层 gf、VPN 出口库 vpn、租赁段 lease、前缀表 pfx）分别检查：
  1. 条数不能比上一版少 20% 以上（来源抓取失败、半截文件）；
  2. 用 RIPE Atlas 独立标注样本（eval/atlas.tsv：ip、探针主人自报类型、国家）算命中率 / 误报率，低于门槛就判失败。
失败的层：把上一版文件放回新数据目录（继续用旧数据），原因写入 check.txt，workflow 据此开 issue。
"""
import sys, os, struct, bisect, json, ipaddress, shutil
NEW, PREV, SAMPLES = sys.argv[1:4]
FILES = {'dc': ['dc.bin', 'dc6.bin', 'dc.json', 'dc.csv'], 'gf': ['gf.bin', 'gf6.bin', 'gf.json', 'geofeed-urls.csv'], 'vpn': ['vpn.bin', 'vpn6.bin', 'vpn.json'], 'lease': ['lease.bin', 'lease.json'], 'pfx': ['pfx.bin', 'pfx6.bin', 'asn.bin', 'pfx.json']}
SZ = {'dc.bin': 16, 'gf.bin': 12, 'vpn.bin': 12, 'lease.bin': 12}

def rows(d, f):
    p = os.path.join(d, f)
    if not os.path.exists(p): return None
    b = open(p, 'rb').read(); n = SZ[f]
    return [struct.unpack_from('<' + 'I' * (n // 4), b, i) for i in range(0, len(b) - len(b) % n, n)]

def finder(T):
    S = [r[0] for r in T]
    def f(ip):
        i = bisect.bisect_right(S, ip) - 1
        return T[i] if i >= 0 and T[i][1] >= ip else None
    return f

samples = []
for l in open(SAMPLES):
    p = l.rstrip('\n').split('\t')
    if len(p) >= 3: samples.append((int(ipaddress.IPv4Address(p[0])), p[1], p[2]))
by = lambda t: [s for s in samples if s[1] == t]
msgs, notes = [], []

def check(layer, binf, quality):
    new, old = rows(NEW, binf), rows(PREV, binf)
    why = []
    if not new: why.append('文件缺失或为空')
    elif old and len(new) < 0.8 * len(old): why.append(f'条数从 {len(old)} 掉到 {len(new)}')
    if new and not why: why += quality(new)
    if why:
        if old:
            for f in FILES[layer]:
                src = os.path.join(PREV, f)
                if os.path.exists(src): shutil.copy(src, os.path.join(NEW, f))
            msgs.append(f'{layer}：' + '；'.join(why) + '，已保留上一版')
        else:
            msgs.append(f'{layer}：' + '；'.join(why) + '（没有上一版可回退）')
    notes.append(f'{layer} {len(new or [])} 条（上一版 {len(old or [])}）')

def q_dc(T):
    f = finder(T); h, i = by('hosting'), by('isp')
    hit = sum(1 for s in h if f(s[0])) / max(1, len(h)); fp = sum(1 for s in i if f(s[0])) / max(1, len(i))
    notes.append(f'dc 机房样本命中 {hit:.0%}，家宽样本误报 {fp:.1%}')
    out = []
    if h and hit < 0.25: out.append(f'机房样本命中率 {hit:.0%} < 25%')
    if i and fp > 0.06: out.append(f'家宽样本误报 {fp:.1%} > 6%')
    return out

def q_gf(T):
    f = finder(T)
    try: locs = json.load(open(os.path.join(NEW, 'gf.json')))['locations']
    except Exception: return ['gf.json 读不到 locations']
    cov = agree = 0
    for ip, t, cc in samples:
        r = f(ip)
        if r:
            cov += 1; agree += locs[r[2]].split('|')[0] == cc
    notes.append(f'gf 覆盖 {cov}/{len(samples)}，国家一致 {agree}/{cov}')
    if cov >= 20 and agree / cov < 0.95: return [f'国家一致率 {agree}/{cov} < 95%']
    return []

def q_vpn(T):
    f = finder(T); n = sum(1 for s in samples if (r := f(s[0])) and r[2] >> 16 <= 2)  # 只算 VPN/中继；爬虫、Tor 中继、企业代理只展示
    notes.append(f'vpn 在非 VPN 样本上命中 {n}')
    return [f'在 {n} 个非 VPN 样本上命中（> 3）'] if n > 3 else []

def q_lease(T):
    # 租赁段只登记 IPXO 标记的网段；Atlas 家宽 / 移动样本命中多了说明标记规则或数据异常（2026-11-06 离线评估：isp 3 条，都是自己宣告的 Freedom Internet）
    f = finder(T); n = sum(1 for s in samples if s[1] in ('isp', 'mobile') and f(s[0]))
    notes.append(f'lease 在家宽/移动样本上命中 {n}')
    out = []
    if len(T) < 3000: out.append(f'只有 {len(T)} 条（2026-11-06 首版约 1.8 万条 IPXO 网段）')
    if n > 8: out.append(f'在 {n} 个家宽/移动样本上命中（> 8）')
    return out

def pfx_rows(d):
    # pfx.bin：16 字节头（ffffffff, 1, 构建时间, 分组数 G）+ G 组 (前缀长度, 条数) + 各组 (start, asn)；返回 [(前缀长度, [start], [asn])]
    p = os.path.join(d, 'pfx.bin')
    if not os.path.exists(p): return None
    b = open(p, 'rb').read()
    if len(b) < 16: return None
    mg, v, built, g = struct.unpack_from('<IIII', b, 0)
    if mg != 0xffffffff or v != 1: return None
    out, o = [], 16 + 8 * g
    for i in range(g):
        L, n = struct.unpack_from('<II', b, 16 + 8 * i)
        a = struct.unpack_from('<%dI' % (2 * n), b, o); o += 8 * n
        out.append((L, list(a[0::2]), a[1::2]))
    return out

def pfx_find(T, ip):
    for L, S, A in T:
        s = (ip >> (32 - L)) << (32 - L) if L else 0
        i = bisect.bisect_left(S, s)
        if i < len(S) and S[i] == s: return A[i]
    return None

def check_pfx():
    # 前缀表：条数不能比上一版少 20% 以上；几个长期稳定的锚点起源要对；Atlas 样本（真实在用的地址）要基本都能查到
    new, old = pfx_rows(NEW), pfx_rows(PREV)
    n_new, n_old = sum(len(x[1]) for x in new or []), sum(len(x[1]) for x in old or [])
    why = []
    if not new: why.append('文件缺失或格式不对')
    elif old and n_new < 0.8 * n_old: why.append(f'条数从 {n_old} 掉到 {n_new}')
    elif n_new < 800000: why.append(f'只有 {n_new} 条（2026-12-22 首版约 114 万条）')
    if new and not why:
        anchors = {'1.1.1.1': 13335, '8.8.8.8': 15169, '9.9.9.9': 19281}
        bad = [ip for ip, a in anchors.items() if pfx_find(new, int(ipaddress.IPv4Address(ip))) != a]
        if bad: why.append('锚点起源不对：' + '、'.join(bad))
        cov = sum(1 for s in samples if pfx_find(new, s[0]) is not None) / max(1, len(samples))
        notes.append(f'pfx Atlas 样本覆盖 {cov:.0%}')
        if samples and cov < 0.9: why.append(f'Atlas 样本覆盖 {cov:.0%} < 90%')
    if why:
        if old:
            for f in FILES['pfx']:
                src = os.path.join(PREV, f)
                if os.path.exists(src): shutil.copy(src, os.path.join(NEW, f))
            msgs.append('pfx：' + '；'.join(why) + '，已保留上一版')
        else:
            msgs.append('pfx：' + '；'.join(why) + '（没有上一版可回退）')
    notes.append(f'pfx {n_new} 条（上一版 {n_old}）')

check('dc', 'dc.bin', q_dc); check('lease', 'lease.bin', q_lease); check('gf', 'gf.bin', q_gf); check('vpn', 'vpn.bin', q_vpn); check_pfx()
print('\n'.join(notes))
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'check.txt'), 'w').write('\n'.join(msgs))
if msgs: print('BLOCKED:', '\n'.join(msgs))
