#!/usr/bin/env python3
"""IPLocate 免费国家库的格式转换（il.bin / il6.bin / il.json / LICENSE-iplocate）

来源：iplocate/ip-address-databases（https://github.com/iplocate/ip-address-databases）的 ip-to-country 表，
IP address data powered by IPLocate.io（https://www.iplocate.io），CC BY-SA 4.0。
这几个文件是对原表的格式转换（相邻同国家的网段合并、IPv6 只收 /64 及更粗的网段），属于改编数据，
同样按 CC BY-SA 4.0 发布（LICENSE-iplocate）。只用国家表，ASN 表不用。

用途：ipx.al 报告里线上 IPLocate API 没给出国家时，补「IPLocate」这一列（标「离线库」），
以及 IP2Location 按需调用的免 key 参考输入。不并进 pfx/rir/dc/gf/risk 等自有库，不进 /v1，不进 CC BY 导出。

格式（小端，16 字节文件头：ffffffff, 1, 每条字节数, 构建时间 unix 秒）：
  il.bin   IPv4，每条 6 字节：start u32, cc u16（(ord(a) << 8) | ord(b)，0 = 无数据）；按 start 升序，一条管到下一条的 start 之前
  il6.bin  IPv6，每条 10 字节：start 高 64 位（hi u32, lo u32）, cc u16
  il.json  构建时间、来源文件、行数、许可

下载失败（含上游 LFS 带宽超额）或结果条数异常时退出码 1，不写任何文件，OUT 里的上一版保持不变。
测试：IPL_ZIP=本地 zip 路径 python3 build-iplocate.py out
"""
import csv, datetime as dt, io, ipaddress, json, os, struct, sys, time, urllib.request, zipfile

OUT = sys.argv[1] if len(sys.argv) > 1 else 'risk-data'
URL = 'https://media.githubusercontent.com/media/iplocate/ip-address-databases/main/ip-to-country/ip-to-country.csv.zip'
UA = {'User-Agent': 'ipx.al-data (+https://github.com/yehyakin/ipx-al-data)'}
M = 0xffffffff
LICENSE = """IPLocate IP to Country database (format-converted copy)

IP address data powered by IPLocate.io - https://www.iplocate.io
Source: https://github.com/iplocate/ip-address-databases (ip-to-country)
Licence: Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0)
https://creativecommons.org/licenses/by-sa/4.0/

The files il.bin, il6.bin and il.json in this branch are adapted from the
IPLocate ip-to-country table by ipx.al: adjacent networks with the same country
are merged, IPv6 networks longer than /64 are dropped, and the result is stored
in a binary start/country format. They are released under the same licence
(CC BY-SA 4.0). No other file in this branch contains IPLocate data.
"""


def download():
    if os.environ.get('IPL_ZIP'):
        return open(os.environ['IPL_ZIP'], 'rb').read()
    last = None
    for attempt in range(2):
        try:
            b = urllib.request.urlopen(urllib.request.Request(URL, headers=UA), timeout=180).read()
            if not b.startswith(b'PK'):  # LFS 带宽超额 / 错误页
                raise ValueError('not a zip: ' + b[:120].decode('utf-8', 'replace'))
            return b
        except Exception as e:
            last = e; print('iplocate download try', attempt + 1, e, file=sys.stderr); time.sleep(5)
    raise last


def flat(rows, top):
    rows.sort(); out = []; nxt = 0
    for s, e, c in rows:
        if s < nxt:  # 重叠（不应出现）：跳过被覆盖部分
            if e < nxt: continue
            s = nxt
        if s > nxt and not (out and out[-1][1] == 0): out.append((nxt, 0))
        if not (out and out[-1][1] == c): out.append((s, c))
        nxt = e + 1
    if nxt <= top and not (out and out[-1][1] == 0): out.append((nxt, 0))
    return out


def main():
    b = download()
    z = zipfile.ZipFile(io.BytesIO(b))
    names = [n for n in z.namelist() if n.startswith('ip-to-country') and n.endswith('.csv')]
    if not names: sys.exit('iplocate: no ip-to-country*.csv in zip')
    name = sorted(names)[-1]
    r4, r6, rows, fine6 = [], [], 0, 0
    with z.open(name) as f:
        for r in csv.DictReader(io.TextIOWrapper(f, encoding='utf-8')):
            cc = (r.get('country_code') or '').strip().upper()
            if len(cc) != 2 or not cc.isalpha(): continue
            try: n = ipaddress.ip_network(r['network'].strip(), strict=False)
            except ValueError: continue
            rows += 1
            v = (ord(cc[0]) << 8) | ord(cc[1])
            if n.version == 4: r4.append((int(n.network_address), int(n.broadcast_address), v))
            elif n.prefixlen <= 64: r6.append((int(n.network_address) >> 64, int(n.broadcast_address) >> 64, v))
            else: fine6 += 1  # 比 /64 细的条目我们的格式表达不了（同一 /64 内常有多个国家），不收
    f4, f6 = flat(r4, 2**32 - 1), flat(r6, 2**64 - 1)
    print(f'iplocate {name}: rows {rows}, v4 {len(r4)} -> {len(f4)}, v6(<=/64) {len(r6)} -> {len(f6)}, skipped v6 >/64 {fine6}')
    # 合理性：评估时（2026-12-25）v4 697,559 行 / 441,950 条，v6 424,857 条
    if len(r4) < 400000 or len(f4) < 250000 or len(f6) < 200000:
        sys.exit('iplocate: too few records, keep previous layer')
    now = int(time.time())
    b4 = struct.pack('<IIII', M, 1, 6, now) + b''.join(struct.pack('<IH', s, c) for s, c in f4)
    b6 = struct.pack('<IIII', M, 1, 10, now) + b''.join(struct.pack('<IIH', s >> 32, s & M, c) for s, c in f6)
    meta = {
        'built': dt.datetime.fromtimestamp(now, dt.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'source': 'IPLocate.io ip-to-country (https://github.com/iplocate/ip-address-databases)',
        'source_file': name, 'url': URL,
        'rows': rows, 'rows_v4': len(r4), 'rows_v6': len(r6) + fine6, 'skipped_v6_longer_than_64': fine6,
        'entries_v4': len(f4), 'entries_v6': len(f6),
        'license': 'CC BY-SA 4.0', 'license_url': 'https://creativecommons.org/licenses/by-sa/4.0/',
        'attribution': 'IP address data powered by IPLocate.io (https://www.iplocate.io)',
        'changes': 'adjacent same-country networks merged; IPv6 longer than /64 dropped; binary start/country format',
        'format': 'little-endian; header ffffffff,1,record bytes,built unix; il.bin start u32 + cc u16; il6.bin start hi64 (hi u32, lo u32) + cc u16; cc 0 = no data',
    }
    os.makedirs(OUT, exist_ok=True)
    # 先全部写临时文件再一起替换，避免只换了一半
    files = {'il.bin': b4, 'il6.bin': b6, 'il.json': json.dumps(meta, ensure_ascii=False, indent=1).encode(), 'LICENSE-iplocate': LICENSE.encode()}
    for fn, data in files.items():
        open(os.path.join(OUT, fn + '.tmp'), 'wb').write(data)
    for fn in files:
        os.replace(os.path.join(OUT, fn + '.tmp'), os.path.join(OUT, fn))
    print('iplocate: wrote', {k: len(v) for k, v in files.items()})


if __name__ == '__main__':
    main()
