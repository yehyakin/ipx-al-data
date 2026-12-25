#!/usr/bin/env python3
"""stale.py <layer.json> <hours>：json 里的 built（UTC ISO）距现在超过 hours 小时、缺失或读不出时退出码 0（该重建），否则 1。"""
import datetime as dt, json, sys
try:
    b = dt.datetime.strptime(json.load(open(sys.argv[1]))['built'], '%Y-%m-%dT%H:%M:%SZ').replace(tzinfo=dt.timezone.utc)
except Exception as e:
    print('stale: unreadable', sys.argv[1], e); sys.exit(0)
age = (dt.datetime.now(dt.timezone.utc) - b).total_seconds() / 3600
print(f'stale: {sys.argv[1]} built {b:%FT%TZ}, {age:.1f} h ago, limit {sys.argv[2]} h')
sys.exit(0 if age > float(sys.argv[2]) else 1)
