#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""组装 v3.0.0：base.apk + classes.dex + 内置全部官方原包（ZIP_STORED）"""
import os, zipfile, hashlib, sys

ROOT = '/data/workspace/temproot'
LD = '/data/workspace/loaders-full/loaders'
OUT = os.path.join(ROOT, 'build', 'out', 'unsigned.apk')

os.makedirs(os.path.dirname(OUT), exist_ok=True)

with zipfile.ZipFile(os.path.join(ROOT, 'build', 'out', 'base.apk')) as base:
    base_entries = [(i, base.read(i.filename)) for i in base.infolist()]

with zipfile.ZipFile(OUT, 'w') as z:
    for i, b in base_entries:
        zi = zipfile.ZipInfo(i.filename, date_time=i.date_time)
        zi.compress_type = i.compress_type
        zi.external_attr = i.external_attr
        z.writestr(zi, b)
    # dex 与文本索引：压缩
    z.write(os.path.join(ROOT, 'build', 'dex', 'classes.dex'), 'classes.dex',
            compress_type=zipfile.ZIP_DEFLATED)
    z.write(os.path.join(ROOT, 'app', 'src', 'main', 'assets', 'db.txt'),
            'assets/db.txt', compress_type=zipfile.ZIP_DEFLATED)
    z.write(os.path.join(ROOT, 'app', 'src', 'main', 'assets', 'loaders.txt'),
            'assets/loaders.txt', compress_type=zipfile.ZIP_DEFLATED)
    z.write(os.path.join(LD, 'SHA256SUMS.txt'),
            'assets/官方Release_SHA256SUMS.txt', compress_type=zipfile.ZIP_DEFLATED)
    # 官方原包：必须 stored，否则 AssetProvider.openFd 无法用
    files = sorted(f for f in os.listdir(LD) if f.endswith('.apk'))
    for f in files:
        p = os.path.join(LD, f)
        z.write(p, 'assets/loaders/' + f, compress_type=zipfile.ZIP_STORED)
        print('  +', f, os.path.getsize(p), flush=True)
    print('内置原包', len(files), '个', flush=True)

z = zipfile.ZipFile(OUT)
print('entries', len(z.namelist()))
print('testzip', z.testzip())
for n in z.namelist():
    if n.startswith('assets/loaders/') and n.endswith('.apk'):
        i = z.getinfo(n)
        assert i.compress_type == zipfile.ZIP_STORED, n
print('size', os.path.getsize(OUT))
print('sha256', hashlib.sha256(open(OUT, 'rb').read()).hexdigest())
