#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""v4.0：把 20 个开源提权项目的内部引擎资产全部合并进一个 APK（不内置完整原包、不安装）"""
import os, zipfile, hashlib

ROOT = '/data/workspace/temproot'
ENG = '/data/workspace/engine-src'
OUT = os.path.join(ROOT, 'build', 'out', 'unsigned.apk')

with zipfile.ZipFile(os.path.join(ROOT, 'build', 'out', 'base.apk')) as base:
    base_entries = [(i, base.read(i.filename)) for i in base.infolist()]

nfiles = 0
with zipfile.ZipFile(OUT, 'w', allowZip64=True) as z:
    for i, b in base_entries:
        zi = zipfile.ZipInfo(i.filename, date_time=i.date_time)
        zi.compress_type = i.compress_type
        zi.external_attr = i.external_attr
        z.writestr(zi, b)
    z.write(os.path.join(ROOT, 'build', 'dex', 'classes.dex'), 'classes.dex',
            compress_type=zipfile.ZIP_DEFLATED)
    for a in ['db.txt', 'loaders.txt']:
        z.write(os.path.join(ROOT, 'app', 'src', 'main', 'assets', a), 'assets/' + a,
                compress_type=zipfile.ZIP_DEFLATED)
    z.write(os.path.join('/data/workspace/loaders-full/loaders', 'SHA256SUMS.txt'),
            'assets/官方Release_SHA256SUMS.txt', compress_type=zipfile.ZIP_DEFLATED)
    z.write(os.path.join(ENG, 'profile_index.txt'), 'assets/engine/profile_index.txt',
            compress_type=zipfile.ZIP_DEFLATED)
    z.write(os.path.join(ENG, 'exec_index.txt'), 'assets/engine/exec_index.txt',
            compress_type=zipfile.ZIP_DEFLATED)
    tags = sorted(x for x in os.listdir(ENG) if os.path.isdir(os.path.join(ENG, x)))
    for tag in tags:
        d = os.path.join(ENG, tag)
        for f in sorted(os.listdir(d)):
            p = os.path.join(d, f)
            if not os.path.isfile(p): continue
            z.write(p, 'assets/engine/' + tag + '/' + f, compress_type=zipfile.ZIP_DEFLATED)
            nfiles += 1
    print('引擎目录', len(tags), '资产条目', nfiles, flush=True)

z = zipfile.ZipFile(OUT)
print('entries', len(z.namelist()))
print('testzip', z.testzip())
print('size', os.path.getsize(OUT))
print('sha256', hashlib.sha256(open(OUT, 'rb').read()).hexdigest())
