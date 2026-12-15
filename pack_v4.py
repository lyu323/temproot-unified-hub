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
    # ★ 关键：把可执行载荷作为 native lib 打进 APK。
    # 系统安装时解压到 /data/app/.../lib/arm64-v8a（nativeLibraryDir），
    # 该文件带可执行权限，App 可用 ProcessBuilder 直接跑 —— 不需要 ADB/shell 权限。
    # 这与上游 DirtyFragX / DirtyFrag 的 ExploitRunner 完全一致。
    local_map = {
        'libdfroot.so': 'SRC_Neo8-PD2301/artifacts__libdfroot.so',
        'libbootstrap.so': 'SRC_Neo8-PD2301/artifacts__libbootstrap.so',
        'libdfrootx.so': 'DirtyFragX-v2.0.0/lib__arm64-v8a__libdfroot.so',
        'libdfroot_up.so': 'DFRoot_4.7/lib__arm64-v8a__libdfroot.so',
        'libghostlock.so': 'GhostLock-release/lib__arm64-v8a__libghostlock.so',
        'liblsprivilege.so': 'LSPrivilege-release/lib__arm64-v8a__liblsprivilege.so',
        'libneo8ghost.so': 'KSuRoot-4.1.2/lib__arm64-v8a__libksu_other_neo8ghostlockadaptation_k61115-android14_7ec9.so',
    }
    lib_index = []
    for name, rel in local_map.items():
        src = os.path.join(ENG, rel)
        if not os.path.isfile(src):
            print('  [warn] 缺少本地载荷', rel); continue
        z.write(src, 'lib/arm64-v8a/' + name, compress_type=zipfile.ZIP_DEFLATED)
        lib_index.append(name + '|' + rel)
        nfiles += 1
    z.writestr('assets/engine/local_lib_index.txt', '\n'.join(lib_index) + '\n',
               compress_type=zipfile.ZIP_DEFLATED)
    print('本地可执行库', len(lib_index), flush=True)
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
