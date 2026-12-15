> **v9.0.0（当前）**：彻底改成「不需要 ADB 权限」的 App 内本地提权链。
> APK 包名改为 `df.root`（与上游 LKM/bootstrap 硬编码路径一致），
> 载荷作为 native lib 安装到 nativeLibraryDir，App 内 ProcessBuilder 直接执行。

## v9.0.0 修复与新增

**① 「还是提权不了」的最终根因：包名不对 + 走了 shell 通道**
读 `mitschud/DirtyFrag` 与 `dugongzi/DirtyFragX` 的 `app/src/main/jni/bootstrap.c`
才发现两处硬编码：

```
#define KSUD_STAGE "/data/user_de/0/df.root/ksud"
#define PREFS_PATH "/data/user_de/0/df.root/shared_prefs/dfroot.xml"
```

LKM 的 `call_usermodehelper` 与 bootstrap 只会去 `df.root` 包目录找 ksud 和偏好文件。
之前 APK 包名是 `com.lyu323.temproot` → 即使 LKM 加载成功，bootstrap 也读不到
`su_manager`、找不到 ksud → 永远拿不到 root。本版 **包名 = df.root**（上游官方包名），
并把 `su_manager` 等偏好写进 device-protected `shared_prefs/dfroot.xml`。

**② 「不用 adb 权限也可以提权」**
上游 `ExploitRunner.java` 从来就是 App 进程内跑：
`File(ctx.applicationInfo.nativeLibraryDir, "libdfroot.so")` +
`new ProcessBuilder(cmd).start()`，完全不需要 ADB / 无线调试 / Shizuku / 已 root。
之前 v5~v8 统统把载荷交给 `shell.exec()`，日志里刷了一百多行
「未建立 ADB shell 通道」就是这个错。

本版新增 `LocalRoot.java`，与上游逐行对齐：
- `/dev/df` 互斥检查（上游明确：本次启动已 hook 过就必须重启后再跑一次）
- `persist.log.tag` 首字母 S → 提示把开发者选项「日志缓冲区大小」改非 Off
- 扫描已装 SU 管理器（DirtyFragX 的 KNOWN_MANAGERS 11 个 + KernelSU Next 等），
  取其 nativeLibraryDir 的 `libksud.so`（或 >512KB 最大 .so）
- `stage` ksud 与 libbootstrap.so 到 `createDeviceProtectedStorageContext()` 的父目录
- 写 `dfroot.xml` 的 `su_manager` / `soft_reboot` / `disable_modules`
- 反射建 `IpSecTransform`（AES-CBC，发包期间保持打开）
- `ProcessBuilder` 执行 `libdfroot.so --encap-port --sender-port --spi --aes-key`
- 逐行回传 `[exp]` 日志，轮询 9 个 `/dev/dfm*` marker 与 `su`，最长 100 秒

载荷通过 `lib/arm64-v8a/*.so` 打进 APK（7 个，含 Neo8 专属
`artifacts__libdfroot.so` 52,512B、`libbootstrap.so`、DFRoot/DirtyFragX/GhostLock/
LSPrivilege 主载荷），系统安装时解压到 nativeLibraryDir 并带可执行权限。
Manifest 显式 `android:extractNativeLibs="true"`。

**③ 配对失败不再是阻塞点**
v8 的「所有候选端口均被拒绝」有两个叠加原因：系统弹窗关闭后 adbd 停止监听配对端口；
且 Android 对 `/proc/net/tcp` 做 per-UID 过滤，普通 App 实扫根本看不到 adbd 的监听，
只能依赖 mDNS 缓存的旧端口。本版把无线调试整体降级为**可选备用通道**，
主按钮不再触发配对；同时改进候选（mDNS 地址优先、加 `::1` / `localhost`）、
逐候选打印具体异常、TLS exporter 不可用时给出明确说明。

**④ 去掉假通道**：v8 只要 `connectPort > 0` 就声称「内置无线调试 ADB shell」，
实际未验证 → 刷一整屏无效命令。现在只在 `testConnect()` 真正通过后才设通道；
无已验证通道时直接跳过通用候选并给结论，不再空跑。

**⑤ GitHub 继续查找（12 月更新）**
- `aapplle/uhidroot`（44★，12-15 当天更新）：60+ profile.json + late-load.sh，
  取 24 个 profile 与脚本入 `SRC_uhidroot-main`
- `KrisTHL181/diting-temp-root`（12-12）：含
  `ko_syms_5.10.246-diting.txt`、`diting-5.10.246.profile.json`、exp.c
  ——与本机 5.10.246 内核串直接相关
- `combeng6th/DirtyInit`（83★）：无特权 XFRM socket 方法，DirtyFragX credits 引用，
  含 payload_500/576.bin 与 native 源码
- `skyrocketingHong/CVE-2026-98260_nezha`、`KrisTHL181/diting-temp-root`、
  `LuckyEnough-Z/NOH-AN00-temp-root-magisk`、`Dounx/pico-box` 加入索引
- 合计 **29 引擎 / 541 profile / 31 ko / 50 可执行 ELF / 114 条机型索引**

**⑥ UI**：三页重排为「一键提权 / 日志 / 高级」，首页直接给本地链自检与
主按钮，配对与权限自检放进「高级」不再挡路。

**安装与边界**
- 包名由 `com.lyu323.temproot` 改为 `df.root`，**属于新装而非覆盖升级**；
  建议先卸载旧版。签名密钥未变。
- 若之前用 DirtyFragX 跑过一次（/dev/df 已存在），**先重启手机再跑一次**，
  上游明确第二次运行不可能成功。
- 仍需已安装自带 `libksud.so` 的 SU 管理器（KernelSU / Next / SukiSU / APatch 等），
  这是 DirtyFragX 官方要求；用户截图里 KernelSU 已装。
- 内核载荷原封不动来自各上游开源项目，本 APK 未自编 exploit；
  `patching failed` 属内核已含官方缓解/过新，上游 FAQ 明确无修复。

> v8.0.0（历史）：修复配对 ECONNREFUSED、日志不刷新、盲跑 ELF 无参数；
> 自动获取必要权限；接入 PD2301/V2301A 专属 IpSec 页缓存链；UI 全部重做。

## v8.0.0 修复与新增

**① 配对失败 `failed to connect to /127.0.0.1 (port 39737) … ECONNREFUSED`**
根因：mDNS 缓存下来的 pairingPort 是「与设备配对」弹窗打开期间的临时监听端口，
弹窗一关 adbd 立刻停止监听，再拿旧端口去连必然 Connection refused。
修复：配对前 `forceDiscovery()` 强制刷新；新增 `listeningPorts()` 读
`/proc/net/tcp` + `tcp6` 的 `0A/LISTEN` 条目拿当前真实端口；候选 =
最新 mDNS 端口 + 所有高位 LISTEN 端口；每个候选先 127.0.0.1 再 wlan IP
（`hostCandidates()`），2.5s 快速失败即换下一个；握手成功但 SPAKE2 失败
明确判「配对码错误」，不再误报端口问题。通知增加「重新搜索」action 与
「保持弹窗不关」引导。

**② 日志一直「暂无日志」**
`addLog()` 里写死 `if (current == 3) select(3)`，而 v7 UI 已改成三页、
日志页是 index 2 → 永远不刷新。改为 `renderLog()` 直接更新日志 TextView，
不重建整页。

**③ 「还是没效果」的深层原因：盲跑 ELF 没有参数**
查 `nemoiwkryang/pd2301-dirtyfrag-root` 的 `DirtyFragRunner.kt` 才知道
`libdfroot.so` 需要 `--encap-port / --sender-port / --spi / --aes-key` 四个参数，
且 `IpSecTransform` 必须由 App 侧 `IpSecManager` 在发包期间保持打开。
v7 只是 `./libdfroot.so` 空跑，必然无效。新增 `IpsecExploit.java`：反射调用
公开 API（编译 SDK 23）建立 UdpEncapsulationSocket / SPI / AES-CBC transform，
再经 ADB shell 通道按上游真实调用约定执行载荷，输出完整写日志；
命中 `V2301A / PD2301 / g8c3d0d7851ff` 时优先走这条专属链。

**④ 自动获取必要权限**：`PermBridge` 启动即申请 POST_NOTIFICATIONS，
一键激活时自动申请忽略电池优化，并自检开发者选项 / ADB 开关 /
前台服务 / 包可见性，系统不允许自动开的给一键直达设置页。
**一键闭环**：提权按钮在无通道时自动起前台服务并通过
`PairCallback` 在配对成功后自动续跑提权，不用回头再点。

**⑤ GitHub 继续查找并合并**
- `nemoiwkryang/pd2301-dirtyfrag-root`（MIT）：**iQOO Neo8 / PD2301 / V2301A
  专属归档**，README 明确记载 `5.10.246-gki-g8c3d0d7851ff` 上 root 达成；
  14 个资产（libdfroot.so、libbootstrap.so、官方 14,120B ko、
  vivo_coredump shim、exp.c 等）全部内置。
- `mcxiaochenn/iqooNeo8-V2301A-DirtyFrag`、`DONGDERS/DirtyFalg-vr`、
  `Yukaneko520/RootMyZ9Turbo` 加入索引（来自 12-14 更新的
  `fynks/awesome-temporary-root` vivo 页）。
- `LSPosed/LSPrivilege` 12-07 新增
  `6.6.98-android15-8-g8bbec8bf8976-ab14106085-4k.conf` 已合入。
- 合计 **26 个引擎 / 541 profile / 31 ko / 50 可执行 ELF / 108 条机型索引**。

**⑥ UI 重做**：深色渐变顶栏、圆角描边卡片、四步彩色状态点、
圆角按钮、深色等宽日志区；三页只保留必要控件，不再堆长段说明。

**边界（必须说明）**：上游 bootstrap 从 App 的 device-protected settings
读取 ksud 路径，而该路径与包名绑定；本 APK 可以完成配对、拿到 shell 通道、
按真实参数跑页缓存写与 LKM 加载，但 ksud 启动这一步仍依赖本机已有
自带 `libksud.so` 的 SU 管理器（DirtyFragX / DirtyFrag 官方同样要求）。
配对码只显示在系统私有窗口，通知栏输入一次是 Android 权限模型要求，
不是安装或依赖其他 App。内核载荷原封不动来自各上游，本 APK 未自编 exploit。

> v7.0.0（历史）：重做成像月虹提权助手那样的一体化工作台。
> 内置无线调试（通知栏输入配对码）+ 纯 Java SPAKE2 配对 + TLS ADB shell，
> **一键获取授权，不需要 Shizuku、不需要电脑、不需要其他 App**。

## v7.0.0 修复与重构

**① 「没有可执行 ELF 被提交」**
`pickExecutables()` 把 `.so` 全排除了，但 214 个 `.so` 才是真正的 ELF 载荷
（DFRoot/DirtyFragX 的 exploit 就是可执行 PIE `.so`，放在 lib/arm64-v8a）。
→ 构建期扫描 ELF header，按 `ET_EXEC/ET_DYN + PT_INTERP` 生成
`assets/engine/exec_index.txt`（**48 个可执行载荷**），运行时只提交这些并
`chmod 755` 直接执行；`.ko` 单独走 `insmod`。同时去掉重复 chain 并发与空转轮询。

**② 为什么之前 Shizuku 一直别扭、为什么「其他工具可以」**
`dugongzi/DirtyFragX` / `mitschud/DirtyFrag` 与月虹的 Stellar 模式根本不走 Shizuku：
它们用**应用内无线调试**自己拿 `shell(uid=2000)` 权限。
这次照这个思路重做了整套协议栈（零第三方库、无 native 编译）：

| 模块 | 实现 |
|---|---|
| `Spake2.java` | 纯 Java 复刻 BoringSSL `spake25519.cc`（Edwards25519、M/N 固定点、sc_reduce、password_scalar hack、SHA-512 transcript、HKDF-SHA256、AES-128-GCM） |
| `AdbKey.java` | RSA-2048 + 手写 X.509 v3 DER 自签证书 + TLSv1.3 KeyManager + Android adb 公钥编码（524 字节结构）+ RSA/ECB/NoPadding 签名 |
| `AdbPairingClient.java` | TLS exporter（反射 `com.android.org.conscrypt.Conscrypt.exportKeyingMaterial`，label=`adb-label\0`, 64 字节）+ SPAKE2_MSG / PEER_INFO 交换 |
| `WirelessAdb.java` | `NsdManager` 发现 `_adb-tls-pairing._tcp` / `_adb-tls-connect._tcp`，只接受本机服务；四步状态机 |
| `AdbClient.java` | ADB 协议 `CNXN → A_STLS → TLS → A_OPEN shell:`，可直接以 shell 权限执行命令 |
| `WirelessAdbService.java` | **前台服务 + 通知栏 RemoteInput 输入 6 位配对码**，配对成功即建立 shell 通道 |

这就是用户要的「内置的激活无线调试 adb 权限、通知栏输入匹配码激活」，
和 Shizuku / 月虹「通过无线调试启动」是同一套官方流程，但现在全在本 APK 内。

**③ 去 GitHub 重新查找并合并**
- `qq2070006042-create/yuehong-privilege-assistant`（月虹提权助手，MPL-2.0，642★）：
  内置 **57 个机型专用载荷 + 8 个 KMI 内核模块**，其中含
  `libksu_other_neo8ghostlockadaptation_k61115-android14_7ec9.so`
  ——**正好是 V2301A / iQOO Neo8 的 GhostLock 适配载荷**，已列为「机型专用」最高优先候选。
- 加上之前的 `dugongzi/DirtyFragX`、`mitschud/DirtyFrag`、LSPrivilege、TimerRoot 等，
  共 **25 个引擎 / 540 profile / 29 ko / 263 so / 48 可执行 ELF**。
- 新增第五级匹配：按机型别名（V2301A/PD2301 → `neo8`/`iqoo`/`vivo`）命中专用载荷，
  以及无 conf 但有原生链可执行 ELF 的引擎兜底。

**④ UI 重做**：从 9 个页签 + 几十张卡片砍成 **「激活与授权 / 提权 / 日志」三页**，
四步状态一眼可见，主按钮只有「一键激活无线调试」和「一键获取临时 Root 权限」。

**⑤ 执行通道优先级**：已有 root(su) → 内置无线调试 ADB shell → Shizuku shell。
Shizuku 不再是前置条件，只作为可选备用。

**最短路径**：装好 → 「激活与授权」点一键激活 → 开发者选项里打开无线调试并点
「使用配对码配对设备」→ 下拉通知栏输入 6 位码 → 状态显示「④ ✔ shell 可用」
→ 「提权」点一键获取临时 Root 权限 → 自动选载荷执行 → 成功后自动跳面具。

**边界**：SPAKE2/TLS/ADB 协议是按官方源码复刻的真实实现，配对码由系统 UI 私有窗口显示、
App 无法自行读取，所以仍需人工在通知栏输入一次（Shizuku 与月虹同样如此）；
这**不是**安装或依赖其他 App。内核载荷原封不动来自各上游开源项目，
本 APK 负责按内核/KMI/机型选载荷并在 shell 通道里执行，没有自行编写 exploit。
若 KernelSU 已显示「工作中」，第 0 步直接识别 root 并跳面具，不重跑 exploit。

> v6.0.0（历史）：找到并修复 Shizuku 一直失败的真正根因；
> 合并 DirtyFragX / DirtyFrag 两个仓库（16 个 KMI .ko + 全部 native 源码）；
> 优先识别「本机已 root」；内置无线调试链路。

## v6.0.0 修复与新增

**① 为什么之前一直不行（真正根因）**
查 Shizuku 官方 `BinderSender.java` / `ShizukuService.java` / `ShizukuProvider.java` 后确认两个错误：
- Shizuku server 靠 **app 的 `requestedPermissions` 里有没有 `moe.shizuku.manager.permission.API_V23`**
  决定是否调用 `sendBinderToUserApp()` 把 binder 送过来。之前版本从未声明 →
  **server 压根不发 binder**，所以永远「服务未启动 / 无法授权 / 没有弹窗」。
- 之前去 `acquireContentProviderClient` 拿 Shizuku 自己那侧的 provider，
  那个 provider 要求 signature 级 `INTERACT_ACROSS_USERS_FULL`，第三方必抛 SecurityException。
  正确姿势是**自己声明 `<包名>.shizuku` provider，让 server 主动注入**。

现在完全对齐官方机制：
```
<uses-permission android:name="moe.shizuku.manager.permission.API_V23" />
<meta-data android:name="moe.shizuku.client.V3_SUPPORT" android:value="true" />
<provider android:name=".ShizukuClientProvider"
    android:authorities="com.lyu323.temproot.shizuku"
    android:exported="true" android:multiprocess="false"
    android:permission="android.permission.INTERACT_ACROSS_USERS_FULL" />
```
并内置同包名的 `moe.shizuku.api.BinderContainer`，保证 framework unparcel 成功。

**② 授权弹窗修好了**
`ShizukuBridge` 直接按 `IShizukuService.aidl` 的显式 transaction code 手工 `transact`
（零第三方库、不加载 Stub 类）：
`2 getVersion / 3 getUid / 4 checkPermission / 7 newProcess / 8 getSELinuxContext /
14 requestPermission(int) / 15 checkSelfPermission`。
`requestPermission(14)` 就是官方授权界面入口；`newProcess(7)` +
`IRemoteProcess.getInputStream(2)` 给出真实 shell 执行通道。

**③ 为什么「其他工具可以」**
DirtyFragX / DirtyFrag 走 **CVE-2026-43284 页缓存链**：IpSecManager XFRM socket +
splice 覆写 `libc++.so` 页缓存 → 特权进程执行 shellcode → `insmod` 加载 `dfroot-*.ko`。
全程 `untrusted_app` 权限，**不需要 Shizuku、不需要无线调试**。
而且用户截图里 KernelSU 已显示「工作中[越狱模式] LKM」——**本机其实已经 root**；
旧版没先判这个，才在已 root 的机器上还去折腾 Shizuku。v6.0 第 0 步就判
`su -c id`，有 root 直接跳面具，不跑任何 exploit。

**④ 合并两个新仓库（24 个引擎）**
`dugongzi/DirtyFragX`（GPL-3.0）与 `mitschud/DirtyFrag`（GPL-2.0-only）的
**16 个 prebuilt KMI .ko**、native `exp.c / splicehelper.c / bootstrap.c / elf_parser.c /
dfroot.c`、README / CHANGELOG 全部内置。用户 `5.10.246-gki` 对应
`android12-5.10` → `dfroot-android12-5.10.ko`（与运行日志 "Using KMI: android12-5.10" 一致）。
引擎总数 24 / 540 profile / 21 ko / 214 so / 44 dex。

**⑤ 内置无线调试 / ADB 权限（新增配对码状态机）**
「无线调试」页可填配对端口与 6 位配对码，一键走「直达系统页 → pair → connect →
启动 Shizuku server → 检测 binder 到达」；并检测本机是否有可直接调用的 adb 二进制。

**为什么 App 不能自己打开无线调试开关**（系统级限制，非功能缺失）：
- 开关需 signature 级 `WRITE_SECURE_SETTINGS` / adbd `setprop`，普通 App 拿不到；
- 配对是 SPAKE2 + TLS，证书由系统 adbd 持有，App 无法自行完成握手；
- 配对码只显示在系统 UI 私有窗口，任何第三方 App 都读不到。
Shizuku 官方自己也是「通过无线调试启动」这套流程。能内置的都已内置：
直达系统页、配对码输入、pair/connect/启动命令生成复制、binder 到达检测，
以及拿到 shell 通道后 `adb_enabled` / ADB over TCP 全开关。

**边界**：DirtyFragX 的完整 exploit 时序依赖它自己的 Android 组件与 native 链，
无法靠把资产拼进另一个 App 就跑起来；本 APK 内置其真实 KMI 载荷与源码、
给出精确 KMI 结论、并在有 shell 通道时加载对应 ko，不伪装成「重写的通用 exploit」。
另外用户已在 KernelSU 拿到 root 的场景，正解是直接跳面具而不是重跑 exploit
（在已 root 状态重跑 DirtyFragX 会像日志里那样 `EXPLOIT FAILED: TIMEOUT`）。

> v5.0.0（历史）：修复提权无效果、Shizuku 误判与无授权弹窗，
> 新增无线调试 / ADB 权限页，引擎扩到 22 个、profile 540 个。

## v5.0.0 修复清单

**① 提权没有效果**
v4 只做「逐字精确匹配」，用户内核 `5.10.246-gki-g8c3d0d7851ff` 不在 437 个 profile 里
就直接放弃。v5 改四级匹配：
- 精确（逐字） → 近似（同 `5.10` 分支、补丁号差 ≤30） → 模板（5.x/6.x） →
  **现场从 `/proc/kallsyms` 生成符号表**（需 shell 通道）
- 修掉构建期路径压平造成的前缀 bug（`assets__kernel_profiles__xxx.conf` 不再挡住匹配）
- 不再是「一个 conf 锁一个引擎」：候选最多 8 个，按可信度依次释放载荷、执行 ELF、
  `insmod kernelsu.ko`，直到 `su -c id` 返回 uid=0
- profile 不匹配时不再启动无意义的 6 分钟轮询；每次执行清空旧日志
- 上游源码 conf 也合并进来：**22 个引擎 / 540 个 profile / 18 个模板 / 214 so / 44 dex / 5 ko**

**② Shizuku 未授权、无法获取授权、没有弹窗**
- 根因：`ShizukuManagerProvider` 要求 signature 级 `INTERACT_ACROSS_USERS_FULL`，
  v4 直接 `acquireContentProviderClient` 撞上去就抛 SecurityException，被误记成「未就绪」。
  v5 遍历新旧两代包名（`moe.shizuku.privileged.api` / `moe.shizuku.manager`）与
  3 个 ShizukuProvider authority，逐个单独 catch SecurityException 后跳过，
  再用 `ContentResolver.call` 备用路径取 binder。
- **没有弹窗**是因为 v4 从未调用 `requestPermission`。v5 反射加载 Shizuku 自带的
  `moe.shizuku.api.Shizuku`，调 `requestPermission(requestCode)` 弹出官方授权界面，
  再轮询 `checkSelfPermission` 拿结果；一键链路检测到「服务在线但未授权」会自动发起。
- 自动检测页、执行日志页、无线调试页都有「一键申请 Shizuku 授权」按钮。

**③ 更全面的提权工具**：22 个引擎（含上游源码目录 SRC_LSPrivilege / SRC_TimerRoot），
候选依次尝试、现场符号校准、kallsyms 自检，日志逐条记录每个 ELF 的命令与输出。

**④ 内置无线调试 / ADB 权限**（新页签「无线调试」）
- 自检 `adb_enabled` / `service.adb.tcp.port` / `persist.adb.tls_server.enable` /
  `sys.usb.config` / `kptr_restrict` / 本机 IP
- **一键开启 ADB over TCP 5555**（`settings put` + `setprop` + `stop/start adbd`）、一键关闭
- 生成并复制 `adb connect` / `adb pair` / Shizuku 无线启动命令
- 跳开发者选项与无线调试设置页、`pm grant` 自检、kallsyms 现场符号自检与 profile 生成
- 配对码属于系统 UI 私有数据，任何 App 读不到，需手动填；这点在界面里写明

**边界**：内核载荷原封不动来自各官方开源项目，本 APK 负责按内核选载荷并执行，
没有自行编写 exploit；近似 profile 与模板都标注「需现场 kallsyms 校准」，
不会拿瞎猜的偏移乱跑。Shizuku 授权弹窗按 Android 权限模型仍需点一次「允许」。

> v4.0 是全新实现：**不再安装任何提权工具、不再内置完整原包、不再下载**。
> 把 20 个开源提权项目的内部引擎全部合并进这一个 APK，点一下直接在 shell 上下文执行。

## v4.0 做了什么

1. **构建期全量合并**：把 20 个官方项目的 `classes*.dex`、`lib/*.so`、
   `assets/kernel_profiles/*.conf`、`kernelsu.ko`、`payload/*` 全部提取合并进
   `assets/engine/<项目>/`，共 **1091 项 / 437 个逐内核 profile / 214 个 so / 44 个 dex / 5 个 ko**。
   这些是各项目真正的符号偏移表与原生利用载荷，不是 APK 安装包。
2. **点一下直接执行**：读 `uname -r` → 在 437 个 profile 里逐字精确匹配 →
   释放对应引擎载荷到 `/data/local/tmp/airoot/` → 经 Shizuku 的 shell 上下文执行 ELF →
   `insmod kernelsu.ko` → 每 2 秒轮询 `su -c id` → 检测 uid=0 自动跳面具/管理器。
   **全程不调起系统安装界面**（已移除 REQUEST_INSTALL_PACKAGES 与安装会话代码）。
3. **修好 Shizuku 检测**：Android 11+ 包可见性导致「装了却显示没装」。
   现声明 `QUERY_ALL_PACKAGES`，并用 PackageInfo + ShizukuProvider binder + pingBinder
   三路交叉验证；即使包查询被 ROM 限制，provider 在线也判定为已安装。
   无第三方库：通过 `PathClassLoader` 反射加载 Shizuku 自带的 `IShizukuService$Stub`，
   拿到 `newProcess` 作为 shell 执行通道。

## 边界（必须说清）

- 内核利用载荷原封不动来自各官方项目，本 APK 负责**选载荷并执行**，没有自行编写 exploit；
  20 个项目的 dex 是 Android 组件形式，无法编译合并成一个 App，所以取其真实原生载荷与 profile。
- 各引擎 ELF 的命令行参数不统一，执行器会自动挑候选 ELF 并把每条命令与输出写进日志；
  437 个 profile 里**没有逐字匹配的内核会直接拒绝执行**，避免乱跑导致 panic。
- Shizuku 授权弹窗按 Android 权限模型仍需点一次「允许」——这是授权，不是安装工具。
- 命中 profile 不等于 100% 成功：内核竞态、ROM 限制、管理器缺失都会影响结果，日志逐步记录。

# 临时Root 一键提权引擎

把 GitHub 上收集到的开源临时 root 提权项目**全部整合进一个 APK**：
自动检测本机 → 自动适配内核 → 一键安装并启动内置的官方原包。

- 包名 `com.lyu323.temproot`，Android 6.0+（minSdk 23 / targetSdk 34）
- 293 MB，**20 个官方原包**原封不动内置在 `assets/loaders/`（ZIP_STORED，可直接 `openFd`）
- v1 + v2 + v3 签名，固定密钥（证书 SHA-256 `92b1bc98…4422a6`，与 v2 一致，可覆盖升级）
- 权限仅 `REQUEST_INSTALL_PACKAGES`（用于调起系统安装器）；不联网、不采集数据、不申请 root
- APK（v3.2.0 一键提权版）SHA256 `81610d2b8c84134fc407a387de3ceb4b9e4354941a77b77f05501bbc9a514e0e`

## v3.2.0：点一下就自动提权，成功后自动跳面具

新增 `RootBridge` 把整条链路自动化：

1. 点「一键获取临时 Root 权限」→ 会话安装官方 loader（v3.1 的修复通道）
2. 装完**自动反射调用该 loader 的导出提权入口**（名字含 Run / Root / Start / Exploit / Execute），
   找不到才退回普通启动；Shizuku 授权弹窗按 Android 权限模型仍需点一次「允许」
3. 后台线程每 2 秒执行 `su -c id`，最长 6 分钟；检测到 `uid=0` 即判定提权成功
4. **自动跳转到第一个已安装的面具 / 管理器**（Magisk → KernelSU → Next → APatch → SukiSU 系列）

新增「面具管理」页签：实时 root 状态、6 个管理器安装检测与版本、管理器一键打开、
**内置 SukiSU Nova 管理器一键安装**（用同一个会话安装通道）、已装模块只读列表、
自动监听开关、逐步运行日志与复制。环境检测页同样加了管理器检查卡片。

## v3.1.0 修复了什么

vivo / OriginOS 上安装内置原包报「应用未安装：软件包似乎无效」「安装包文件失效」：
根因是 `AssetProvider` 直接返回 `getAssets().openFd()`，得到的是**带 startOffset 的区间描述符**
（指向本 APK 内部的偏移）。国产 ROM 安装器复制 `content://` 时会丢掉 startOffset，
读到错误字节 → 判定包无效。20 个原包本身全部有效（逐个 `aapt badging` + `apksigner verify` 通过）。

- 主通道改为 **`PackageInstaller.Session`**：把资产字节全量写入安装会话再 `commit`，
  系统安装器直接收到完整 APK，不经任何 URI 区间。装完通过广播回调**自动启动**该 loader。
- 备用通道 `AssetProvider` 改为先把资产导出成**独立完整文件**再返回
  `startOffset=0 / length=文件全长` 的描述符，兼容只认普通文件的安装器。
- 新增安装前自检（ZIP 魔数 + 长度）、会话失败自动降级、安装状态回调。
- 自动适配评分收紧：官方已实测 +8、社区候选 −6、纯配套 −30、专用机型未精确命中 −30、
  同包名的社区衍生 −10；补齐 20 个包的**真实包名**，安装/启动判断不再靠猜。
  `GhostLock-PD2118.apk` 是 iQOO PD2118 老机型专用，不会再被推荐给普通 vivo 机。

## 一键链路

自动检测内核 → 自动选 loader → 校验内置包 → 会话安装 → 装完自动打开官方工具
→ 在官方工具里点「Run / 开始提权」→ `su -c id` 返回 `uid=0` 即成功。
真正触发提权的内核利用载荷必须在对应官方原包内运行，本工具箱不自行实现 exploit。

## 三条要求怎么落地的

**① 查找所有提权开源项目**
内置 `assets/db.txt` 共 100 条离线索引：通用 loader、三星 / vivo·iQOO / 小米红米 POCO /
OPPO 一加真我 / Pixel / 荣耀 / Nothing / ASUS / 魅族 / 索尼 / 联想 / 红魔，以及 Fire TV、
Shield、Quest 3、Chromecast、PICO 头显；每条含工具、匹配关键词、漏洞链、官方仓库、状态与说明。
另有 `assets/loaders.txt` 把每个内置原包映射到品牌、内核串关键词、漏洞链、包名与前置条件。

**② 结合成一个完整工具 + 自动检测自动适配**
主程序读 `uname -r`、`/proc/version`、机型、ABI、安全补丁，解析内核分支与补丁号，
按品牌 / 内核串 / 机型关键词打分排序（`adapt()`）；同时按 43499、43284 的分支修复线
（6.1.175 / 6.6.140 / 6.12.86 / 6.18.27 / 7.0.4，6.1.171 / 6.6.138 / 6.12.87）
把已修复该 CVE 的 loader 强制降到底部并标红。首个命中项就是「自动适配结论」。

**③ 全部内置**
20 个官方 APK 作为 uncompressed assets 内置，`AssetProvider` 以
`content://com.lyu323.temproot.files/loaders/xxx.apk` 暴露给系统安装器：
点「安装」→ 系统安装界面 → 装完按钮变「启动」。不落地、不重签名、不改写原包。

## 七个页签

| 页签 | 内容 |
| :-- | :-- |
| 自动检测 | 内核串、机型、ABI、补丁、漏洞窗口判断、自动适配结论、一键安装推荐工具 |
| 适配结果 | 全部内置工具按命中度排序，列出打分依据与每个 +N 的命中项 |
| 内置工具 | 20 个原包清单，逐个安装 / 启动 / 复制文件名 |
| 项目索引 | 100 条离线索引搜索，可复制仓库或打开 GitHub |
| 环境检测 | Shizuku、KernelSU / Next、APatch、SukiSU Ultra、Magisk、Stellar、MT 管理器 |
| 风险规则 | 一次开机一次机会、软重启激活、别写 boot / system、别 OTA、不支持阵营 |
| 关于 | 数据边界与「为什么是内置官方原包而不是单一 exploit」 |

## 内置原包（20 个）

LSPrivilege v1.2 · Shark-en 2.6.2 · DirtyFrag v1.19 · DFRoot 4.7 ·
TimerRoot 0.60 · RootMyS24 3.8.0-beta.359 · uhidroot v1.4.1 / v1.3.1 ·
JANUS-K90 1.8.1 · LkyRT 1.6.0 · PicoBox · GhostKey 1.2.0 ·
GhostLock 原版 / 改版 / PD2118 · KSuRoot 4.1.2 · AAA 临时 ROOT 2.1 ·
DirtyFragX 2.0.0 · 白鹿提权助手 20.0 · SukiSU Nova（管理器）

上游与校验：`assets/官方Release_SHA256SUMS.txt`、https://github.com/lyu323/temproot-loaders-mirror

## 必须说清的边界

**本 APK 不编写、不内嵌任何自行实现的内核漏洞利用代码。**
不存在能覆盖所有手机的单一 exploit：每个内核构建需要精确符号偏移与 per-build payload，
84+ 构建互不通用；还要配套对应 KMI 的 `kernelsu.ko` 与自带 `libksud.so` 的管理器；
上游许可证混杂 Apache-2.0 / GPL / MIT /「仅供授权研究」，部分二进制来自第三方应用，
不能自行合并改写；联发科、华为、11 月补丁后内核明确不支持。

所以「自动适配」由本 APK 完成，「提权」由被自动选中并安装的官方原包完成。
状态只是证据等级，不是保证；跑之前请用完整内核串回上游表复核。

## 上手

装本 APK → 打开自动看「自动适配结论」→ 先确认 Shizuku 与管理器就位 →
点「安装并启动推荐工具」→ 在官方 loader 里点一键 → `su -c id` 应返回 `uid=0` / `u:r:ksu:s0`。
成功后用 loader 里的「软重启激活模块」上 Zygisk，别硬重启；每次开机只有一次机会。

## 复现构建

`build.sh` + `pack_v3.py`：javac 8 → dx → aapt2 link → 组装（原包必须 ZIP_STORED）→
zipalign -f 4 → apksigner 固定密钥 → verify。只用 Android SDK 原生工具，无 Gradle、无第三方库。
官方原包由 https://github.com/lyu323/temproot-loaders-mirror 的 Actions 工作流同步。
