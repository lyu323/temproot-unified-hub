# 临时Root 统一调度台 v2.0.0

把 GitHub 上的临时 root 提权工具整理成**一个中文 APK**：内核串自查、按内核精确匹配 loader、
环境前置检测、官方仓库直达、风险规则速查。

- 包名 `com.lyu323.temproot`，Android 6.0+（minSdk 23 / targetSdk 34）
- 29 KB，v1 + v2 + v3 签名，固定密钥（证书 SHA-256 `92b1bc98…4422a6`）
- 零第三方库、**零权限**、无网络请求、不采集数据、不申请 root
- APK SHA256 `1355b0e48824de5392ada1db6c77334d352eca07c330c4745de266bc6cf381b1`

## 七个页签

| 页签 | 内容 |
| :-- | :-- |
| 设备自查 | `uname -r`、`/proc/version`、机型、ABI、安全补丁；一键按本机信息匹配，也可手动粘贴内核串 |
| 匹配结果 | 按命中度排序给出工具 / 品牌 / 漏洞链 / 官方仓库 / 状态 / 说明，可复制仓库或打开 GitHub |
| 工具库 | 内置 100 条离线索引，按工具、机型、漏洞、仓库、品牌搜索 |
| 环境检测 | 检查 Shizuku、KernelSU / Next、APatch、SukiSU Ultra、Magisk、Stellar、MT 管理器是否就位 |
| 风险规则 | 一次开机一次机会、软重启激活模块、别写 boot / system、别 OTA、明确不支持阵营 |
| 索引 | awesome-temporary-root、Droid Rooter、LSPrivilege、DFRoot、TimerRoot 直达 |
| 关于 | 数据边界与「为什么不能合并 exploit」的完整说明 |

离线索引 `assets/db.txt` 覆盖：通用 loader（LSPrivilege、DFRoot、DirtyFrag、TimerRoot、Shark、
GhostKey、ExtractKit、yuehong、uhidroot、LSPromise…）、三星 S23/S24/S25/A 系与 Z Fold/Flip、
vivo/iQOO 全系、小米/红米/POCO、OPPO/一加/真我、Pixel 6–11、荣耀、Nothing、ASUS、魅族、
索尼、联想、红魔，以及 Fire TV / Shield / Quest 3 / Chromecast / PICO 头显等非手机设备。

## 必须说清的边界

**本 APK 不包含、不内嵌、不重写任何内核漏洞利用代码、预编译 payload 或内核模块。**

为什么不存在「适配所有手机」的单一提权 APK：

1. 每个内核构建需要精确符号偏移与 per-build payload，84+ 内核构建互不通用；
2. 还要配套对应 KMI 的 `kernelsu.ko`，以及自带 `libksud.so` / `libapd.so` 的管理器；
3. 上游许可证混杂 Apache-2.0 / GPL-2.0 / GPL-3.0 / MIT /「仅供授权安全研究」，
   部分二进制来自第三方应用，不能合并分发；
4. 联发科、华为 / 鸿蒙、Motorola Edge 60 Pro、2026-11 补丁后内核明确不支持。

所以做法是把「选工具、对内核、查前置、避坑」这一层统一，真正的提权仍由各官方 loader 完成。
状态只是证据等级，不是保证；跑之前请用完整内核串回上游表复核。

## 上手

装 APK → 「设备自查」点「按本机信息匹配适配工具」→ 看匹配结果里的 loader 与官方仓库 →
「环境检测」确认 Shizuku 与管理器就位 → 「风险规则」读一遍再动手 → 从官方仓库下载对应 loader。

## 构建

见 `build.sh`：javac 8 → dx → aapt2 link → 塞入 `classes.dex` 与 `assets/db.txt` → zipalign →
apksigner（固定密钥）→ verify。全程只用 Android SDK 原生工具，无 Gradle 依赖。
